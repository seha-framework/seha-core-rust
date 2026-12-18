//! HTML pages: matcho views, forms with CSRF tokens, page sessions, assets
//! under public/ and error pages.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use super::http::{Body, Request, Response};
use super::{Call, Fail, Kernel, Principal, lookup, parse_query};
use crate::auth::codec::{url_decode, url_encode};
use crate::config::Scope;
use crate::contract::{Access, Contract, Route};
use crate::i18n::{self, t, tf};
use crate::matcho::Set;
use crate::schema::{self, FieldError, Query};
use crate::value::Value;

pub const PRE_SESSION_COOKIE: &str = "__Host-seha_pre";
pub const PAGE_COOKIE: &str = "__Host-seha_page";
pub const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const CSRF_FIELD: &str = "_csrf";

/// The signed-in sessions of HTML pages; the authentication service
/// provides them. lookup returns None for an unknown or expired session.
pub trait PageSessions: Send + Sync {
    fn verify(&self, ip: &str, email: &str, password: &str) -> Result<String, Fail>;
    fn open(&self, subject: &str) -> Result<String, String>;
    fn lookup(&self, value: &str) -> Result<Option<Principal>, String>;
    fn close(&self, value: &str) -> Result<(), String>;
}

/// Loads the views when the contract declares pages.
pub fn setup(root: &Path, c: &Contract) -> Result<Option<Set>, String> {
    if !c.routes.values().any(Route::is_page) {
        return Ok(None);
    }
    let manifest = crate::toml::load(&root.join("seha.toml")).map_err(|e| e.0)?;
    let kind = manifest
        .get("ui")
        .and_then(|u| u.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("none")
        .to_string();
    if kind != "matcho" {
        return Err(tf(
            "the contract declares pages: set [ui] kind = \"matcho\" in seha.toml (now %q)",
            &[&kind],
        ));
    }
    crate::matcho::load_project(root, c)
}

const RULE_MESSAGES: [(&str, &str); 15] = [
    ("required", "This field is required."),
    ("type", "This value has the wrong type."),
    ("enum", "This value is not one of the allowed choices."),
    ("minLength", "This value is too short."),
    ("maxLength", "This value is too long."),
    ("pattern", "This value has an invalid format."),
    ("format", "This value has an invalid format."),
    ("minimum", "This value is too small."),
    ("maximum", "This value is too large."),
    ("range", "This value is too large."),
    ("minItems", "Too few values."),
    ("maxItems", "Too many values."),
    ("control_char", "This value contains forbidden characters."),
    ("unknown_field", "This field is not expected."),
    ("credentials", "Invalid email or password."),
];

const ASSET_TYPES: [(&str, &str); 12] = [
    ("css", "text/css; charset=utf-8"),
    ("js", "text/javascript; charset=utf-8"),
    ("mjs", "text/javascript; charset=utf-8"),
    ("png", "image/png"),
    ("jpg", "image/jpeg"),
    ("jpeg", "image/jpeg"),
    ("gif", "image/gif"),
    ("webp", "image/webp"),
    ("svg", "image/svg+xml"),
    ("ico", "image/x-icon"),
    ("woff2", "font/woff2"),
    ("txt", "text/plain; charset=utf-8"),
];

fn random_b64(n: usize) -> String {
    let mut b = vec![0u8; n];
    super::support::random(&mut b);
    url_encode(&b)
}

fn write_html(w: &mut Response, status: u16, body: String) {
    w.status = status;
    w.set("Content-Security-Policy", PAGE_CSP);
    // no-referrer would make browsers send "Origin: null" on form posts.
    w.set("Referrer-Policy", "same-origin");
    w.set("Content-Type", "text/html; charset=utf-8");
    w.body = body.into_bytes();
}

fn html_escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        match c {
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '&' => out.push_str("&amp;"),
            '\'' => out.push_str("&#39;"),
            '"' => out.push_str("&#34;"),
            c => out.push(c),
        }
    }
    out
}

/// The Origin names this host and Sec-Fetch-Site, when sent, says same-origin.
fn same_site(req: &Request) -> bool {
    let origin = req.header("origin").unwrap_or("");
    let Some(rest) = origin
        .strip_prefix("https://")
        .or_else(|| origin.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or("");
    if host.is_empty() || !host.eq_ignore_ascii_case(req.header("host").unwrap_or("")) {
        return false;
    }
    matches!(
        req.header("sec-fetch-site"),
        None | Some("" | "same-origin")
    )
}

/// url.ParseQuery: any malformed pair refuses the whole body.
fn parse_form(body: &str) -> Option<BTreeMap<String, Vec<String>>> {
    for pair in body.split('&') {
        if pair.contains(';') {
            return None;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if !pair.is_empty() && (super::unescape(k).is_none() || super::unescape(v).is_none()) {
            return None;
        }
    }
    Some(parse_query(body))
}

/// url.PathEscape.
fn path_escape(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~$&+,;=:@".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn redirect_to(
    route: &Route,
    params: &BTreeMap<String, String>,
    out: &BTreeMap<String, Value>,
) -> Result<String, String> {
    let mut loc = route.redirect.clone();
    for name in route.redirect_names() {
        let v = match params.get(&name) {
            Some(p) => p.clone(),
            None => match out.get(&name) {
                Some(Value::Str(s)) => s.clone(),
                Some(Value::Int(n)) => n.to_string(),
                _ => return Err(format!("redirect: no value for {{{name}}}")),
            },
        };
        if v.is_empty() {
            return Err(format!("redirect: empty value for {{{name}}}"));
        }
        loc = loc.replacen(&format!("{{{name}}}"), &path_escape(&v), 1);
    }
    Ok(loc)
}

fn form_data(route: &Route, vals: &BTreeMap<String, Vec<String>>, ferrs: &[FieldError]) -> Value {
    let (mut values, mut errs, mut msgs) = (BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let props = route.input.as_ref().map(|i| &i.properties);
    if let Some(props) = props {
        for (name, p) in props {
            if let Some(v) = vals.get(name).and_then(|v| v.first()) {
                if !p.secret {
                    values.insert(name.clone(), Value::from(v.as_str()));
                }
            }
        }
    }
    for f in ferrs {
        let name = f.path.strip_prefix('/').unwrap_or(&f.path);
        let name = name.split('/').next().unwrap_or("");
        let name = name.replace("~1", "/").replace("~0", "~");
        if errs.contains_key(&name) || !props.is_some_and(|p| p.contains_key(&name)) {
            continue;
        }
        let msg = RULE_MESSAGES
            .iter()
            .find(|(r, _)| *r == f.rule)
            .map_or("This value is invalid.", |(_, m)| m);
        errs.insert(name.clone(), Value::from(f.rule));
        msgs.insert(name, Value::from(t(msg)));
    }
    let mut m = BTreeMap::new();
    m.insert("values".to_string(), Value::Object(values));
    m.insert("errors".to_string(), Value::Object(errs));
    m.insert("messages".to_string(), Value::Object(msgs));
    Value::Object(m)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

impl Kernel {
    fn page_mac(&self, nonce: &[u8], pre: &str) -> Vec<u8> {
        let sum = Sha256::digest(pre.as_bytes());
        let mut m = <Hmac<Sha256>>::new_from_slice(&self.page_key).expect("any key length");
        m.update(nonce);
        m.update(&sum);
        m.finalize().into_bytes().to_vec()
    }

    fn check_page_csrf(&self, req: &Request, token: &str, bind: &str) -> bool {
        if self.page_key.is_empty() {
            return false;
        }
        let bind = if bind.is_empty() {
            match req.cookie(PRE_SESSION_COOKIE) {
                Some(c) => c,
                None => return false,
            }
        } else {
            bind.to_string()
        };
        match url_decode(token) {
            Some(raw) if raw.len() == 16 + 32 => {
                ct_eq(&raw[16..], &self.page_mac(&raw[..16], &bind))
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn render_page(
        &self,
        w: &mut Response,
        req: &Request,
        status: u16,
        view: &str,
        mut data: BTreeMap<String, Value>,
        user: Option<&Principal>,
        bind: &str,
    ) -> Result<(), String> {
        let views = self.views.as_ref().ok_or("no views")?;
        let u = match user {
            None => Value::Null,
            Some(p) => {
                let mut m = BTreeMap::new();
                m.insert("id".to_string(), Value::from(p.subject.as_str()));
                m.insert(
                    "scopes".to_string(),
                    Value::Array(p.scopes.iter().map(|s| Value::from(s.as_str())).collect()),
                );
                Value::Object(m)
            }
        };
        data.insert("user".to_string(), u);
        let mut token = String::new();
        if views.forms(view) && !self.page_key.is_empty() {
            let mut pre = bind.to_string();
            if pre.is_empty() {
                match req.cookie(PRE_SESSION_COOKIE).filter(|c| c.len() == 43) {
                    Some(c) => pre = c,
                    None => {
                        pre = random_b64(32);
                        w.add(
                            "Set-Cookie",
                            format!(
                                "{PRE_SESSION_COOKIE}={pre}; Path=/; HttpOnly; Secure; SameSite=Lax"
                            ),
                        );
                    }
                }
            }
            let mut nonce = [0u8; 16];
            super::support::random(&mut nonce);
            let mut raw = nonce.to_vec();
            raw.extend(self.page_mac(&nonce, &pre));
            token = url_encode(&raw);
        }
        let body = views
            .render(view, &data, &token)
            .map_err(|e| e.to_string())?;
        write_html(w, status, body);
        Ok(())
    }

    /// The HTML error page: app/views/errors/<status>.matcho, else a plain one.
    pub(super) fn fail_page(&self, w: &mut Response, req: &Request, trace: &str, e: Fail) {
        let (e, (_, status, default)) = match lookup(&e.kind) {
            Some(en) => (e, en),
            None => {
                let c = e.to_string();
                (Fail::fault(c), lookup("system.fault").expect("catalogue"))
            }
        };
        let msg = if e.message.is_empty() || status >= 500 {
            default
        } else {
            e.message.as_str()
        };
        let msg = t(msg);
        if status >= 500 {
            let cause = e.cause.clone().unwrap_or_else(|| "<nil>".to_string());
            self.log.log(
                super::support::ERROR,
                "server error",
                &[
                    ("trace", Value::from(trace)),
                    ("cause", Value::from(cause.as_str())),
                ],
            );
        }
        if e.retry_after > 0 {
            w.set("Retry-After", e.retry_after.to_string());
        }
        let view = format!("errors/{status}");
        if self.views.as_ref().is_some_and(|v| v.has(&view)) {
            let mut data = BTreeMap::new();
            data.insert("status".to_string(), Value::Int(i64::from(status)));
            data.insert("message".to_string(), Value::from(msg.as_str()));
            match self.render_page(w, req, status, &view, data, None, "") {
                Ok(()) => return,
                Err(err) => self.log.log(
                    super::support::ERROR,
                    "error page failed",
                    &[
                        ("trace", Value::from(trace)),
                        ("view", Value::from(view.as_str())),
                        ("error", Value::from(err.as_str())),
                    ],
                ),
            }
        }
        let body = format!(
            "<!doctype html>\n<html lang=\"{}\">\n<head><meta charset=\"utf-8\"><title>{status}</title></head>\n<body>\n<h1>{status}</h1>\n<p>{}</p>\n</body>\n</html>\n",
            i18n::locale(),
            html_escape(&msg)
        );
        write_html(w, status, body);
    }

    fn page_quota(
        &self,
        w: &mut Response,
        name: &str,
        key: &str,
        rate: crate::config::Rate,
    ) -> Result<(), Fail> {
        let period = u64::from(rate.period_s) * 1_000_000_000;
        let d = self.limiter.allow(
            &format!("{name}|{key}"),
            rate.count,
            period,
            self.now().as_nanos() as u64,
        );
        let ceil = |ns: u64| ns.div_ceil(1_000_000_000);
        w.set(
            "RateLimit-Policy",
            format!(
                "{};q={};w={}",
                crate::json::quote(name),
                rate.count,
                rate.period_s
            ),
        );
        w.set(
            "RateLimit",
            format!(
                "{};r={};t={}",
                crate::json::quote(name),
                d.remaining,
                ceil(d.reset)
            ),
        );
        if d.allowed {
            return Ok(());
        }
        w.set("Retry-After", ceil(d.retry_after).max(1).to_string());
        Err(Fail::new("rate.exceeded", ""))
    }

    pub(super) fn serve_page(
        &self,
        req: &Request,
        w: &mut Response,
        route: &Route,
        params: BTreeMap<String, String>,
        trace: &str,
        ip: IpAddr,
    ) {
        if let Err(e) = self.page_steps(req, w, route, params, trace, ip) {
            self.fail_page(w, req, trace, e);
        }
    }

    fn page_steps(
        &self,
        req: &Request,
        w: &mut Response,
        route: &Route,
        params: BTreeMap<String, String>,
        trace: &str,
        ip: IpAddr,
    ) -> Result<(), Fail> {
        let ipk = ip.to_string();
        if let Some(rate) = self.cfg.rate("rate", "global") {
            self.page_quota(w, "global", &ipk, rate)?;
        }
        let (user, bind) = match (&self.pages, req.cookie(PAGE_COOKIE)) {
            (Some(ps), Some(value)) => match ps.lookup(&value) {
                Ok(Some(p)) => (Some(p), value),
                Ok(None) => (None, String::new()),
                Err(e) => return Err(Fail::new("system.unavailable", "").wrap(e)),
            },
            _ => (None, String::new()),
        };
        if route.access != Access::Public {
            let Some(u) = &user else {
                return Err(Fail::new("auth.missing", ""));
            };
            if let Some(rate) = self.cfg.rate("rate", "authenticated") {
                self.page_quota(w, "authenticated", &format!("u:{}", u.subject), rate)?;
            }
            if route.scopes.iter().any(|s| !u.has_scope(s)) {
                return Err(Fail::new("authz.scope_missing", ""));
            }
        }
        if let Some(rate) = self.route_rate(route) {
            let key = match (&user, rate.scope) {
                (Some(u), Scope::User) => format!("u:{}", u.subject),
                _ => ipk.clone(),
            };
            self.page_quota(w, &route.id, &key, rate)?;
        }
        let query = match schema::coerce_query(route.query.as_ref(), &parse_query(req.raw_query()))
        {
            Query::Ok(v) => v,
            Query::Repeated => return Err(Fail::new("request.param_repeated", "")),
            Query::Invalid(fields) => {
                return Err(Fail {
                    kind: "input.invalid".into(),
                    fields,
                    ..Fail::default()
                });
            }
        };
        let reshow =
            |w: &mut Response, vals: &BTreeMap<String, Vec<String>>, ferrs: &[FieldError]| {
                let mut data = BTreeMap::new();
                data.insert("form".to_string(), form_data(route, vals, ferrs));
                self.render_page(w, req, 422, &route.view, data, user.as_ref(), &bind)
                    .map_err(Fail::fault)
            };
        let mut input = None;
        let mut vals = BTreeMap::new();
        if route.method == "POST" {
            let (i, v, ferrs) = self.read_form(req, route, &bind)?;
            vals = v;
            if !ferrs.is_empty() {
                return reshow(w, &vals, &ferrs);
            }
            input = i;
        } else if !matches!(&req.body, Body::Bytes(b) if b.is_empty()) {
            return Err(Fail::new(
                "request.malformed",
                "This route accepts no body.",
            ));
        }
        let handler = self
            .handlers
            .get(&route.handler)
            .ok_or_else(|| Fail::fault("no handler"))?;
        let mut call = Call {
            route,
            trace: trace.to_string(),
            params: params.clone(),
            query,
            input,
            client_ip: ip,
            principal: user.clone(),
            req,
            cookies: Vec::new(),
            kernel: self,
            page: Some(bind.clone()),
            list: None,
        };
        let data = match handler(&mut call) {
            Ok(d) => d,
            Err(e)
                if route.method == "POST" && e.kind == "input.invalid" && !e.fields.is_empty() =>
            {
                for c in call.cookies {
                    w.add("Set-Cookie", c);
                }
                return reshow(w, &vals, &e.fields);
            }
            Err(e) => return Err(e),
        };
        let out = route.output.validate(&data).map_err(|ferrs| {
            let cause = ferrs
                .iter()
                .map(|f| format!("{}:{}", f.path, f.rule))
                .collect::<Vec<_>>()
                .join(", ");
            self.log.log(
                super::support::ERROR,
                "output contract violated",
                &[
                    ("trace", Value::from(trace)),
                    ("route", Value::from(route.id.as_str())),
                    ("error", Value::from(cause.as_str())),
                ],
            );
            Fail::fault(cause)
        })?;
        for c in call.cookies {
            w.add("Set-Cookie", c);
        }
        let m = out.as_object().cloned().unwrap_or_default();
        if route.method == "POST" {
            let loc = redirect_to(route, &params, &m).map_err(Fail::fault)?;
            w.set("Location", loc);
            w.status = 303;
            return Ok(());
        }
        let bind = call.page.unwrap_or_default();
        let user = if bind.is_empty() { None } else { user };
        self.render_page(w, req, 200, &route.view, m, user.as_ref(), &bind)
            .map_err(Fail::fault)
    }

    #[allow(clippy::type_complexity)]
    fn read_form(
        &self,
        req: &Request,
        route: &Route,
        bind: &str,
    ) -> Result<
        (
            Option<Value>,
            BTreeMap<String, Vec<String>>,
            Vec<FieldError>,
        ),
        Fail,
    > {
        if !same_site(req) {
            return Err(Fail::new("csrf.invalid", ""));
        }
        let ct = req.header("content-type").unwrap_or("");
        let mt = ct
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if mt != "application/x-www-form-urlencoded" {
            return Err(Fail::new("request.media_type", ""));
        }
        let body = match &req.body {
            Body::TooLarge => return Err(Fail::new("request.too_large", "")),
            Body::Bytes(b) => b,
        };
        let body =
            std::str::from_utf8(body).map_err(|e| Fail::new("request.malformed", "").wrap(e))?;
        let mut vals = parse_form(body).ok_or_else(|| Fail::new("request.malformed", ""))?;
        let tok = vals.remove(CSRF_FIELD).unwrap_or_default();
        if tok.len() != 1 || !self.check_page_csrf(req, &tok[0], bind) {
            return Err(Fail::new("csrf.invalid", ""));
        }
        let input = route
            .input
            .as_ref()
            .ok_or_else(|| Fail::fault("page form without input"))?;
        for (name, p) in &input.properties {
            if !vals.contains_key(name) && p.has("boolean") && !p.has("array") {
                vals.insert(name.clone(), vec!["false".to_string()]);
            }
        }
        match schema::coerce_query(Some(input), &vals) {
            Query::Ok(v) => Ok((Some(v), vals, Vec::new())),
            Query::Invalid(f) => Ok((None, vals, f)),
            Query::Repeated => Err(Fail::new("request.param_repeated", "")),
        }
    }

    pub(super) fn serve_asset(&self, req: &Request, w: &mut Response, trace: &str) {
        if req.method != "GET" && req.method != "HEAD" {
            w.set("Allow", "GET, HEAD");
            return self.fail_page(w, req, trace, Fail::new("request.method_denied", ""));
        }
        let not_found =
            |w: &mut Response| self.fail_page(w, req, trace, Fail::new("resource.not_found", ""));
        let Some(rel) = req.path().strip_prefix("/assets/") else {
            return not_found(w);
        };
        let ext = rel
            .rsplit_once('.')
            .map(|(_, e)| e.to_ascii_lowercase())
            .unwrap_or_default();
        let Some((_, ctype)) = ASSET_TYPES.iter().find(|(e, _)| *e == ext) else {
            return not_found(w);
        };
        if rel.is_empty()
            || rel.contains(['\\', '%'])
            || rel.split('/').any(|s| s.is_empty() || s.starts_with('.'))
        {
            return not_found(w);
        }
        let mut p = self.root.join("public");
        for seg in rel.split('/') {
            p.push(seg);
            match std::fs::symlink_metadata(&p) {
                Ok(m) if !m.file_type().is_symlink() => {}
                _ => return not_found(w),
            }
        }
        let Ok(meta) = std::fs::metadata(&p) else {
            return not_found(w);
        };
        if !meta.is_file() {
            return not_found(w);
        }
        let Ok(body) = std::fs::read(&p) else {
            return not_found(w);
        };
        w.set("Content-Type", *ctype);
        w.set("Cache-Control", "public, max-age=3600");
        if *ctype == "image/svg+xml" {
            w.set(
                "Content-Security-Policy",
                "default-src 'none'; style-src 'unsafe-inline'",
            );
        }
        if let Some(m) = meta
            .modified()
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
        {
            let lm = super::support::http_date(m.as_secs() as i64);
            if req.header("if-modified-since") == Some(lm.as_str()) {
                w.set("Last-Modified", lm);
                w.status = 304;
                return;
            }
            w.set("Last-Modified", lm);
        }
        w.status = 200;
        w.body = body;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(path_escape("a b/é?"), "a%20b%2F%C3%A9%3F");
        assert_eq!(path_escape("x:@$"), "x:@$");
        assert!(parse_form("a=1&b=%zz").is_none());
        assert_eq!(parse_form("a=1&a=2").unwrap()["a"], ["1", "2"]);
        let mut r = Request::new("POST", "/x", "127.0.0.1".parse().unwrap());
        r.headers.push(("host".into(), "Site.Example:8080".into()));
        r.headers
            .push(("origin".into(), "https://site.example:8080".into()));
        assert!(same_site(&r));
        r.headers
            .push(("sec-fetch-site".into(), "cross-site".into()));
        assert!(!same_site(&r));
    }
}
