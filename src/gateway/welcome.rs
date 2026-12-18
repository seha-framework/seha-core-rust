//! Local welcome page, built from the template shared by every core (welcome/).

use crate::value::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::OnceLock;

const PAGE: &str = include_str!("../../welcome/page.html");
const CSS: &str = include_str!("../../welcome/welcome.css");
const JS: &str = include_str!("../../welcome/welcome.js");
const TEXTS: &str = include_str!("../../welcome/texts.json");

fn texts() -> &'static Value {
    static T: OnceLock<Value> = OnceLock::new();
    T.get_or_init(|| crate::json::decode(TEXTS.as_bytes()).unwrap_or(Value::Null))
}

pub fn csp() -> &'static str {
    static C: OnceLock<String> = OnceLock::new();
    C.get_or_init(|| {
        let h = |s: &str| crate::auth::codec::std_encode(&Sha256::digest(s.as_bytes()));
        format!(
            "default-src 'none'; style-src 'sha256-{}'; script-src 'sha256-{}'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
            h(CSS),
            h(JS)
        )
    })
}

/// "fr" when French ranks before English in Accept-Language.
pub fn pick_lang(header: &str) -> &'static str {
    for part in header.split(',') {
        let tag = part.split(';').next().unwrap_or("").trim().to_lowercase();
        if tag.starts_with("fr") {
            return "fr";
        }
        if tag.starts_with("en") {
            return "en";
        }
    }
    "en"
}

pub struct Route {
    pub method: String,
    pub path: String,
    pub access: String,
    pub id: String,
}

#[allow(clippy::too_many_arguments)]
pub fn page(
    accept_language: &str,
    project: &str,
    addr: &str,
    core: &str,
    core_id: &str,
    min_length: i64,
    login: bool,
    signup: bool,
    routes: &[Route],
) -> Result<String, String> {
    let mut ctx: BTreeMap<String, Value> = match texts().get(pick_lang(accept_language)) {
        Some(Value::Object(m)) => m.clone(),
        _ => return Err("welcome: texts missing".into()),
    };
    let public = routes.iter().filter(|r| r.access == "public").count();
    let list = routes
        .iter()
        .map(|r| {
            Value::object([
                ("method", Value::from(r.method.as_str())),
                ("path", Value::from(r.path.as_str())),
                ("access", Value::from(r.access.as_str())),
                ("id", Value::from(r.id.as_str())),
            ])
        })
        .collect();
    for (k, v) in [
        ("css", Value::from(CSS)),
        ("js", Value::from(JS)),
        ("project", Value::from(project)),
        ("env", Value::from("local")),
        ("addr", Value::from(addr)),
        ("routes", Value::Array(list)),
        ("routes_count", Value::Int(routes.len() as i64)),
        ("public_count", Value::Int(public as i64)),
        ("core", Value::from(core)),
        ("core_id", Value::from(core_id)),
        ("min_length", Value::Int(min_length)),
        ("login", Value::Bool(login)),
        ("signup", Value::Bool(signup)),
    ] {
        ctx.insert(k.to_string(), v);
    }
    render(PAGE, &ctx)
}

/// The next `{{name}}`, `{{#name}}`, `{{^name}}`, `{{/name}}` or `{{!name}}`
/// from `from`: (start, end, kind, name).
fn next_tag(tpl: &str, from: usize) -> Option<(usize, usize, &str, &str)> {
    let mut i = from;
    while let Some(p) = tpl[i..].find("{{") {
        let s = i + p;
        let rest = &tpl[s + 2..];
        let kind = match rest.as_bytes().first() {
            Some(b'#' | b'^' | b'/' | b'!') => &rest[..1],
            _ => "",
        };
        let body = &rest[kind.len()..];
        let n = body
            .bytes()
            .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_')
            .count();
        if n > 0 && body[n..].starts_with("}}") {
            let end = s + 2 + kind.len() + n + 2;
            return Some((s, end, kind, &body[..n]));
        }
        i = s + 1;
    }
    None
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) | Some(Value::Bool(false)) => false,
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Str(s)) => !s.is_empty(),
        _ => true,
    }
}

/// `{{name}}` escaped, `{{!name}}` raw, `{{#name}}...{{/name}}` when true or
/// once per list item, `{{^name}}...{{/name}}` when false.
pub fn render(tpl: &str, ctx: &BTreeMap<String, Value>) -> Result<String, String> {
    let mut out = String::with_capacity(tpl.len());
    let mut i = 0;
    while let Some((s, e, kind, name)) = next_tag(tpl, i) {
        out.push_str(&tpl[i..s]);
        match kind {
            "#" | "^" => {
                let close = format!("{{{{/{name}}}}}");
                let end = tpl[e..]
                    .find(&close)
                    .map(|p| e + p)
                    .ok_or_else(|| format!("welcome: section {name} not closed"))?;
                let inner = &tpl[e..end];
                let v = ctx.get(name);
                if kind == "^" {
                    if !truthy(v) {
                        out.push_str(&render(inner, ctx)?);
                    }
                } else if let Some(Value::Array(items)) = v {
                    for item in items {
                        let mut sub = ctx.clone();
                        if let Value::Object(m) = item {
                            sub.extend(m.iter().map(|(k, x)| (k.clone(), x.clone())));
                        }
                        out.push_str(&render(inner, &sub)?);
                    }
                } else if truthy(v) {
                    out.push_str(&render(inner, ctx)?);
                }
                i = end + close.len();
            }
            "/" => return Err(format!("welcome: unbalanced {name}")),
            _ => {
                let v = ctx
                    .get(name)
                    .ok_or_else(|| format!("welcome: unknown value {name}"))?;
                let s = match v {
                    Value::Str(s) => s.clone(),
                    Value::Bool(b) => b.to_string(),
                    Value::Int(n) => n.to_string(),
                    other => crate::json::compact(other),
                };
                if kind == "!" {
                    out.push_str(&s);
                } else {
                    for c in s.chars() {
                        match c {
                            '&' => out.push_str("&amp;"),
                            '<' => out.push_str("&lt;"),
                            '>' => out.push_str("&gt;"),
                            '"' => out.push_str("&#34;"),
                            '\'' => out.push_str("&#39;"),
                            c => out.push(c),
                        }
                    }
                }
                i = e;
            }
        }
    }
    out.push_str(&tpl[i..]);
    Ok(out)
}
