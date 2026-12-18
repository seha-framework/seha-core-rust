//! The HTTP gateway. Fixed processing order:
//!
//! security headers → routing → CORS → quotas → authentication →
//! authorization → CSRF → query parameters → body (size, type, strict JSON,
//! schema) → handler → output checked against its schema → JSON envelope.

pub mod http;
mod pages;
pub mod support;
pub mod welcome;

pub use pages::{PAGE_COOKIE, PRE_SESSION_COOKIE, PageSessions};

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io;
use std::net::{IpAddr, TcpListener};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::config::{Config, Rate, Scope};
use crate::contract::{Access, Contract, Found, Route};
use crate::i18n::{self, t, tf};
use crate::json;
use crate::schema::{self, FieldError, Query};
use crate::value::Value;
use http::{Body, Request, Response};
use support::{ERROR, INFO, Limiter, Logger, WARN};

/// The error catalogue, the same in every core.
const CATALOGUE: [(&str, &str, u16, &str); 19] = [
    (
        "request.malformed",
        "SEHA-REQ-0001",
        400,
        "Malformed request.",
    ),
    (
        "request.param_repeated",
        "SEHA-REQ-0002",
        400,
        "Repeated query parameter.",
    ),
    (
        "request.method_denied",
        "SEHA-REQ-0003",
        405,
        "Method not allowed on this resource.",
    ),
    (
        "request.too_large",
        "SEHA-REQ-0004",
        413,
        "Request body too large.",
    ),
    (
        "request.media_type",
        "SEHA-REQ-0005",
        415,
        "Unsupported content type.",
    ),
    (
        "auth.missing",
        "SEHA-AUTH-0001",
        401,
        "Authentication required.",
    ),
    (
        "auth.invalid",
        "SEHA-AUTH-0002",
        401,
        "Invalid authentication.",
    ),
    (
        "auth.expired",
        "SEHA-AUTH-0003",
        401,
        "Authentication expired.",
    ),
    (
        "auth.revoked",
        "SEHA-AUTH-0004",
        401,
        "Authentication revoked.",
    ),
    (
        "authz.scope_missing",
        "SEHA-AUTHZ-0001",
        403,
        "Insufficient rights.",
    ),
    ("csrf.invalid", "SEHA-CSRF-0001", 403, "Invalid CSRF token."),
    (
        "cors.origin_denied",
        "SEHA-CORS-0001",
        403,
        "Origin not allowed.",
    ),
    (
        "resource.not_found",
        "SEHA-RES-0001",
        404,
        "Resource not found.",
    ),
    (
        "resource.conflict",
        "SEHA-RES-0002",
        409,
        "Conflict with the state of the resource.",
    ),
    (
        "idempotency.mismatch",
        "SEHA-IDEM-0001",
        409,
        "Idempotency key already used for another request.",
    ),
    (
        "input.invalid",
        "SEHA-VAL-0001",
        422,
        "The request contains invalid fields.",
    ),
    (
        "rate.exceeded",
        "SEHA-RATE-0001",
        429,
        "Request rate limit exceeded.",
    ),
    ("system.fault", "SEHA-SYS-0001", 500, "Internal error."),
    (
        "system.unavailable",
        "SEHA-SYS-0002",
        503,
        "Service temporarily unavailable.",
    ),
];

/// Whether kind belongs to the error catalogue.
pub fn known_kind(kind: &str) -> bool {
    lookup(kind).is_some()
}

fn lookup(kind: &str) -> Option<(&'static str, u16, &'static str)> {
    CATALOGUE
        .iter()
        .find(|e| e.0 == kind)
        .map(|e| (e.1, e.2, e.3))
}

/// An error that can be shown to the client.
#[derive(Debug, Clone, Default)]
pub struct Fail {
    pub kind: String,
    /// Empty means the catalogue default.
    pub message: String,
    pub fields: Vec<FieldError>,
    /// Internal cause, never shown outside local debug.
    pub cause: Option<String>,
    /// Seconds for the Retry-After header (429, 503); 0 for none.
    pub retry_after: u64,
}

impl Fail {
    pub fn new(kind: &str, message: &str) -> Fail {
        Fail {
            kind: kind.to_string(),
            message: message.to_string(),
            ..Fail::default()
        }
    }

    /// An internal error with its cause.
    pub fn fault(cause: impl fmt::Display) -> Fail {
        Fail::new("system.fault", "").wrap(cause)
    }

    pub fn wrap(mut self, cause: impl fmt::Display) -> Fail {
        self.cause = Some(cause.to_string());
        self
    }
}

impl fmt::Display for Fail {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.cause {
            Some(c) => write!(f, "{}: {c}", self.kind),
            None => f.write_str(&self.kind),
        }
    }
}

/// The authenticated identity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Principal {
    pub subject: String,
    pub scopes: Vec<String>,
    /// jti of the access token.
    pub token_id: String,
    /// Expiry of the access token, in seconds since the epoch.
    pub expires_at: i64,
}

impl Principal {
    pub fn has_scope(&self, s: &str) -> bool {
        self.scopes.iter().any(|x| x == s)
    }
}

/// Verifies tokens; returns a Fail of kind auth.* on failure.
pub trait Authenticator: Send + Sync {
    fn authenticate(&self, req: &Request) -> Result<Principal, Fail>;
}

/// Checks unsafe requests that carry ambient authority (a cookie); Ok when
/// the request carries none.
pub trait CsrfGuard: Send + Sync {
    fn check_csrf(&self, req: &Request, route_id: &str) -> Result<(), Fail>;
}

/// The context given to a handler. All its data is validated.
pub struct Call<'a> {
    pub route: &'a Route,
    pub trace: String,
    pub params: BTreeMap<String, String>,
    pub query: Value,
    pub input: Option<Value>,
    pub client_ip: IpAddr,
    /// None on a public route.
    pub principal: Option<Principal>,
    req: &'a Request,
    cookies: Vec<String>,
    kernel: &'a Kernel,
    /// The page session cookie, on page routes.
    page: Option<String>,
    list: Option<(String, i64)>,
}

impl Call<'_> {
    /// Adds meta.page to the response: the page size and the cursor of the
    /// next page (empty on the last page).
    pub fn paginate(&mut self, next: &str, limit: i64) {
        self.list = Some((next.to_string(), limit));
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.req.header(name)
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.req.cookie(name)
    }

    /// Adds a Set-Cookie header to a successful response.
    pub fn set_cookie(&mut self, value: impl Into<String>) {
        self.cookies.push(value.into());
    }

    pub fn request(&self) -> &Request {
        self.req
    }

    /// Checks credentials and opens a page session; wrong credentials come
    /// back as a field error on /password.
    pub fn sign_in(&mut self, email: &str, password: &str) -> Result<(), Fail> {
        let (Some(ps), Some(current)) = (&self.kernel.pages, &self.page) else {
            return Err(Fail::fault(
                "sign_in is only available on page routes with page sessions",
            ));
        };
        let sub = match ps.verify(&self.client_ip.to_string(), email, password) {
            Ok(s) => s,
            Err(e) if e.kind == "auth.invalid" => {
                return Err(Fail {
                    kind: "input.invalid".into(),
                    fields: vec![FieldError {
                        path: "/password".into(),
                        rule: "credentials",
                    }],
                    ..Fail::default()
                });
            }
            Err(e) => return Err(e),
        };
        if !current.is_empty() {
            ps.close(current).map_err(Fail::fault)?;
        }
        let value = ps.open(&sub).map_err(Fail::fault)?;
        self.set_cookie(format!(
            "{PAGE_COOKIE}={value}; Path=/; HttpOnly; Secure; SameSite=Lax"
        ));
        self.page = Some(value);
        Ok(())
    }

    /// Closes the page session and deletes its cookie.
    pub fn sign_out(&mut self) -> Result<(), Fail> {
        let (Some(ps), Some(current)) = (&self.kernel.pages, &self.page) else {
            return Err(Fail::fault(
                "sign_out is only available on page routes with page sessions",
            ));
        };
        if !current.is_empty() {
            ps.close(current).map_err(Fail::fault)?;
        }
        self.page = Some(String::new());
        self.set_cookie(format!(
            "{PAGE_COOKIE}=; Path=/; Max-Age=0; HttpOnly; Secure; SameSite=Lax"
        ));
        Ok(())
    }
}

/// Serves a call whose input is already validated.
pub type Handler = Box<dyn Fn(&mut Call) -> Result<Value, Fail> + Send + Sync>;

/// Ties together configuration, contract and handlers.
pub struct Kernel {
    cfg: Config,
    contract: Contract,
    handlers: BTreeMap<String, Handler>,
    reg_errs: Vec<String>,
    limiter: Limiter,
    log: Logger,
    origins: BTreeSet<String>,
    auth: Option<Box<dyn Authenticator>>,
    csrf: Option<Box<dyn CsrfGuard>>,
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
    root: PathBuf,
    port: u16,
    views: Option<crate::matcho::Set>,
    page_key: Vec<u8>,
    pages: Option<Box<dyn PageSessions>>,
    /// Route id -> owning unit.
    owners: BTreeMap<String, String>,
    /// This gateway's unit name.
    me: String,
    unit_token: Option<[u8; 32]>,
}

fn system_clock() -> Duration {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
}

/// Options for Kernel::boot.
pub struct Options {
    pub root: PathBuf,
    /// Default: $SEHA_ENV.
    pub env: String,
    /// Default: JSON lines on standard output.
    pub log: Option<Box<dyn io::Write + Send>>,
    /// Clock, for tests.
    pub clock: Option<Box<dyn Fn() -> Duration + Send + Sync>>,
    /// Bound on the memory of the limiter; default 200 000 keys.
    pub max_rate_keys: usize,
    /// Token shared with the units; default: $SEHA_UNIT_TOKEN.
    pub unit_token: Option<[u8; 32]>,
}

impl Options {
    pub fn new(root: &Path) -> Options {
        Options {
            root: root.to_path_buf(),
            env: String::new(),
            log: None,
            clock: None,
            max_rate_keys: 200_000,
            unit_token: None,
        }
    }
}

fn boot_err(e: impl fmt::Display) -> String {
    e.to_string()
}

impl Kernel {
    /// Loads and validates configuration and contract. Any error prevents
    /// start-up.
    pub fn boot(o: Options) -> Result<Kernel, String> {
        i18n::set_locale(i18n::project(&o.root));
        let env = if o.env.is_empty() {
            std::env::var("SEHA_ENV").unwrap_or_default()
        } else {
            o.env
        };
        crate::vault::apply(&o.root, env == "local").map_err(boot_err)?;
        let cfg = Config::load(&o.root, &env).map_err(boot_err)?;
        let mut port = u16::try_from(cfg.int("server", "port")).unwrap_or(0);
        if let Ok(p) = std::env::var("SEHA_PORT") {
            if !p.is_empty() {
                port = match p.parse::<u16>() {
                    Ok(n) if n >= 1 => n,
                    _ => return Err(tf("invalid SEHA_PORT=%q", &[&p])),
                };
            }
        }
        let contract = Contract::load(&o.root).map_err(boot_err)?;
        for r in contract.routes.values() {
            if r.idempotent {
                return Err(tf(
                    "route %s: idempotent = true is not supported by this core yet",
                    &[&r.id],
                ));
            }
        }
        let (declared, me) = crate::unit::project_units(&o.root).map_err(boot_err)?;
        let mut owners = BTreeMap::new();
        for r in contract.routes.values() {
            let owner = if r.unit.is_empty() || r.unit == "gateway" {
                me.clone()
            } else {
                r.unit.clone()
            };
            if owner != me && !declared.iter().any(|(n, _)| *n == owner) {
                return Err(tf(
                    "route %s: unit %q is not declared in seha.toml",
                    &[&r.id, &owner],
                ));
            }
            owners.insert(r.id.clone(), owner);
        }
        let remote = owners.values().any(|o| *o != me);
        let unit_token = match (remote, o.unit_token) {
            (false, _) => None,
            (true, Some(t)) => Some(t),
            (true, None) => Some(crate::unit::token_from_env().map_err(boot_err)?),
        };
        let level = cfg.str("log", "level").to_string();
        let out = o.log.unwrap_or_else(|| Box::new(io::stdout()));
        let views = pages::setup(&o.root, &contract)?;
        let mut k = Kernel {
            views,
            page_key: Vec::new(),
            pages: None,
            origins: cfg.origins.iter().cloned().collect(),
            cfg,
            contract,
            handlers: BTreeMap::new(),
            reg_errs: Vec::new(),
            limiter: Limiter::new(o.max_rate_keys),
            log: Logger::new(&level, out),
            auth: None,
            csrf: None,
            clock: o.clock.unwrap_or_else(|| Box::new(system_clock)),
            root: o.root,
            port,
            owners,
            me,
            unit_token,
        };
        let delegated: Vec<(String, String, String)> = k
            .contract
            .routes
            .values()
            .filter(|r| k.owners[&r.id] != k.me)
            .map(|r| (r.id.clone(), r.handler.clone(), k.owners[&r.id].clone()))
            .collect();
        for (id, handler, owner) in delegated {
            let h = k.delegate(&id, &owner);
            k.handlers.insert(handler, h);
        }
        Ok(k)
    }

    /// Route id -> owning unit.
    pub fn route_owners(&self) -> &BTreeMap<String, String> {
        &self.owners
    }

    /// Asks every unit given a route for its operations (waiting up to wait
    /// for each) and fails when one is unreachable or misses a route.
    pub fn check_units(&self, wait: Duration) -> Result<(), String> {
        let Some(token) = self.unit_token else {
            return Ok(());
        };
        let errs = crate::unit::check_unit_ops(
            &self.root,
            &crate::model::Set::default(),
            &self.owners,
            &self.me,
            token,
            wait,
        );
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    /// Forwards a fully checked call to the owning unit: the gateway has
    /// authenticated, authorized and validated the input; the output is
    /// validated again by the pipeline.
    fn delegate(&self, id: &str, owner: &str) -> Handler {
        let client = crate::unit::Client::new(
            crate::unit::socket_path(&self.root, owner),
            self.unit_token.unwrap_or([0; 32]),
        );
        let timeout =
            Duration::from_secs_f64((self.cfg.dur("server", "write_timeout") - 1.0).max(1.0));
        let op = id.to_string();
        Box::new(move |c: &mut Call| {
            let principal = match &c.principal {
                None => Value::Null,
                Some(p) => Value::object([
                    ("sub", Value::from(p.subject.as_str())),
                    (
                        "scopes",
                        Value::Array(p.scopes.iter().map(|s| Value::from(s.as_str())).collect()),
                    ),
                    (
                        "exp",
                        Value::from(crate::auth::codec::format_rfc3339(
                            p.expires_at * 1_000_000_000,
                        )),
                    ),
                ]),
            };
            let params = Value::Object(
                c.params
                    .iter()
                    .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
                    .collect(),
            );
            let (data, page) = client.request(crate::unit::Call {
                op: &op,
                trace: &c.trace,
                principal,
                params,
                query: c.query.clone(),
                input: c
                    .input
                    .clone()
                    .unwrap_or_else(|| Value::Object(BTreeMap::new())),
                timeout,
            })?;
            if let Some(p) = page {
                let limit = match p.get("limit") {
                    Some(Value::Int(n)) => *n,
                    _ => 0,
                };
                let next = p.get("next").and_then(Value::as_str).unwrap_or("");
                c.list = Some((next.to_string(), limit));
            }
            Ok(data)
        })
    }

    pub fn config(&self) -> &Config {
        &self.cfg
    }

    pub fn contract(&self) -> &Contract {
        &self.contract
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Attaches token verification. Without it every non-public route
    /// answers 401.
    pub fn use_authenticator(&mut self, a: Box<dyn Authenticator>) {
        self.auth = Some(a);
    }

    /// Sets the key that signs the CSRF tokens of page forms.
    pub fn use_page_key(&mut self, key: Vec<u8>) {
        self.page_key = key;
    }

    /// Attaches the signed-in sessions of HTML pages.
    pub fn use_page_sessions(&mut self, p: Box<dyn PageSessions>) {
        self.pages = Some(p);
    }

    /// Attaches CSRF protection for requests that carry cookies.
    pub fn use_csrf_guard(&mut self, g: Box<dyn CsrfGuard>) {
        self.csrf = Some(g);
    }

    /// Binds a handler to an id declared in routes.toml.
    pub fn handle<F>(&mut self, id: &str, h: F)
    where
        F: Fn(&mut Call) -> Result<Value, Fail> + Send + Sync + 'static,
    {
        if !self.contract.routes.values().any(|r| r.handler == id) {
            self.reg_errs
                .push(tf("handler %q: no route declares it", &[&id]));
        } else if self.handlers.contains_key(id) {
            self.reg_errs
                .push(tf("handler %q registered twice", &[&id]));
        } else {
            self.handlers.insert(id.to_string(), Box::new(h));
        }
    }

    /// Verifies that every route has a handler and every handler a route.
    pub fn check(&self) -> Result<(), String> {
        let mut errs = self.reg_errs.clone();
        for r in self.contract.routes.values() {
            if !self.handlers.contains_key(&r.handler) {
                errs.push(tf(
                    "route %s: handler %q is not registered",
                    &[&r.id, &r.handler],
                ));
            }
        }
        if self.views.is_some() {
            for r in self.contract.routes.values().filter(|r| r.is_page()) {
                if r.method == "POST" && self.page_key.len() < 32 {
                    errs.push(tf(
                        "route %s: page forms need a signing key (register the auth service)",
                        &[&r.id],
                    ));
                }
                if r.access != Access::Public && self.pages.is_none() {
                    errs.push(tf(
                        "route %s: pages with access %q need page sessions (register the auth service)",
                        &[&r.id, &r.access.as_str()],
                    ));
                }
            }
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    fn now(&self) -> Duration {
        (self.clock)()
    }

    /// Listens on [server] host and port until the process stops.
    pub fn serve(self) -> Result<(), String> {
        self.check()?;
        let addr = std::net::SocketAddr::new(
            self.cfg
                .str("server", "host")
                .parse()
                .map_err(|e: std::net::AddrParseError| e.to_string())?,
            self.port,
        );
        let listener = TcpListener::bind(addr).map_err(|e| e.to_string())?;
        self.listen(listener)
    }

    /// Serves an already bound listener.
    pub fn listen(self, listener: TcpListener) -> Result<(), String> {
        self.check()?;
        self.check_units(Duration::from_secs(10))
            .map_err(|e| tf("start refused:\n%v", &[&e]))?;
        for r in self.contract.routes.values() {
            if r.access == Access::Public {
                self.log.log(
                    INFO,
                    "public route",
                    &[
                        ("route", Value::from(r.id.as_str())),
                        ("reason", Value::from(r.public_reason.as_str())),
                    ],
                );
            }
        }
        if self.auth.is_none() {
            self.log.log(
                WARN,
                "no authenticator attached: every non-public route answers 401",
                &[],
            );
        }
        let local = listener.local_addr().map_err(|e| e.to_string())?;
        self.log.log(
            INFO,
            "server started",
            &[
                ("address", Value::from(format!("http://{local}"))),
                ("env", Value::from(self.cfg.env.as_str())),
                ("routes", Value::Int(self.contract.routes.len() as i64)),
            ],
        );
        let secs = |k: &str, d: f64| {
            let v = self.cfg.dur("server", k);
            Duration::from_secs_f64(if v > 0.0 { v } else { d })
        };
        let limits = http::Limits {
            body_limit: self.cfg.size("server", "body_limit").unwrap_or(1 << 20),
            read_timeout: secs("read_timeout", 10.0),
            write_timeout: secs("write_timeout", 10.0),
            idle: Duration::from_secs(60),
        };
        let k = Arc::new(self);
        let sweeper = Arc::clone(&k);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_secs(60));
                sweeper.limiter.sweep(sweeper.now().as_nanos() as u64);
            }
        });
        http::serve(listener, 32, limits, move |req| k.respond(req)).map_err(|e| e.to_string())
    }

    /// Runs the whole pipeline for one request.
    pub fn respond(&self, req: &Request) -> Response {
        let start = self.now();
        let trace = support::new_trace(start.as_millis() as u64);
        let mut w = Response::default();
        self.security_headers(&mut w);
        w.set("Seha-Trace", trace.clone());
        let ip = support::client_ip(
            req.peer,
            &req.header_values("x-forwarded-for"),
            &self.cfg.proxies,
        );
        let mut route_id = "-".to_string();
        let page = self.views.is_some() && !is_api_path(req.path());
        let run = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.pipeline(req, &mut w, &trace, ip, &mut route_id)
        }));
        if let Err(p) = run {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            self.log.log(
                ERROR,
                "panic in handler",
                &[
                    ("trace", Value::from(trace.as_str())),
                    ("route", Value::from(route_id.as_str())),
                    ("panic", Value::from(msg.as_str())),
                ],
            );
            w = Response::default();
            self.security_headers(&mut w);
            w.set("Seha-Trace", trace.clone());
            let e = Fail::fault(format!("panic: {msg}"));
            if page {
                self.fail_page(&mut w, req, &trace, e);
            } else {
                self.fail(&mut w, &trace, e);
            }
        }
        let ms = self.now().saturating_sub(start).as_millis() as i64;
        self.log.log(
            INFO,
            "request",
            &[
                ("trace", Value::from(trace.as_str())),
                ("method", Value::from(req.method.as_str())),
                ("route", Value::from(route_id.as_str())),
                ("status", Value::Int(i64::from(w.status))),
                ("duration_ms", Value::Int(ms)),
                ("ip", Value::from(ip.to_string())),
            ],
        );
        w
    }

    fn security_headers(&self, w: &mut Response) {
        w.set(
            "Content-Security-Policy",
            "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        );
        if self.cfg.bool("security", "hsts") {
            let mut v = "max-age=63072000; includeSubDomains".to_string();
            if self.cfg.bool("security", "hsts_preload") {
                v += "; preload";
            }
            w.set("Strict-Transport-Security", v);
        }
        w.set("X-Frame-Options", "DENY");
        w.set("X-Content-Type-Options", "nosniff");
        w.set("Referrer-Policy", "no-referrer");
        w.set(
            "Permissions-Policy",
            "accelerometer=(), camera=(), geolocation=(), microphone=(), payment=(), usb=()",
        );
        w.set("Cross-Origin-Opener-Policy", "same-origin");
        w.set("Cross-Origin-Resource-Policy", "same-origin");
        w.set("Cache-Control", "no-store");
    }

    /// Answers GET / in the local environment, to a loopback peer, when no
    /// page claims "/".
    fn serve_welcome(&self, req: &Request, w: &mut Response) -> bool {
        if self.cfg.env != "local"
            || req.path() != "/"
            || !matches!(req.method.as_str(), "GET" | "HEAD")
            || !req.peer.to_canonical().is_loopback()
            || matches!(self.contract.find("GET", "/"), Found::Route(..))
        {
            return false;
        }
        let routes: Vec<welcome::Route> = self
            .contract
            .routes
            .values()
            .map(|r| welcome::Route {
                method: r.method.clone(),
                path: r.path.clone(),
                access: r.access.as_str().to_string(),
                id: r.id.clone(),
            })
            .collect();
        let project = crate::toml::load(&self.root.join("seha.toml"))
            .ok()
            .and_then(|m| {
                m.get("project")
                    .and_then(|p| p.get("name"))
                    .and_then(|v| v.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| {
                self.root
                    .file_name()
                    .map(|n| n.to_string_lossy().into_owned())
                    .unwrap_or_default()
            });
        let page = welcome::page(
            req.header("accept-language").unwrap_or(""),
            &project,
            req.header("host").unwrap_or(""),
            "Rust",
            "rust",
            self.cfg.int("password", "min_length"),
            self.contract.routes.contains_key("auth.login"),
            self.contract.routes.contains_key("auth.register"),
            &routes,
        );
        let Ok(page) = page else {
            return false;
        };
        w.status = 200;
        w.set("Content-Security-Policy", welcome::csp());
        w.set("Content-Type", "text/html; charset=utf-8");
        if req.method == "GET" {
            w.body = page.into_bytes();
        }
        true
    }

    fn local_same_origin(&self, req: &Request, origin: &str) -> bool {
        let host = req.header("host").unwrap_or("");
        if self.cfg.env != "local" || !req.peer.to_canonical().is_loopback() {
            return false;
        }
        if origin != format!("http://{host}") {
            return false;
        }
        let Some((h, port)) = host.rsplit_once(':') else {
            return false;
        };
        if port.parse::<u16>().is_err() && !port.is_empty() {
            return false;
        }
        let h = h.trim_start_matches('[').trim_end_matches(']');
        h == "localhost" || h.parse::<IpAddr>().is_ok_and(|a| a.is_loopback())
    }

    fn pipeline(
        &self,
        req: &Request,
        w: &mut Response,
        trace: &str,
        ip: IpAddr,
        route_id: &mut String,
    ) {
        if self.serve_welcome(req, w) {
            *route_id = "local.welcome".into();
            return;
        }
        let page = self.views.is_some() && !is_api_path(req.path());
        if page && req.path().starts_with("/assets/") {
            *route_id = "assets".into();
            return self.serve_asset(req, w, trace);
        }
        if page {
            match self.contract.find(&req.method, req.path()) {
                Found::Route(r, p) if r.is_page() => {
                    *route_id = r.id.clone();
                    return self.serve_page(req, w, r, p, trace, ip);
                }
                Found::Route(..) => {}
                Found::OtherMethods(allowed) => {
                    w.set("Allow", allowed.join(", "));
                    return self.fail_page(w, req, trace, Fail::new("request.method_denied", ""));
                }
                Found::None => {
                    return self.fail_page(w, req, trace, Fail::new("resource.not_found", ""));
                }
            }
        }
        let found = self.contract.find(&req.method, req.path());
        let origin = req.header("origin").unwrap_or("");
        if req.method == "OPTIONS"
            && !origin.is_empty()
            && req.header("access-control-request-method").is_some()
        {
            self.preflight(req, w, trace, origin);
            return;
        }
        let (route, params) = match found {
            Found::Route(r, p) => (r, p),
            Found::OtherMethods(allowed) => {
                w.set("Allow", allowed.join(", "));
                return self.fail(w, trace, Fail::new("request.method_denied", ""));
            }
            Found::None => return self.fail(w, trace, Fail::new("resource.not_found", "")),
        };
        *route_id = route.id.clone();

        if !origin.is_empty() {
            w.add("Vary", "Origin");
            if !self.origins.contains(origin) && !self.local_same_origin(req, origin) {
                return self.fail(w, trace, Fail::new("cors.origin_denied", ""));
            }
            w.set("Access-Control-Allow-Origin", origin);
            w.set("Access-Control-Allow-Credentials", "true");
            w.set(
                "Access-Control-Expose-Headers",
                "Seha-Trace, RateLimit, RateLimit-Policy, Retry-After",
            );
        }

        let ipk = ip.to_string();
        if let Some(rate) = self.cfg.rate("rate", "global") {
            if !self.allow(w, trace, "global", &ipk, rate) {
                return;
            }
        }
        let route_rate = self.route_rate(route);
        if let Some(rate) = route_rate.filter(|r| r.scope != Scope::User) {
            if !self.allow(w, trace, &route.id, &ipk, rate) {
                return;
            }
        }

        let mut principal = None;
        if route.access != Access::Public {
            let p = match self.authenticate(req) {
                Ok(p) => p,
                Err(e) => return self.fail(w, trace, e),
            };
            if let Some(rate) = self.cfg.rate("rate", "authenticated") {
                if !self.allow(w, trace, "authenticated", &format!("u:{}", p.subject), rate) {
                    return;
                }
            }
            if route.scopes.iter().any(|s| !p.has_scope(s)) {
                return self.fail(w, trace, Fail::new("authz.scope_missing", ""));
            }
            principal = Some(p);
        }

        if let Some(g) = &self.csrf {
            if req.method != "GET" {
                if let Err(e) = g.check_csrf(req, &route.id) {
                    return self.fail(w, trace, e);
                }
            }
        }

        let query = match schema::coerce_query(route.query.as_ref(), &parse_query(req.raw_query()))
        {
            Query::Ok(v) => v,
            Query::Repeated => return self.fail(w, trace, Fail::new("request.param_repeated", "")),
            Query::Invalid(fields) => {
                return self.fail(
                    w,
                    trace,
                    Fail {
                        kind: "input.invalid".into(),
                        fields,
                        ..Fail::default()
                    },
                );
            }
        };

        if let Some(rate) = route_rate.filter(|r| r.scope == Scope::User) {
            let key = principal
                .as_ref()
                .map_or_else(|| ipk.clone(), |p| format!("u:{}", p.subject));
            if !self.allow(w, trace, &route.id, &key, rate) {
                return;
            }
        }

        let input = match self.read_body(req, route) {
            Ok(v) => v,
            Err(e) => return self.fail(w, trace, e),
        };

        let Some(handler) = self.handlers.get(&route.handler) else {
            return self.fail(w, trace, Fail::fault("no handler"));
        };
        let mut call = Call {
            route,
            trace: trace.to_string(),
            params,
            query,
            input,
            client_ip: ip,
            principal,
            req,
            cookies: Vec::new(),
            kernel: self,
            page: None,
            list: None,
        };
        let data = match handler(&mut call) {
            Ok(d) => d,
            Err(e) => return self.fail(w, trace, e),
        };
        let out = match route.output.validate(&data) {
            Ok(v) => v,
            Err(ferrs) => {
                let cause = ferrs
                    .iter()
                    .map(|f| format!("{}:{}", f.path, f.rule))
                    .collect::<Vec<_>>()
                    .join(", ");
                self.log.log(
                    ERROR,
                    "output contract violated",
                    &[
                        ("trace", Value::from(trace)),
                        ("route", Value::from(route.id.as_str())),
                        ("error", Value::from(cause.as_str())),
                    ],
                );
                return self.fail(w, trace, Fail::fault(cause));
            }
        };
        let mut body = envelope(&[("ok", Value::Bool(true)), ("data", out)], trace);
        if let Some((next, limit)) = &call.list {
            match page_meta(next, *limit) {
                Ok(p) => {
                    if let Value::Object(m) = &mut body {
                        if let Some(Value::Object(meta)) = m.get_mut("meta") {
                            meta.insert("page".to_string(), p);
                        }
                    }
                }
                Err(e) => {
                    self.log.log(
                        ERROR,
                        "invalid page",
                        &[
                            ("trace", Value::from(trace)),
                            ("route", Value::from(route.id.as_str())),
                            ("error", Value::from(e)),
                        ],
                    );
                    return self.fail(w, trace, Fail::fault(e));
                }
            }
        }
        for c in call.cookies {
            w.add("Set-Cookie", c);
        }
        write_json(w, route.status, &body);
    }

    fn route_rate(&self, r: &Route) -> Option<Rate> {
        r.rate.or_else(|| {
            if r.id.starts_with("auth.") {
                self.cfg.rate("rate", "auth")
            } else {
                None
            }
        })
    }

    /// Counts one request against a quota and sets the RateLimit headers.
    fn allow(&self, w: &mut Response, trace: &str, name: &str, key: &str, rate: Rate) -> bool {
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
            format!("{};q={};w={}", json::quote(name), rate.count, rate.period_s),
        );
        w.set(
            "RateLimit",
            format!(
                "{};r={};t={}",
                json::quote(name),
                d.remaining,
                ceil(d.reset)
            ),
        );
        if d.allowed {
            return true;
        }
        w.set("Retry-After", ceil(d.retry_after).max(1).to_string());
        self.fail(w, trace, Fail::new("rate.exceeded", ""));
        false
    }

    fn authenticate(&self, req: &Request) -> Result<Principal, Fail> {
        let Some(a) = &self.auth else {
            if req.header("authorization").is_none() && req.cookies().is_empty() {
                return Err(Fail::new("auth.missing", ""));
            }
            return Err(Fail::new("auth.invalid", ""));
        };
        a.authenticate(req).map_err(|e| {
            if e.kind.starts_with("auth.") {
                e
            } else {
                Fail::new("auth.invalid", "").wrap(e)
            }
        })
    }

    fn read_body(&self, req: &Request, route: &Route) -> Result<Option<Value>, Fail> {
        let Some(input) = &route.input else {
            return match &req.body {
                Body::Bytes(b) if b.is_empty() => Ok(None),
                _ => Err(Fail::new(
                    "request.malformed",
                    "This route accepts no body.",
                )),
            };
        };
        if !json_media_type(req.header("content-type").unwrap_or("")) {
            return Err(Fail::new("request.media_type", ""));
        }
        let body = match &req.body {
            Body::TooLarge => return Err(Fail::new("request.too_large", "")),
            Body::Bytes(b) => b,
        };
        let depth = usize::try_from(self.cfg.int("server", "json_max_depth"))
            .ok()
            .filter(|d| *d > 0)
            .unwrap_or(32);
        let v = json::decode_depth(body, depth)
            .map_err(|e| Fail::new("request.malformed", "").wrap(e))?;
        input.validate(&v).map(Some).map_err(|fields| Fail {
            kind: "input.invalid".into(),
            fields,
            ..Fail::default()
        })
    }

    fn preflight(&self, req: &Request, w: &mut Response, trace: &str, origin: &str) {
        w.add("Vary", "Origin");
        w.add("Vary", "Access-Control-Request-Method");
        w.add("Vary", "Access-Control-Request-Headers");
        if !self.origins.contains(origin) {
            return self.fail(w, trace, Fail::new("cors.origin_denied", ""));
        }
        let want = req.header("access-control-request-method").unwrap_or("");
        match self.contract.find(want, req.path()) {
            Found::Route(..) => {}
            Found::OtherMethods(_) => {
                return self.fail(w, trace, Fail::new("request.method_denied", ""));
            }
            Found::None => return self.fail(w, trace, Fail::new("resource.not_found", "")),
        }
        const ALLOWED: [&str; 4] = [
            "authorization",
            "content-type",
            "idempotency-key",
            "seha-csrf",
        ];
        for h in req
            .header("access-control-request-headers")
            .unwrap_or("")
            .split(',')
        {
            let h = h.trim().to_ascii_lowercase();
            if !h.is_empty() && !ALLOWED.contains(&h.as_str()) {
                let msg = tf("Header not allowed: %s", &[&h]);
                return self.fail(w, trace, Fail::new("cors.origin_denied", &msg));
            }
        }
        w.set("Access-Control-Allow-Origin", origin);
        w.set("Access-Control-Allow-Credentials", "true");
        w.set("Access-Control-Allow-Methods", want);
        w.set(
            "Access-Control-Allow-Headers",
            "Authorization, Content-Type, Idempotency-Key, Seha-CSRF",
        );
        w.set("Access-Control-Max-Age", "600");
        w.status = 204;
    }

    /// Writes the JSON error envelope.
    pub fn fail(&self, w: &mut Response, trace: &str, e: Fail) {
        let (e, (code, status, default)) = match lookup(&e.kind) {
            Some(en) => (e, en),
            None => {
                self.log.log(
                    ERROR,
                    "unknown error kind",
                    &[
                        ("trace", Value::from(trace)),
                        ("kind", Value::from(e.kind.as_str())),
                    ],
                );
                let cause = e.to_string();
                (
                    Fail::fault(cause),
                    lookup("system.fault").expect("catalogue"),
                )
            }
        };
        let msg = if e.message.is_empty() || status >= 500 {
            default
        } else {
            e.message.as_str()
        };
        let mut body = BTreeMap::new();
        body.insert("code".to_string(), Value::from(code));
        body.insert("kind".to_string(), Value::from(e.kind.as_str()));
        body.insert("message".to_string(), Value::from(t(msg)));
        if !e.fields.is_empty() {
            body.insert(
                "fields".to_string(),
                Value::Array(e.fields.iter().map(FieldError::to_value).collect()),
            );
        }
        if e.retry_after > 0 {
            w.set("Retry-After", e.retry_after.to_string());
        }
        if status >= 500 {
            let cause = e.cause.clone().unwrap_or_else(|| "<nil>".to_string());
            self.log.log(
                ERROR,
                "server error",
                &[
                    ("trace", Value::from(trace)),
                    ("cause", Value::from(cause.as_str())),
                ],
            );
            if self.cfg.env == "local" && self.cfg.bool("server", "debug") {
                if let Some(c) = &e.cause {
                    body.insert("debug".to_string(), Value::from(c.as_str()));
                }
            }
        }
        write_json(
            w,
            status,
            &envelope(
                &[("ok", Value::Bool(false)), ("error", Value::Object(body))],
                trace,
            ),
        );
    }
}

/// Checks a page set by a handler before it leaves the server.
fn page_meta(next: &str, limit: i64) -> Result<Value, &'static str> {
    if !(1..=100).contains(&limit) {
        return Err("page limit out of range 1..100");
    }
    if next.len() > 512
        || !next
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_' || c == b'.')
    {
        return Err("page cursor outside base64url and '.'");
    }
    let mut m = BTreeMap::new();
    m.insert("limit".to_string(), Value::from(limit));
    if !next.is_empty() {
        m.insert("next".to_string(), Value::from(next));
    }
    Ok(Value::Object(m))
}

fn envelope(fields: &[(&str, Value)], trace: &str) -> Value {
    let mut m: BTreeMap<String, Value> = fields
        .iter()
        .map(|(k, v)| (k.to_string(), v.clone()))
        .collect();
    let mut meta = BTreeMap::new();
    meta.insert("trace".to_string(), Value::from(trace));
    m.insert("meta".to_string(), Value::Object(meta));
    Value::Object(m)
}

/// The body Go's json.Encoder writes: HTML-safe, newline at the end.
pub fn write_json(w: &mut Response, status: u16, v: &Value) {
    let mut body = json::encode(v);
    body.push('\n');
    w.status = status;
    w.set("Content-Type", "application/json; charset=utf-8");
    w.body = body.into_bytes();
}

/// Only application/json, with at most charset=utf-8.
pub fn json_media_type(v: &str) -> bool {
    let mut parts = v.split(';');
    if !parts
        .next()
        .unwrap_or("")
        .trim()
        .eq_ignore_ascii_case("application/json")
    {
        return false;
    }
    let mut seen = false;
    for p in parts {
        let p = p.trim();
        if p.is_empty() {
            continue;
        }
        let Some((k, v)) = p.split_once('=') else {
            return false;
        };
        let v = v.trim();
        let v = v
            .strip_prefix('"')
            .and_then(|x| x.strip_suffix('"'))
            .unwrap_or(v);
        if seen || !k.trim().eq_ignore_ascii_case("charset") || !v.eq_ignore_ascii_case("utf-8") {
            return false;
        }
        seen = true;
    }
    true
}

fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'%' => {
                let h = s.get(i + 1..i + 3)?;
                if !h.bytes().all(|c| c.is_ascii_hexdigit()) {
                    return None;
                }
                out.push(u8::from_str_radix(h, 16).ok()?);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8(out).ok()
}

/// Query parameters in request order; malformed pairs are dropped, as Go's
/// url.Values does.
pub fn parse_query(q: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in q.split('&') {
        if pair.is_empty() || pair.contains(';') {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if let (Some(k), Some(v)) = (unescape(k), unescape(v)) {
            out.entry(k).or_default().push(v);
        }
    }
    out
}

/// A path under /v<N>/, answered in JSON.
pub fn is_api_path(p: &str) -> bool {
    let first = p
        .strip_prefix('/')
        .unwrap_or(p)
        .split('/')
        .next()
        .unwrap_or("");
    first.len() > 1 && first.starts_with('v') && first[1..].bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn media_types() {
        for ok in [
            "application/json",
            "Application/JSON; charset=UTF-8",
            "application/json;charset=\"utf-8\"",
        ] {
            assert!(json_media_type(ok), "{ok}");
        }
        for bad in [
            "",
            "text/plain",
            "application/json; charset=latin1",
            "application/json; x=1",
            "application/json; charset=utf-8; charset=utf-8",
        ] {
            assert!(!json_media_type(bad), "{bad}");
        }
    }

    #[test]
    fn queries() {
        let q = parse_query("a=1&a=2&b=x+y&c=%zz&d;e=1&=&f");
        assert_eq!(q["a"], ["1", "2"]);
        assert_eq!(q["b"], ["x y"]);
        assert_eq!(q["f"], [""]);
        assert!(!q.contains_key("c") && !q.contains_key("d"));
    }
}
