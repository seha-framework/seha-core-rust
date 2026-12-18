//! Unit protocol v1: length-prefixed JSON frames over a Unix socket, after a
//! mutual handshake on a token handed out by `lode run`. The server serves
//! operations (among them the repositories of the project's models) to the
//! gateway; the client is the gateway's side.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::auth::codec::{hex, unhex, url_decode, url_encode};
use crate::gateway::Fail;
use crate::json;
use crate::model::Set;
use crate::repo::{Db, Repo, Row, Store};
use crate::schema::{FieldError, Schema};
use crate::value::Value;

pub const VERSION: i64 = 1;
pub const MAX_FRAME: usize = 1 << 20;
pub const TOKEN_ENV: &str = "SEHA_UNIT_TOKEN";
const HANDSHAKE: Duration = Duration::from_secs(2);
const MAX_DEADLINE_MS: i64 = 60_000;

/// The unit token of this process, from SEHA_UNIT_TOKEN.
pub fn token_from_env() -> Result<[u8; 32], String> {
    let raw = crate::vault::var(TOKEN_ENV).unwrap_or_default();
    let ok = raw.len() == 43
        && raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    match url_decode(&raw) {
        Some(b) if ok && b.len() == 32 => Ok(b.try_into().expect("32 bytes")),
        _ => Err("SEHA_UNIT_TOKEN must be 32 bytes, base64url".to_string()),
    }
}

/// The socket of a unit: var/run/<name>.sock under the project root.
pub fn socket_path(root: &Path, unit: &str) -> PathBuf {
    root.join("var").join("run").join(format!("{unit}.sock"))
}

fn mac(token: &[u8], role: &str, nonce: &[u8]) -> Hmac<Sha256> {
    let mut m = Hmac::<Sha256>::new_from_slice(token).expect("any key length");
    m.update(b"seha-unit/");
    m.update(role.as_bytes());
    m.update(nonce);
    m
}

fn proof(token: &[u8], role: &str, nonce: &[u8]) -> String {
    hex(&mac(token, role, nonce).finalize().into_bytes())
}

fn proof_ok(token: &[u8], role: &str, nonce: &[u8], got: Option<&Value>) -> bool {
    let Some(raw) = got.and_then(Value::as_str).and_then(unhex) else {
        return false;
    };
    mac(token, role, nonce).verify_slice(&raw).is_ok()
}

fn write_frame(s: &mut UnixStream, v: &Value) -> std::io::Result<()> {
    let body = json::compact(v);
    if body.is_empty() || body.len() > MAX_FRAME {
        return Err(std::io::Error::other("frame too large"));
    }
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body.as_bytes());
    s.write_all(&out)
}

fn read_frame(s: &mut UnixStream) -> std::io::Result<BTreeMap<String, Value>> {
    let mut n = [0u8; 4];
    s.read_exact(&mut n)?;
    let n = u32::from_be_bytes(n) as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(std::io::Error::other("bad frame length"));
    }
    let mut body = vec![0u8; n];
    s.read_exact(&mut body)?;
    match json::decode(&body) {
        Ok(Value::Object(m)) => Ok(m),
        _ => Err(std::io::Error::other("bad frame")),
    }
}

/// A call received from the gateway. The input was validated by the gateway
/// and, when the operation declares a schema, again here.
pub struct Request {
    pub op: String,
    pub trace: String,
    /// None when the call carries no principal.
    pub subject: Option<String>,
    pub scopes: Vec<String>,
    pub params: BTreeMap<String, String>,
    pub query: Value,
    pub input: Value,
    page: Option<(String, i64)>,
}

impl Request {
    fn from_message(m: &BTreeMap<String, Value>) -> Result<Request, Fail> {
        let mut params = BTreeMap::new();
        if let Some(Value::Object(p)) = m.get("params") {
            for (k, v) in p {
                let Some(v) = v.as_str() else {
                    return Err(Fail::new("request.malformed", "invalid params"));
                };
                params.insert(k.clone(), v.to_string());
            }
        }
        let p = m.get("principal").and_then(Value::as_object);
        let subject = p
            .and_then(|p| p.get("sub"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let scopes = p
            .and_then(|p| p.get("scopes"))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();
        let text = |k: &str| {
            m.get(k)
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string()
        };
        Ok(Request {
            op: text("op"),
            trace: text("trace"),
            subject,
            scopes,
            params,
            query: match m.get("query") {
                Some(q @ Value::Object(_)) => q.clone(),
                _ => Value::Object(BTreeMap::new()),
            },
            input: m.get("input").cloned().unwrap_or(Value::Null),
            page: None,
        })
    }

    /// Adds meta.page to the response: the page size and the cursor of the
    /// next page (empty on the last page).
    pub fn paginate(&mut self, next: &str, limit: i64) {
        self.page = Some((next.to_string(), limit));
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn require_scope(&self, scope: &str) -> Result<(), Fail> {
        if self.has_scope(scope) {
            Ok(())
        } else {
            Err(Fail::new("authz.scope_missing", "missing scope"))
        }
    }

    pub fn require_subject(&self) -> Result<&str, Fail> {
        self.subject
            .as_deref()
            .ok_or_else(|| Fail::new("auth.missing", "authentication required"))
    }
}

/// One operation: the call in, data out.
pub type Handler = Box<dyn Fn(&mut Request) -> Result<Value, Fail> + Send + Sync>;

/// Serves operations to an authenticated gateway.
pub struct Server {
    token: [u8; 32],
    handlers: BTreeMap<String, (Handler, Option<Schema>)>,
}

impl Server {
    pub fn new(token: [u8; 32]) -> Server {
        Server {
            token,
            handlers: BTreeMap::new(),
        }
    }

    /// Registers f for op; the input is validated again against input.
    pub fn handle(
        &mut self,
        op: &str,
        f: impl Fn(&mut Request) -> Result<Value, Fail> + Send + Sync + 'static,
        input: Option<Schema>,
    ) {
        self.handlers.insert(op.to_string(), (Box::new(f), input));
    }

    pub fn operations(&self) -> Vec<String> {
        self.handlers.keys().cloned().collect()
    }

    /// Serves model:<m>.find|list|create|update|delete for the models of
    /// contract/models/ that name this unit. List cursors are signed with the
    /// project's key ring. Without db, the database comes from SEHA_DB_DRIVER
    /// and SEHA_DB_URL, which `lode run` sets.
    pub fn serve_models(
        &mut self,
        root: &Path,
        unit: &str,
        db: Option<Arc<dyn Db>>,
    ) -> Result<Vec<String>, String> {
        let set = Set::load(root).map_err(|e| e.to_string())?;
        let mine: Vec<String> = set
            .0
            .iter()
            .filter(|(_, m)| m.unit == unit)
            .map(|(n, _)| n.clone())
            .collect();
        if mine.is_empty() {
            return Ok(mine);
        }
        let env = std::env::var("SEHA_ENV")
            .ok()
            .filter(|e| !e.is_empty())
            .unwrap_or_else(|| "local".to_string());
        let cfg = crate::config::Config::load(root, &env).map_err(|e| e.to_string())?;
        let dir = cfg.str("tokens", "key_dir");
        let dir = if Path::new(dir).is_absolute() {
            PathBuf::from(dir)
        } else {
            root.join(dir)
        };
        let key = crate::auth::keys::load(&dir)?.derive("page-cursor");
        let db = match db {
            Some(d) => d,
            None => db_from_env(root)?,
        };
        for m in &mine {
            let repo = Repo::new(&set, m, db.clone(), &key)?;
            let schema = |kind: &str| -> Result<Schema, String> {
                let v = set.schema(m, kind).map_err(|e| e.to_string())?;
                Schema::compile(json::compact(&v).as_bytes()).map_err(|e| e.to_string())
            };
            self.model_ops(Arc::new(repo), schema("create")?, schema("update")?);
        }
        Ok(mine)
    }

    fn model_ops(&mut self, repo: Arc<Repo>, create: Schema, update: Schema) {
        let prefix = format!("model:{}.", repo.name());
        let (create, update) = (Arc::new(create), Arc::new(update));
        let r = repo.clone();
        self.handle(
            &format!("{prefix}find"),
            move |q| {
                r.find(&ident(payload(q, &["id"])?.get("id"))?)
                    .map(Value::Object)
            },
            None,
        );
        let r = repo.clone();
        self.handle(
            &format!("{prefix}list"),
            move |q| {
                let p = payload(q, &["filter", "order", "desc", "cursor", "limit"])?;
                let filter = match p.get("filter") {
                    Some(Value::Object(f)) => f.clone(),
                    _ => BTreeMap::new(),
                };
                let s = |k: &str| p.get(k).and_then(Value::as_str).unwrap_or_default();
                let desc = p.get("desc").and_then(Value::as_bool).unwrap_or(false);
                let limit = p.get("limit").and_then(Value::as_int).unwrap_or(0);
                let (rows, next) = r.list(&filter, s("order"), desc, s("cursor"), limit)?;
                Ok(Value::object([
                    (
                        "items",
                        Value::Array(rows.into_iter().map(Value::Object).collect()),
                    ),
                    ("next", Value::Str(next)),
                ]))
            },
            None,
        );
        let r = repo.clone();
        self.handle(
            &format!("{prefix}create"),
            move |q| {
                let p = payload(q, &["input", "fixed"])?;
                let input = checked(&create, p.get("input"))?;
                let fixed = match p.get("fixed") {
                    Some(Value::Object(f)) => f.clone(),
                    _ => BTreeMap::new(),
                };
                r.create(&input, &fixed).map(Value::Object)
            },
            None,
        );
        let r = repo.clone();
        self.handle(
            &format!("{prefix}update"),
            move |q| {
                let p = payload(q, &["id", "input"])?;
                let input = checked(&update, p.get("input"))?;
                r.update(&ident(p.get("id"))?, &input).map(Value::Object)
            },
            None,
        );
        self.handle(
            &format!("{prefix}delete"),
            move |q| {
                repo.delete(&ident(payload(q, &["id"])?.get("id"))?)
                    .map(Value::Object)
            },
            None,
        );
    }

    /// Listens on path (owner-only directory, 0600 socket) until the process ends.
    pub fn serve(self, path: &Path) -> Result<(), String> {
        let dir = path.parent().ok_or("socket path has no directory")?;
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        let st = std::fs::symlink_metadata(dir).map_err(|e| e.to_string())?;
        if st.file_type().is_symlink() || st.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "{} must be a directory with mode 0700",
                dir.display()
            ));
        }
        if std::fs::symlink_metadata(path).is_ok() {
            std::fs::remove_file(path).map_err(|e| e.to_string())?;
        }
        let l = UnixListener::bind(path).map_err(|e| format!("{}: {e}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .map_err(|e| e.to_string())?;
        let me = Arc::new(self);
        let mut pause = Duration::ZERO;
        for s in l.incoming() {
            let s = match s {
                Ok(s) => {
                    pause = Duration::ZERO;
                    s
                }
                Err(_) => {
                    pause = crate::gateway::http::accept_pause(pause);
                    std::thread::sleep(pause);
                    continue;
                }
            };
            let me = me.clone();
            std::thread::spawn(move || me.connection(s));
        }
        Ok(())
    }

    fn connection(&self, mut s: UnixStream) {
        let mut nonce = [0u8; 32];
        crate::gateway::support::random(&mut nonce);
        let hello = (|| -> std::io::Result<bool> {
            s.set_read_timeout(Some(HANDSHAKE))?;
            s.set_write_timeout(Some(HANDSHAKE))?;
            write_frame(
                &mut s,
                &Value::object([
                    ("t", Value::from("challenge")),
                    ("v", Value::Int(VERSION)),
                    ("nonce", Value::Str(url_encode(&nonce))),
                ]),
            )?;
            let m = read_frame(&mut s)?;
            if m.get("t").and_then(Value::as_str) != Some("hello")
                || !proof_ok(&self.token, "gateway", &nonce, m.get("proof"))
            {
                return Ok(false);
            }
            write_frame(
                &mut s,
                &Value::object([
                    ("t", Value::from("ready")),
                    ("proof", Value::Str(proof(&self.token, "unit", &nonce))),
                ]),
            )?;
            s.set_read_timeout(None)?;
            s.set_write_timeout(None)?;
            Ok(true)
        })();
        if !matches!(hello, Ok(true)) {
            return;
        }
        while let Ok(m) = read_frame(&mut s) {
            let id = match m.get("id") {
                Some(Value::Int(i)) => *i,
                _ => return,
            };
            let out = match m.get("t").and_then(Value::as_str) {
                Some("call") => self.dispatch(id, &m),
                Some("ops") => Value::object([
                    ("t", Value::from("ops")),
                    ("id", Value::Int(id)),
                    (
                        "ops",
                        Value::Array(self.operations().into_iter().map(Value::Str).collect()),
                    ),
                ]),
                _ => return,
            };
            let sent = write_frame(&mut s, &out).or_else(|_| {
                write_frame(
                    &mut s,
                    &result(id, Err(Fail::new("system.fault", "unserializable result"))),
                )
            });
            if sent.is_err() {
                return;
            }
        }
    }

    fn dispatch(&self, id: i64, m: &BTreeMap<String, Value>) -> Value {
        let op = m.get("op").and_then(Value::as_str).unwrap_or_default();
        let Some((h, schema)) = self.handlers.get(op) else {
            return result(
                id,
                Err(Fail::new("resource.not_found", "unknown operation")),
            );
        };
        match m.get("deadline_ms") {
            Some(Value::Int(d)) if *d > 0 && *d <= MAX_DEADLINE_MS => {}
            _ => return result(id, Err(Fail::new("request.malformed", "invalid deadline"))),
        }
        let mut req = match Request::from_message(m) {
            Ok(r) => r,
            Err(f) => return result(id, Err(f)),
        };
        if let Some(s) = schema {
            match s.validate(&req.input) {
                Ok(clean) => req.input = clean,
                Err(fields) => {
                    let mut f = Fail::new("input.invalid", "invalid input");
                    f.fields = fields;
                    return result(id, Err(f));
                }
            }
        }
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(&mut req)));
        let r = caught.unwrap_or_else(|_| {
            eprintln!("seha unit: handler {op} failed");
            Err(Fail::new("system.fault", "unit handler failed"))
        });
        let mut out = result(id, r);
        if let (Some((next, limit)), Value::Object(o)) = (&req.page, &mut out) {
            if o.get("ok") == Some(&Value::Bool(true)) {
                let mut p = BTreeMap::from([("limit".to_string(), Value::Int(*limit))]);
                if !next.is_empty() {
                    p.insert("next".to_string(), Value::Str(next.clone()));
                }
                o.insert("page".to_string(), Value::Object(p));
            }
        }
        out
    }
}

fn result(id: i64, r: Result<Value, Fail>) -> Value {
    match r {
        Ok(data) => Value::object([
            ("t", Value::from("result")),
            ("id", Value::Int(id)),
            ("ok", Value::Bool(true)),
            ("data", data),
        ]),
        Err(f) => {
            if f.kind == "system.fault" {
                if let Some(c) = &f.cause {
                    eprintln!("seha unit: {c}");
                }
            }
            let mut e = BTreeMap::from([
                ("kind".to_string(), Value::Str(f.kind.clone())),
                (
                    "message".to_string(),
                    Value::Str(if f.message.is_empty() {
                        f.kind.clone()
                    } else {
                        f.message.clone()
                    }),
                ),
            ]);
            if !f.fields.is_empty() {
                e.insert(
                    "fields".to_string(),
                    Value::Array(f.fields.iter().map(FieldError::to_value).collect()),
                );
            }
            Value::object([
                ("t", Value::from("result")),
                ("id", Value::Int(id)),
                ("ok", Value::Bool(false)),
                ("error", Value::Object(e)),
            ])
        }
    }
}

fn payload<'a>(q: &'a Request, keys: &[&str]) -> Result<&'a BTreeMap<String, Value>, Fail> {
    match &q.input {
        Value::Object(p) if p.keys().all(|k| keys.contains(&k.as_str())) => Ok(p),
        _ => Err(Fail::new("request.malformed", "invalid model operation")),
    }
}

fn ident(v: Option<&Value>) -> Result<Value, Fail> {
    match v {
        Some(v @ (Value::Str(_) | Value::Int(_))) => Ok(v.clone()),
        _ => Err(Fail::new("request.malformed", "invalid id")),
    }
}

fn checked(s: &Schema, v: Option<&Value>) -> Result<BTreeMap<String, Value>, Fail> {
    match s.validate(v.unwrap_or(&Value::Null)) {
        Ok(Value::Object(m)) => Ok(m),
        Ok(_) => Err(Fail::new("request.malformed", "invalid model operation")),
        Err(fields) => {
            let mut f = Fail::new("input.invalid", "invalid input");
            f.fields = fields;
            Err(f)
        }
    }
}

fn db_from_env(root: &Path) -> Result<Arc<dyn Db>, String> {
    let driver = std::env::var("SEHA_DB_DRIVER").unwrap_or_default();
    let url = crate::vault::var("SEHA_DB_URL").unwrap_or_default();
    if driver.is_empty() || url.is_empty() {
        return Err("SEHA_DB_DRIVER and SEHA_DB_URL must be set (lode run sets them)".into());
    }
    let timeout = std::env::var("SEHA_DB_TIMEOUT_MS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(5000);
    Ok(crate::data::open(root, &driver, &url, timeout)? as Arc<dyn Db>)
}

const RULES: [&str; 18] = [
    "type",
    "enum",
    "format",
    "pattern",
    "minimum",
    "maximum",
    "minLength",
    "maxLength",
    "minItems",
    "maxItems",
    "required",
    "unknown_field",
    "control_char",
    "range",
    "cursor",
    "credentials",
    "password_policy",
    "unique",
];

fn field_errors(v: Option<&Value>) -> Vec<FieldError> {
    let Some(Value::Array(a)) = v else {
        return vec![];
    };
    a.iter()
        .filter_map(|f| {
            let path = f.get("path")?.as_str()?.to_string();
            let rule = f.get("rule")?.as_str()?;
            let rule = RULES
                .iter()
                .find(|r| **r == rule)
                .copied()
                .unwrap_or("type");
            Some(FieldError { path, rule })
        })
        .collect()
}

/// Calls the operations of another unit through its socket, after the
/// mutual handshake (the caller takes the gateway's side).
/// One call to another unit.
pub struct Call<'a> {
    pub op: &'a str,
    pub trace: &'a str,
    /// {"sub", "scopes", "exp"} or Null.
    pub principal: Value,
    pub params: Value,
    pub query: Value,
    pub input: Value,
    pub timeout: Duration,
}

pub struct Client {
    path: PathBuf,
    token: [u8; 32],
    next: AtomicI64,
    timeout: Duration,
}

impl Client {
    pub fn new(path: PathBuf, token: [u8; 32]) -> Client {
        Client {
            path,
            token,
            next: AtomicI64::new(0),
            timeout: Duration::from_secs(10),
        }
    }

    /// Returns the data of the operation. A refused call comes back as the
    /// unit's error; an unreachable unit as system.unavailable.
    pub fn call(&self, op: &str, input: Value, trace: &str) -> Result<Value, Fail> {
        let call = Call {
            op,
            trace,
            principal: Value::Null,
            params: Value::Object(BTreeMap::new()),
            query: Value::Object(BTreeMap::new()),
            input,
            timeout: self.timeout,
        };
        self.request(call).map(|(data, _)| data)
    }

    /// Sends one call; returns the data and the page the unit set.
    pub fn request(&self, call: Call<'_>) -> Result<(Value, Option<Value>), Fail> {
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let res = self
            .exchange(id, call)
            .map_err(|_| Fail::new("system.unavailable", "unit unreachable"))?;
        if res.get("ok") == Some(&Value::Bool(true)) {
            return Ok((
                res.get("data").cloned().unwrap_or(Value::Null),
                res.get("page").cloned(),
            ));
        }
        let e = res.get("error").and_then(Value::as_object);
        let kind = e
            .and_then(|e| e.get("kind"))
            .and_then(Value::as_str)
            .filter(|k| crate::gateway::known_kind(k))
            .unwrap_or("system.fault");
        let mut f = Fail::new(kind, "");
        f.fields = field_errors(e.and_then(|e| e.get("fields")));
        Err(f)
    }

    /// The operations the unit serves.
    pub fn operations(&self) -> std::io::Result<Vec<String>> {
        let bad = || std::io::Error::other("unit protocol violation");
        let id = self.next.fetch_add(1, Ordering::Relaxed) + 1;
        let mut s = self.connect()?;
        write_frame(
            &mut s,
            &Value::object([("t", Value::from("ops")), ("id", Value::Int(id))]),
        )?;
        let res = read_frame(&mut s)?;
        if res.get("t").and_then(Value::as_str) != Some("ops")
            || res.get("id") != Some(&Value::Int(id))
        {
            return Err(bad());
        }
        let ops = res.get("ops").and_then(Value::as_array).ok_or_else(bad)?;
        Ok(ops
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect())
    }

    /// An authenticated connection.
    fn connect(&self) -> std::io::Result<UnixStream> {
        let bad = || std::io::Error::other("unit protocol violation");
        let mut s = UnixStream::connect(&self.path)?;
        s.set_read_timeout(Some(HANDSHAKE))?;
        s.set_write_timeout(Some(HANDSHAKE))?;
        let ch = read_frame(&mut s)?;
        let nonce = ch
            .get("nonce")
            .and_then(Value::as_str)
            .and_then(url_decode)
            .filter(|n| n.len() == 32)
            .ok_or_else(bad)?;
        if ch.get("t").and_then(Value::as_str) != Some("challenge")
            || ch.get("v") != Some(&Value::Int(VERSION))
        {
            return Err(bad());
        }
        write_frame(
            &mut s,
            &Value::object([
                ("t", Value::from("hello")),
                ("proof", Value::Str(proof(&self.token, "gateway", &nonce))),
            ]),
        )?;
        let ready = read_frame(&mut s)?;
        if ready.get("t").and_then(Value::as_str) != Some("ready")
            || !proof_ok(&self.token, "unit", &nonce, ready.get("proof"))
        {
            return Err(bad());
        }
        Ok(s)
    }

    fn exchange(&self, id: i64, call: Call<'_>) -> std::io::Result<BTreeMap<String, Value>> {
        let bad = || std::io::Error::other("unit protocol violation");
        let mut s = self.connect()?;
        s.set_read_timeout(Some(call.timeout))?;
        s.set_write_timeout(Some(call.timeout))?;
        write_frame(
            &mut s,
            &Value::object([
                ("t", Value::from("call")),
                ("id", Value::Int(id)),
                ("op", Value::from(call.op)),
                ("trace", Value::from(call.trace)),
                ("deadline_ms", Value::Int(call.timeout.as_millis() as i64)),
                ("principal", call.principal),
                ("params", call.params),
                ("query", call.query),
                ("input", call.input),
            ]),
        )?;
        let res = read_frame(&mut s)?;
        if res.get("t").and_then(Value::as_str) != Some("result")
            || res.get("id") != Some(&Value::Int(id))
        {
            return Err(bad());
        }
        Ok(res)
    }
}

/// The repository of a model served by another unit: each operation becomes
/// model:<m>.<op> on that unit.
pub struct RemoteRepo {
    name: String,
    client: Client,
}

impl RemoteRepo {
    pub fn new(name: &str, client: Client) -> RemoteRepo {
        RemoteRepo {
            name: name.to_string(),
            client,
        }
    }

    fn op(&self, op: &str, payload: Value) -> Result<Value, Fail> {
        self.client
            .call(&format!("model:{}.{op}", self.name), payload, "")
    }

    fn row(&self, op: &str, payload: Value) -> Result<Row, Fail> {
        match self.op(op, payload)? {
            Value::Object(r) => Ok(r),
            _ => Err(Fail::new("system.fault", "").wrap("unit returned a non-object row")),
        }
    }
}

impl Store for RemoteRepo {
    fn find(&self, id: &Value) -> Result<Row, Fail> {
        self.row("find", Value::object([("id", id.clone())]))
    }

    fn list(
        &self,
        filter: &BTreeMap<String, Value>,
        order: &str,
        desc: bool,
        cursor: &str,
        limit: i64,
    ) -> Result<(Vec<Row>, String), Fail> {
        let out = self.op(
            "list",
            Value::object([
                ("filter", Value::Object(filter.clone())),
                ("order", Value::from(order)),
                ("desc", Value::Bool(desc)),
                ("cursor", Value::from(cursor)),
                ("limit", Value::Int(limit)),
            ]),
        )?;
        let rows = out
            .get("items")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(|r| r.as_object().cloned()).collect())
            .unwrap_or_default();
        let next = out
            .get("next")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        Ok((rows, next))
    }

    fn create(
        &self,
        input: &BTreeMap<String, Value>,
        fixed: &BTreeMap<String, Value>,
    ) -> Result<Row, Fail> {
        self.row(
            "create",
            Value::object([
                ("input", Value::Object(input.clone())),
                ("fixed", Value::Object(fixed.clone())),
            ]),
        )
    }

    fn update(&self, id: &Value, input: &BTreeMap<String, Value>) -> Result<Row, Fail> {
        self.row(
            "update",
            Value::object([("id", id.clone()), ("input", Value::Object(input.clone()))]),
        )
    }

    fn delete(&self, id: &Value) -> Result<Row, Fail> {
        self.row("delete", Value::object([("id", id.clone())]))
    }
}

const MODEL_OPS: [&str; 5] = ["find", "list", "create", "update", "delete"];

/// Asks every unit serving one of the models (other than me) for its
/// operations, waiting up to wait for it to answer. Returns the errors: an
/// unreachable unit, or one missing an operation of its models.
pub fn check_units(
    root: &Path,
    models: &Set,
    me: &str,
    token: [u8; 32],
    wait: Duration,
) -> Vec<String> {
    check_unit_ops(root, models, &BTreeMap::new(), me, token, wait)
}

/// The units of seha.toml: (name, lang) in file order, and the gateway's name
/// ("app" when none is marked).
pub fn project_units(root: &Path) -> Result<(Vec<(String, String)>, String), String> {
    let p = root.join("seha.toml");
    if !p.is_file() {
        return Ok((Vec::new(), "app".into()));
    }
    let m = crate::toml::load(&p).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut gw = "app".to_string();
    if let Some(list) = m.get("unit").and_then(Value::as_array) {
        for u in list {
            let Some(name) = u.get("name").and_then(Value::as_str) else {
                continue;
            };
            let lang = u.get("lang").and_then(Value::as_str).unwrap_or("");
            if u.get("gateway") == Some(&Value::Bool(true)) {
                gw = name.to_string();
            }
            out.push((name.to_string(), lang.to_string()));
        }
    }
    Ok((out, gw))
}

/// Asks every unit given a route (routes: id -> owning unit) or serving one
/// of models, other than me, for its operations, waiting up to wait for it to
/// answer. Returns the errors: an unreachable unit, or one missing a route
/// given to it or an operation of its models.
pub fn check_unit_ops(
    root: &Path,
    models: &Set,
    routes: &BTreeMap<String, String>,
    me: &str,
    token: [u8; 32],
    wait: Duration,
) -> Vec<String> {
    let mut want: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for (id, owner) in routes {
        if !owner.is_empty() && owner != me {
            want.entry(owner).or_default().push(id.clone());
        }
    }
    for (name, m) in &models.0 {
        if !m.unit.is_empty() && m.unit != me {
            want.entry(&m.unit)
                .or_default()
                .extend(MODEL_OPS.iter().map(|op| format!("model:{name}.{op}")));
        }
    }
    let mut errs = Vec::new();
    for (owner, ops) in want {
        let cl = Client::new(socket_path(root, owner), token);
        let deadline = std::time::Instant::now() + wait;
        let served = loop {
            match cl.operations() {
                Ok(o) => break Ok(o),
                Err(e) if std::time::Instant::now() > deadline => break Err(e),
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        };
        match served {
            Err(e) => errs.push(crate::i18n::tf("unit %s is unreachable: %v", &[&owner, &e])),
            Ok(served) => {
                let missing: Vec<&str> = ops
                    .iter()
                    .filter(|o| !served.contains(o))
                    .map(String::as_str)
                    .collect();
                if !missing.is_empty() {
                    errs.push(crate::i18n::tf(
                        "unit %s does not serve %s",
                        &[&owner, &missing.join(", ")],
                    ));
                }
            }
        }
    }
    errs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp() -> PathBuf {
        let mut b = [0u8; 6];
        crate::gateway::support::random(&mut b);
        let d = PathBuf::from("/tmp").join(format!("seha-u-{}", hex(&b)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn wait(p: &Path) {
        for _ in 0..200 {
            if p.exists() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("socket never appeared");
    }

    #[test]
    fn handshake_call_and_refusals() {
        let d = temp();
        let sock = d.join("run").join("u.sock");
        let token = [7u8; 32];
        let mut s = Server::new(token);
        s.handle(
            "notes.count",
            |q| {
                q.paginate("", 5);
                Ok(Value::Int(q.input.get("n").and_then(Value::as_int).unwrap_or(0) + 1))
            },
            Some(Schema::compile(br#"{"type":"object","additionalProperties":false,"properties":{"n":{"type":"integer"}}}"#).unwrap()),
        );
        s.handle("boom", |_| panic!("no"), None);
        let p = sock.clone();
        std::thread::spawn(move || s.serve(&p));
        wait(&sock);
        let mode = std::fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let c = Client::new(sock.clone(), token);
        assert_eq!(c.operations().unwrap(), ["boom", "notes.count"]);
        let n = c
            .call("notes.count", Value::object([("n", Value::Int(41))]), "t")
            .unwrap();
        assert_eq!(n, Value::Int(42));
        let bad = c
            .call("notes.count", Value::object([("x", Value::Int(1))]), "t")
            .unwrap_err();
        assert_eq!(bad.kind, "input.invalid");
        assert_eq!(bad.fields[0].rule, "unknown_field");
        assert_eq!(
            c.call("nope", Value::Null, "").unwrap_err().kind,
            "resource.not_found"
        );
        assert_eq!(
            c.call("boom", Value::Null, "").unwrap_err().kind,
            "system.fault"
        );
        let wrong = Client::new(sock.clone(), [8u8; 32]);
        assert_eq!(
            wrong.call("notes.count", Value::Null, "").unwrap_err().kind,
            "system.unavailable"
        );
        assert!(wrong.operations().is_err());
        let gone = Client::new(d.join("none.sock"), token);
        assert_eq!(
            gone.call("x", Value::Null, "").unwrap_err().kind,
            "system.unavailable"
        );
        let _ = std::fs::remove_dir_all(d);
    }
}
