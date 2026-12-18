//! The HTTP gateway on a small generated project.

use std::io::{Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use seha_core::Value;
use seha_core::gateway::http::{Body, Request, Response};
use seha_core::gateway::{Fail, Kernel, Options};

const BASE: &str = r#"
[server]
host = "127.0.0.1"
port = 8080
body_limit = "1KiB"
json_max_depth = 8
read_timeout = "2s"
write_timeout = "2s"

[cors]
origins = ["https://app.example"]

[security]
trusted_proxies = []
hsts = true
hsts_preload = false

[tokens]
format = "paseto.v4.public"
issuer = "notes"
audience = "notes"
key_dir = "var/keys"
access_ttl = "10m"
refresh_ttl_sliding = "14d"
refresh_ttl_absolute = "90d"
clock_skew = "30s"

[password]
algorithm = "argon2id"
memory_kib = 65536
iterations = 3
parallelism = 1
min_length = 12
max_length = 128

[rate]
global = "300/min/ip"
auth = "5/min/ip"
auth_account = "10/h/account"
authenticated = "600/min/user"

[database]
driver = "sqlite"
url_env = "SEHA_DB_URL"
statement_timeout = "5s"
pool_min = 2
pool_max = 20
pool_idle = "5m"
pool_lifetime = "30m"

[log]
format = "json"
level = "info"
"#;

const ROUTES: &str = r#"
[[route]]
id = "notes.list"
method = "GET"
path = "/v1/notes"
access = "public"
public_reason = "Notes are readable by anyone."
query = "schemas/notes.list.query.json"
output = "schemas/notes.list.out.json"

[[route]]
id = "notes.show"
method = "GET"
path = "/v1/notes/{id}"
params = { id = "int" }
access = "public"
public_reason = "Notes are readable by anyone."
rate = "2/min/ip"
output = "schemas/note.json"

[[route]]
id = "notes.add"
method = "POST"
path = "/v1/notes"
access = "public"
public_reason = "Anyone may leave a note here."
input = "schemas/notes.add.in.json"
output = "schemas/note.json"

[[route]]
id = "notes.remove"
method = "DELETE"
path = "/v1/notes/{id}"
params = { id = "int" }
access = "scope"
scopes = ["notes:write"]
output = "schemas/note.json"
"#;

static N: AtomicU64 = AtomicU64::new(0);

fn project() -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "seha-gw-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("config/env")).unwrap();
    std::fs::create_dir_all(dir.join("contract/schemas")).unwrap();
    std::fs::write(
        dir.join("seha.toml"),
        "[project]\nname = \"notes\"\nlocale = \"en\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("config/base.toml"), BASE).unwrap();
    std::fs::write(dir.join("config/env/test.toml"), "").unwrap();
    std::fs::write(dir.join("contract/routes.toml"), ROUTES).unwrap();
    let s = |name: &str, body: &str| {
        std::fs::write(dir.join("contract/schemas").join(name), body).unwrap()
    };
    s(
        "notes.list.query.json",
        r#"{"type":"object","additionalProperties":false,"properties":{"limit":{"type":"integer","minimum":1,"maximum":50}}}"#,
    );
    s(
        "notes.list.out.json",
        r#"{"type":"object","additionalProperties":false,"required":["items"],"properties":{"items":{"type":"array","maxItems":50,"items":{"type":"string","maxLength":50}}}}"#,
    );
    s(
        "note.json",
        r#"{"type":"object","additionalProperties":false,"required":["id"],"properties":{"id":{"type":"integer"},"title":{"type":"string","maxLength":50}}}"#,
    );
    s(
        "notes.add.in.json",
        r#"{"type":"object","additionalProperties":false,"required":["title"],"properties":{"title":{"type":"string","minLength":1,"maxLength":50}}}"#,
    );
    dir
}

#[derive(Clone, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);

impl Write for Sink {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn kernel(sink: &Sink) -> Kernel {
    let mut o = Options::new(&project());
    o.env = "test".into();
    o.log = Some(Box::new(sink.clone()));
    o.clock = Some(Box::new(|| Duration::from_secs(1_800_000_000)));
    let mut k = Kernel::boot(o).unwrap();
    k.handle("notes.list", |c| {
        let n = c.query.get("limit").and_then(Value::as_int).unwrap_or(2);
        match n {
            4 => c.paginate("abc.def", 4),
            5 => c.paginate("", 5),
            6 => c.paginate("a b", 6),
            7 => c.paginate("x", 101),
            _ => {}
        }
        let items = (0..n).map(|i| Value::from(format!("note {i}"))).collect();
        Ok(obj(&[("items", Value::Array(items))]))
    });
    k.handle("notes.show", |c| match c.params["id"].as_str() {
        "1" => Ok(obj(&[("id", Value::Int(1)), ("title", Value::from("one"))])),
        "666" => Ok(obj(&[
            ("id", Value::Int(666)),
            ("secret", Value::from("x")),
        ])),
        "7" => panic!("boom"),
        _ => Err(Fail::new("resource.not_found", "")),
    });
    k.handle("notes.add", |c| {
        let title = c
            .input
            .as_ref()
            .and_then(|v| v.get("title"))
            .cloned()
            .unwrap();
        c.set_cookie("seen=1; Path=/; HttpOnly; Secure; SameSite=Strict");
        Ok(obj(&[("id", Value::Int(2)), ("title", title)]))
    });
    k.handle("notes.remove", |_| Ok(obj(&[("id", Value::Int(1))])));
    k.check().unwrap();
    k
}

fn obj(f: &[(&str, Value)]) -> Value {
    Value::Object(f.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn peer() -> IpAddr {
    "192.0.2.1".parse().unwrap()
}

fn req(method: &str, target: &str, headers: &[(&str, &str)], body: &str) -> Request {
    let mut r = Request::new(method, target, peer());
    for (k, v) in headers {
        r.headers.push((k.to_ascii_lowercase(), v.to_string()));
    }
    r.body = Body::Bytes(body.as_bytes().to_vec());
    r
}

fn json(r: &Response) -> Value {
    seha_core::json::decode(&r.body).unwrap()
}

fn kind(r: &Response) -> String {
    json(r)
        .get("error")
        .and_then(|e| e.get("kind"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

#[test]
fn pipeline() {
    let sink = Sink::default();
    let k = kernel(&sink);

    let r = k.respond(&req("GET", "/v1/notes?limit=3", &[], ""));
    assert_eq!(r.status, 200);
    let v = json(&r);
    assert_eq!(v.get("ok"), Some(&Value::Bool(true)));
    assert_eq!(
        v.get("data")
            .unwrap()
            .get("items")
            .unwrap()
            .as_array()
            .unwrap()
            .len(),
        3
    );
    assert_eq!(
        v.get("meta").unwrap().get("trace").and_then(Value::as_str),
        r.get("Seha-Trace")
    );
    assert_eq!(r.get("X-Frame-Options"), Some("DENY"));
    assert_eq!(r.get("Referrer-Policy"), Some("no-referrer"));
    assert_eq!(r.get("Cache-Control"), Some("no-store"));
    assert!(r.get("Strict-Transport-Security").is_some());
    assert_eq!(r.get("Ratelimit-Policy"), Some("\"global\";q=300;w=60"));
    assert_eq!(
        r.get("Content-Type"),
        Some("application/json; charset=utf-8")
    );
    assert!(String::from_utf8_lossy(&r.body).ends_with("}\n"));

    for (r, status, want) in [
        (req("GET", "/v1/nope", &[], ""), 404, "resource.not_found"),
        (
            req("PUT", "/v1/notes", &[], ""),
            405,
            "request.method_denied",
        ),
        (
            req("GET", "/v1/notes?limit=x", &[], ""),
            422,
            "input.invalid",
        ),
        (
            req("GET", "/v1/notes?other=1", &[], ""),
            422,
            "input.invalid",
        ),
        (
            req("GET", "/v1/notes?limit=1&limit=2", &[], ""),
            400,
            "request.param_repeated",
        ),
        (req("GET", "/v1/notes", &[], "x"), 400, "request.malformed"),
        (
            req("GET", "/v1/notes/9", &[], ""),
            404,
            "resource.not_found",
        ),
        (req("DELETE", "/v1/notes/1", &[], ""), 401, "auth.missing"),
        (
            req(
                "DELETE",
                "/v1/notes/1",
                &[("Authorization", "Bearer x")],
                "",
            ),
            401,
            "auth.invalid",
        ),
        (
            req("POST", "/v1/notes", &[("Content-Type", "text/plain")], "{}"),
            415,
            "request.media_type",
        ),
        (
            req(
                "POST",
                "/v1/notes",
                &[("Content-Type", "application/json")],
                "{",
            ),
            400,
            "request.malformed",
        ),
        (
            req(
                "POST",
                "/v1/notes",
                &[("Content-Type", "application/json")],
                r#"{"title":""}"#,
            ),
            422,
            "input.invalid",
        ),
        (
            req(
                "GET",
                "/v1/notes",
                &[("Origin", "https://evil.example")],
                "",
            ),
            403,
            "cors.origin_denied",
        ),
    ] {
        let resp = k.respond(&r);
        assert_eq!(
            (resp.status, kind(&resp)),
            (status, want.to_string()),
            "{} {}",
            r.method,
            r.target
        );
    }
    let r = k.respond(&req("PUT", "/v1/notes", &[], ""));
    assert_eq!(r.get("Allow"), Some("GET, POST"));

    let mut big = req(
        "POST",
        "/v1/notes",
        &[("Content-Type", "application/json")],
        "",
    );
    big.body = Body::TooLarge;
    assert_eq!(k.respond(&big).status, 413);

    let r = k.respond(&req(
        "POST",
        "/v1/notes",
        &[("Content-Type", "application/json; charset=utf-8")],
        r#"{"title":"<b>"}"#,
    ));
    assert_eq!(r.status, 201);
    assert!(String::from_utf8_lossy(&r.body).contains("\"title\":\"\\u003cb\\u003e\""));
    assert_eq!(
        r.get("Set-Cookie"),
        Some("seen=1; Path=/; HttpOnly; Secure; SameSite=Strict")
    );

    let r = k.respond(&req(
        "GET",
        "/v1/notes",
        &[("Origin", "https://app.example")],
        "",
    ));
    assert_eq!(
        r.get("Access-Control-Allow-Origin"),
        Some("https://app.example")
    );

    let r = k.respond(&req(
        "OPTIONS",
        "/v1/notes",
        &[
            ("Origin", "https://app.example"),
            ("Access-Control-Request-Method", "POST"),
            ("Access-Control-Request-Headers", "content-type, x-other"),
        ],
        "",
    ));
    assert_eq!(
        (r.status, kind(&r)),
        (403, "cors.origin_denied".to_string())
    );
    let r = k.respond(&req(
        "OPTIONS",
        "/v1/notes",
        &[
            ("Origin", "https://app.example"),
            ("Access-Control-Request-Method", "POST"),
            ("Access-Control-Request-Headers", "Content-Type"),
        ],
        "",
    ));
    assert_eq!(
        (r.status, r.get("Access-Control-Allow-Methods")),
        (204, Some("POST"))
    );

    // The output contract and panics become 500 without details.
    for id in ["666", "7"] {
        let mut q = req(
            "GET",
            &format!("/v1/notes/{id}"),
            &[("X-Forwarded-For", "203.0.113.9")],
            "",
        );
        q.peer = format!("198.51.100.{}", id.len()).parse().unwrap();
        let r = k.respond(&q);
        assert_eq!((r.status, kind(&r)), (500, "system.fault".to_string()));
        assert!(json(&r).get("error").unwrap().get("debug").is_none());
    }
    let log = String::from_utf8(sink.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("\"msg\":\"output contract violated\""));
    assert!(log.contains("\"msg\":\"panic in handler\""));
}

#[test]
fn quotas() {
    let k = kernel(&Sink::default());
    let get = || k.respond(&req("GET", "/v1/notes/1", &[], ""));
    assert_eq!(get().status, 200);
    let r = get();
    assert_eq!(
        (r.status, r.get("Ratelimit")),
        (200, Some("\"notes.show\";r=0;t=60"))
    );
    let r = get();
    assert_eq!((r.status, kind(&r)), (429, "rate.exceeded".to_string()));
    assert_eq!(r.get("Retry-After"), Some("30"));
}

#[test]
fn registration() {
    let mut o = Options::new(&project());
    o.env = "test".into();
    o.log = Some(Box::new(Sink::default()));
    let mut k = Kernel::boot(o).unwrap();
    k.handle("notes.nope", |_| Ok(Value::Null));
    k.handle("notes.list", |_| Ok(Value::Null));
    k.handle("notes.list", |_| Ok(Value::Null));
    let e = k.check().unwrap_err();
    assert!(e.contains("no route declares it"), "{e}");
    assert!(e.contains("registered twice"), "{e}");
    assert!(e.contains("\"notes.add\" is not registered"), "{e}");
}

fn exchange(s: &mut TcpStream, raw: &str) -> String {
    s.write_all(raw.as_bytes()).unwrap();
    let mut buf = vec![0u8; 8192];
    let mut out = Vec::new();
    loop {
        let n = s.read(&mut buf).unwrap();
        if n == 0 {
            break;
        }
        out.extend_from_slice(&buf[..n]);
        let text = String::from_utf8_lossy(&out);
        if let Some(h) = text.find("\r\n\r\n") {
            let len = text[..h]
                .lines()
                .find_map(|l| l.strip_prefix("Content-Length: "))
                .map_or(0, |n| n.parse::<usize>().unwrap());
            if out.len() >= h + 4 + len {
                break;
            }
        }
    }
    String::from_utf8(out).unwrap()
}

#[test]
fn sockets() {
    let k = kernel(&Sink::default());
    let ln = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = ln.local_addr().unwrap();
    std::thread::spawn(move || k.listen(ln));
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let a = exchange(&mut s, "GET /v1/notes HTTP/1.1\r\nHost: x\r\n\r\n");
    assert!(a.starts_with("HTTP/1.1 200 OK\r\n"), "{a}");
    let body = r#"{"title":"hi"}"#;
    let b = exchange(
        &mut s,
        &format!(
            "POST /v1/notes HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    );
    assert!(b.starts_with("HTTP/1.1 201 Created\r\n"), "{b}");
    let c = exchange(
        &mut s,
        "POST /v1/notes HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n5\r\n{\"tit\r\n9\r\nle\":\"ok\"}\r\n0\r\n\r\n",
    );
    assert!(c.starts_with("HTTP/1.1 201 Created\r\n"), "{c}");
    let d = exchange(&mut s, "GET /v1/notes HTTP/1.1\r\n\r\n");
    assert!(d.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{d}");
    assert!(d.contains("Connection: close"), "{d}");

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let e = exchange(
        &mut s,
        "POST /v1/notes HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: 5000\r\n\r\n",
    );
    assert!(e.starts_with("HTTP/1.1 413 "), "{e}");
}

#[test]
fn paginate() {
    let sink = Sink::default();
    let k = kernel(&sink);
    let page = |target: &str| {
        let r = k.respond(&req("GET", target, &[], ""));
        (r.status, String::from_utf8(r.body.clone()).unwrap())
    };
    let (s, b) = page("/v1/notes?limit=4");
    assert!(
        s == 200 && b.contains(r#""page":{"limit":4,"next":"abc.def"}"#),
        "{b}"
    );
    let (s, b) = page("/v1/notes?limit=5");
    assert!(s == 200 && b.contains(r#""page":{"limit":5}"#), "{b}");
    assert_eq!(page("/v1/notes?limit=6").0, 500);
    assert_eq!(page("/v1/notes?limit=7").0, 500);
    assert!(!page("/v1/notes?limit=1").1.contains("page"));
}
