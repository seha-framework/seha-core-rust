//! Key ring, tokens, refresh rotation, revocation, CSRF and lockout.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use seha_core::Value;
use seha_core::auth::codec::hex;
use seha_core::auth::{Account, MemoryAccounts, Service, Stores, keys};
use seha_core::config::Config;
use seha_core::gateway::http::{Body, Request, Response};
use seha_core::gateway::{Kernel, Options};

static N: AtomicU64 = AtomicU64::new(0);

fn temp(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "seha-auth-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[cfg(unix)]
fn chmod(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// RFC 8410 example key, PKCS#8 as Go's x509.MarshalPKCS8PrivateKey writes it.
const PEM: &str = "-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC\n-----END PRIVATE KEY-----\n";
const PUBLIC: &str = "19bf44096984cdfe8541bac167dc3b96c85086aa30b6b6cb0c5c38ad703166e1";
const KID: &str = "20261216T120000Z-0a1b2c3d";

fn go_ring(dir: &Path) {
    std::fs::create_dir_all(dir.join("signing")).unwrap();
    let secret: Vec<u8> = (0..32).collect();
    std::fs::write(dir.join("secret.key"), format!("{}\n", hex(&secret))).unwrap();
    std::fs::write(dir.join("signing").join(format!("{KID}.pem")), PEM).unwrap();
    #[cfg(unix)]
    {
        chmod(dir, 0o700);
        chmod(&dir.join("signing"), 0o700);
        chmod(&dir.join("secret.key"), 0o600);
        chmod(&dir.join("signing").join(format!("{KID}.pem")), 0o600);
    }
}

#[test]
fn ring_in_the_shared_format() {
    let dir = temp("ring").join("keys");
    assert!(keys::load(&dir).unwrap_err().contains("keys:rotate"));
    go_ring(&dir);
    let r = keys::load(&dir).unwrap();
    assert_eq!(r.active().id, KID);
    assert_eq!(hex(&r.active().public.to_bytes()), PUBLIC);
    // HMAC-SHA256(bytes 0..32, "seha/<label>"), computed apart.
    assert_eq!(
        hex(&r.derive("refresh")),
        "ba1a6abba0535b9633adaefcd63a89722bc28b2aa9ce440c076f64f0e0a569d4"
    );
    assert_eq!(
        hex(&r.derive("page-session")),
        "d73fbdbddfc48d89acf9cb1f8b855543466a0179acd207c2235b4fa01b602787"
    );
    let (kid, removed) = keys::rotate(&dir, 1_797_426_000).unwrap();
    assert!(removed.is_empty());
    let r = keys::load(&dir).unwrap();
    assert_eq!(r.active().id, kid);
    assert!(r.lookup(KID).is_some());
    let (_, removed) = keys::rotate(&dir, 1_797_426_000 + 3 * 3600).unwrap();
    assert_eq!(removed, [KID.to_string()]);
    #[cfg(unix)]
    {
        chmod(&dir.join("secret.key"), 0o644);
        assert!(keys::load(&dir).unwrap_err().contains("too open"));
        chmod(&dir.join("secret.key"), 0o600);
        std::fs::write(dir.join("signing/notes.txt"), "").unwrap();
        assert!(
            keys::load(&dir)
                .unwrap_err()
                .contains("unexpected file name")
        );
    }
}

const BASE: &str = r#"
[server]
host = "127.0.0.1"
port = 8080
body_limit = "4KiB"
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
memory_kib = 64
iterations = 1
parallelism = 1
min_length = 12
max_length = 128
[rate]
global = "1000/min/ip"
auth = "100/min/ip"
auth_account = "100/h/account"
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
level = "error"
"#;

const ROUTES: &str = r#"
[[route]]
id = "auth.login"
method = "POST"
path = "/v1/auth/login"
access = "public"
public_reason = "Signing in needs no prior identity."
input = "schemas/login.in.json"
output = "schemas/tokens.out.json"
status = 200

[[route]]
id = "auth.refresh"
method = "POST"
path = "/v1/auth/refresh"
access = "public"
public_reason = "The refresh token is the credential here."
input = "schemas/refresh.in.json"
output = "schemas/tokens.out.json"
status = 200

[[route]]
id = "auth.logout"
method = "POST"
path = "/v1/auth/logout"
access = "session"
input = "schemas/refresh.in.json"
output = "schemas/revoked.out.json"
status = 200

[[route]]
id = "auth.logout_all"
method = "POST"
path = "/v1/auth/logout-all"
access = "session"
input = "schemas/empty.json"
output = "schemas/revoked.out.json"
status = 200

[[route]]
id = "me.show"
method = "GET"
path = "/v1/me"
access = "scope"
scopes = ["notes:read"]
output = "schemas/me.out.json"
"#;

fn project(dir: &Path) {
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
    let s = |n: &str, b: &str| std::fs::write(dir.join("contract/schemas").join(n), b).unwrap();
    let str = r#"{"type":"string","maxLength":200}"#;
    s(
        "login.in.json",
        &format!(
            r#"{{"type":"object","additionalProperties":false,"required":["email","password"],"properties":{{"email":{str},"password":{str},"transport":{{"type":"string","enum":["cookie","body"]}}}}}}"#
        ),
    );
    s(
        "refresh.in.json",
        &format!(
            r#"{{"type":"object","additionalProperties":false,"properties":{{"refresh_token":{str}}}}}"#
        ),
    );
    s(
        "empty.json",
        r#"{"type":"object","additionalProperties":false,"properties":{}}"#,
    );
    s(
        "tokens.out.json",
        &format!(
            r#"{{"type":"object","additionalProperties":false,"properties":{{"access_token":{{"type":"string","maxLength":4096}},"token_type":{str},"expires_in":{{"type":"integer"}},"csrf_token":{str},"refresh_token":{str}}}}}"#
        ),
    );
    s(
        "revoked.out.json",
        r#"{"type":"object","additionalProperties":false,"properties":{"revoked":{"type":"boolean"}}}"#,
    );
    s(
        "me.out.json",
        &format!(
            r#"{{"type":"object","additionalProperties":false,"properties":{{"sub":{str}}}}}"#
        ),
    );
    go_ring(&dir.join("var/keys"));
}

struct App {
    k: Kernel,
    clock: Arc<AtomicU64>,
}

const PASS: &str = "correct horse battery";

fn app() -> App {
    let root = temp("app");
    project(&root);
    let clock = Arc::new(AtomicU64::new(1_797_400_000));
    let c1 = Arc::clone(&clock);
    let mut o = Options::new(&root);
    o.env = "test".into();
    o.log = Some(Box::new(std::io::sink()));
    o.clock = Some(Box::new(move || {
        Duration::from_secs(c1.load(Ordering::SeqCst))
    }));
    let mut k = Kernel::boot(o).unwrap();
    let cfg = Config::load(&root, "test").unwrap();
    let accounts = Arc::new(MemoryAccounts::default());
    let c2 = Arc::clone(&clock);
    let s = Service::new(&cfg, &root, accounts.clone(), Stores::default())
        .unwrap()
        .with_clock(Box::new(move || {
            Duration::from_secs(c2.load(Ordering::SeqCst))
        }));
    accounts.put(Account {
        id: "u1".into(),
        email: "Ann@Example.org".into(),
        password_hash: s.hasher().hash(PASS).unwrap(),
        scopes: vec!["notes:read".into()],
        disabled: false,
    });
    let s = Arc::new(s);
    s.register(&mut k);
    k.handle("me.show", |c| {
        let sub = c
            .principal
            .as_ref()
            .map(|p| p.subject.clone())
            .unwrap_or_default();
        Ok(Value::Object(
            [("sub".to_string(), Value::from(sub))].into(),
        ))
    });
    k.check().unwrap();
    App { k, clock }
}

fn call(a: &App, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Response {
    let mut r = Request::new(method, path, "192.0.2.7".parse().unwrap());
    for (k, v) in headers {
        r.headers.push((k.to_ascii_lowercase(), v.to_string()));
    }
    if !body.is_empty() {
        r.headers
            .push(("content-type".into(), "application/json".into()));
    }
    r.body = Body::Bytes(body.as_bytes().to_vec());
    a.k.respond(&r)
}

fn field(r: &Response, k: &str) -> String {
    let v = seha_core::json::decode(&r.body).unwrap();
    v.get("data")
        .and_then(|d| d.get(k))
        .or_else(|| v.get("error").and_then(|e| e.get(k)))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn login(a: &App, transport: &str) -> Response {
    call(
        a,
        "POST",
        "/v1/auth/login",
        &[],
        &format!(r#"{{"email":"ann@example.org","password":"{PASS}","transport":"{transport}"}}"#),
    )
}

#[test]
fn tokens_and_rotation() {
    let a = app();
    let r = login(&a, "body");
    assert_eq!(r.status, 200, "{}", String::from_utf8_lossy(&r.body));
    let access = field(&r, "access_token");
    assert!(access.starts_with("v4.public."));
    let bearer = format!("Bearer {access}");
    let me = call(&a, "GET", "/v1/me", &[("Authorization", &bearer)], "");
    assert_eq!((me.status, field(&me, "sub")), (200, "u1".to_string()));

    let rt1 = field(&r, "refresh_token");
    let body = format!(r#"{{"refresh_token":"{rt1}"}}"#);
    let r2 = call(&a, "POST", "/v1/auth/refresh", &[], &body);
    assert_eq!(r2.status, 200);
    let rt2 = field(&r2, "refresh_token");
    assert_ne!(rt1, rt2);
    // Reusing a consumed token revokes the family and the subject.
    a.clock.fetch_add(1, Ordering::SeqCst);
    let again = call(&a, "POST", "/v1/auth/refresh", &[], &body);
    assert_eq!(field(&again, "kind"), "auth.revoked");
    let r3 = call(
        &a,
        "POST",
        "/v1/auth/refresh",
        &[],
        &format!(r#"{{"refresh_token":"{rt2}"}}"#),
    );
    assert_eq!(field(&r3, "kind"), "auth.revoked");
    a.clock.fetch_add(1, Ordering::SeqCst);
    let me = call(&a, "GET", "/v1/me", &[("Authorization", &bearer)], "");
    assert_eq!(field(&me, "kind"), "auth.revoked");

    // A fresh login works again; logout revokes its access token.
    let r = login(&a, "body");
    let bearer = format!("Bearer {}", field(&r, "access_token"));
    let out = call(
        &a,
        "POST",
        "/v1/auth/logout",
        &[("Authorization", &bearer)],
        "{}",
    );
    assert_eq!(out.status, 200);
    let me = call(&a, "GET", "/v1/me", &[("Authorization", &bearer)], "");
    assert_eq!(field(&me, "kind"), "auth.revoked");

    // Expiry, tampering and bad headers.
    let r = login(&a, "body");
    let tok = field(&r, "access_token");
    let mut bad = tok.clone();
    bad.replace_range(15..16, if &tok[15..16] == "A" { "B" } else { "A" });
    for (h, want) in [
        (format!("Bearer {bad}"), "auth.invalid"),
        (format!("Basic {tok}"), "auth.invalid"),
        ("Bearer".to_string(), "auth.invalid"),
    ] {
        let me = call(&a, "GET", "/v1/me", &[("Authorization", &h)], "");
        assert_eq!(field(&me, "kind"), want, "{h}");
    }
    a.clock.fetch_add(11 * 60, Ordering::SeqCst);
    let me = call(
        &a,
        "GET",
        "/v1/me",
        &[("Authorization", &format!("Bearer {tok}"))],
        "",
    );
    assert_eq!(field(&me, "kind"), "auth.expired");
}

#[test]
fn cookies_and_csrf() {
    let a = app();
    let r = login(&a, "cookie");
    assert_eq!(r.status, 200);
    let set = r.get("Set-Cookie").unwrap().to_string();
    assert!(set.starts_with("__Host-seha_rt=seha_rt_"), "{set}");
    assert!(
        set.ends_with("; Path=/; Max-Age=1209600; HttpOnly; Secure; SameSite=Strict"),
        "{set}"
    );
    let cookie = set.split(';').next().unwrap().to_string();
    let csrf = field(&r, "csrf_token");
    let bearer = format!("Bearer {}", field(&r, "access_token"));
    let origin = ("Origin", "https://app.example");

    let r2 = call(&a, "POST", "/v1/auth/refresh", &[("Cookie", &cookie)], "{}");
    assert_eq!(field(&r2, "kind"), "csrf.invalid");
    let r2 = call(
        &a,
        "POST",
        "/v1/auth/refresh",
        &[
            ("Cookie", &cookie),
            origin,
            ("Sec-Fetch-Site", "cross-site"),
        ],
        "{}",
    );
    assert_eq!(field(&r2, "kind"), "csrf.invalid");
    let r2 = call(
        &a,
        "POST",
        "/v1/auth/refresh",
        &[("Cookie", &cookie), origin],
        "{}",
    );
    assert_eq!(r2.status, 200, "{}", String::from_utf8_lossy(&r2.body));
    let cookie = r2
        .get("Set-Cookie")
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string();
    let csrf2 = field(&r2, "csrf_token");
    assert!(field(&r2, "refresh_token").is_empty());

    let both = call(
        &a,
        "POST",
        "/v1/auth/refresh",
        &[("Cookie", &cookie), origin],
        r#"{"refresh_token":"seha_rt_x"}"#,
    );
    assert_eq!(field(&both, "kind"), "request.malformed");

    let auth = ("Authorization", bearer.as_str());
    let out = call(
        &a,
        "POST",
        "/v1/auth/logout",
        &[auth, ("Cookie", &cookie), origin, ("Seha-CSRF", &csrf)],
        "{}",
    );
    assert_eq!(field(&out, "kind"), "csrf.invalid");
    let out = call(
        &a,
        "POST",
        "/v1/auth/logout",
        &[auth, ("Cookie", &cookie), origin, ("Seha-CSRF", &csrf2)],
        "{}",
    );
    assert_eq!(out.status, 200, "{}", String::from_utf8_lossy(&out.body));
    assert!(out.get("Set-Cookie").unwrap().contains("Max-Age=0"));
    let r3 = call(
        &a,
        "POST",
        "/v1/auth/refresh",
        &[("Cookie", &cookie), origin],
        "{}",
    );
    assert_eq!(field(&r3, "kind"), "auth.revoked");
}

#[test]
fn lockout_and_credentials() {
    let a = app();
    let bad = r#"{"email":"ann@example.org","password":"wrong password!"}"#;
    for _ in 0..5 {
        let r = call(&a, "POST", "/v1/auth/login", &[], bad);
        assert_eq!(
            (r.status, field(&r, "message")),
            (401, "Invalid credentials.".to_string())
        );
    }
    let r = login(&a, "body");
    assert_eq!((r.status, r.get("Retry-After")), (429, Some("1")));
    a.clock.fetch_add(2, Ordering::SeqCst);
    assert_eq!(login(&a, "body").status, 200);
    let r = call(
        &a,
        "POST",
        "/v1/auth/login",
        &[],
        r#"{"email":"nobody@example.org","password":"whatever it is"}"#,
    );
    assert_eq!(field(&r, "kind"), "auth.invalid");
}

const PAGE_ROUTES: &str = r#"
[[route]]
id = "home.show"
method = "GET"
path = "/"
access = "public"
public_reason = "The home page is public."
output = "schemas/home.out.json"
view = "home"

[[route]]
id = "login.show"
method = "GET"
path = "/login"
access = "public"
public_reason = "The sign-in form is public."
output = "schemas/empty.json"
view = "login"

[[route]]
id = "login.send"
method = "POST"
path = "/login"
access = "public"
public_reason = "Signing in needs no prior identity."
input = "schemas/login.form.json"
output = "schemas/empty.json"
view = "login"
redirect = "/notes"

[[route]]
id = "notes.page"
method = "GET"
path = "/notes"
access = "session"
output = "schemas/me.out.json"
view = "notes"

[[route]]
id = "logout.page"
method = "POST"
path = "/logout"
access = "session"
input = "schemas/empty.json"
output = "schemas/empty.json"
view = "notes"
redirect = "/"
"#;

fn page_app() -> App {
    let root = temp("pages");
    project(&root);
    let mut routes = std::fs::read_to_string(root.join("contract/routes.toml")).unwrap();
    routes.push_str(PAGE_ROUTES);
    std::fs::write(root.join("contract/routes.toml"), routes).unwrap();
    std::fs::write(
        root.join("seha.toml"),
        "[project]\nname = \"notes\"\nlocale = \"en\"\n[ui]\nkind = \"matcho\"\n",
    )
    .unwrap();
    let s = |n: &str, b: &str| std::fs::write(root.join("contract/schemas").join(n), b).unwrap();
    s(
        "home.out.json",
        r#"{"type":"object","additionalProperties":false,"properties":{"title":{"type":"string","maxLength":50}}}"#,
    );
    s(
        "login.form.json",
        r#"{"type":"object","additionalProperties":false,"required":["email","password"],"properties":{"email":{"type":"string","maxLength":200},"password":{"type":"string","maxLength":200,"x-seha-secret":true}}}"#,
    );
    let v = |n: &str, b: &str| {
        let p = root.join("app/views").join(n);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b).unwrap();
    };
    v("home.matcho", "<h1>{ title }</h1>\n");
    v(
        "login.matcho",
        "<form method=\"post\" action=\"/login\"><input name=\"email\" value=\"{ form.values.email }\"><input name=\"password\" value=\"{ form.values.password }\"><if form.errors.password><p>{ form.messages.password }</p></if></form>\n",
    );
    v(
        "notes.matcho",
        "<p>{ user.id } { sub }</p><form method=\"post\" action=\"/logout\"></form>\n",
    );
    v("errors/404.matcho", "<p>missing: { message }</p>\n");
    std::fs::create_dir_all(root.join("public/css")).unwrap();
    std::fs::write(root.join("public/css/app.css"), "p{}").unwrap();
    std::fs::write(root.join("public/.secret.css"), "x").unwrap();

    let clock = Arc::new(AtomicU64::new(1_797_400_000));
    let c1 = Arc::clone(&clock);
    let mut o = Options::new(&root);
    o.env = "test".into();
    o.log = Some(Box::new(std::io::sink()));
    o.clock = Some(Box::new(move || {
        Duration::from_secs(c1.load(Ordering::SeqCst))
    }));
    let mut k = Kernel::boot(o).unwrap();
    let cfg = Config::load(&root, "test").unwrap();
    let accounts = Arc::new(MemoryAccounts::default());
    let c2 = Arc::clone(&clock);
    let s = Service::new(&cfg, &root, accounts.clone(), Stores::default())
        .unwrap()
        .with_clock(Box::new(move || {
            Duration::from_secs(c2.load(Ordering::SeqCst))
        }));
    accounts.put(Account {
        id: "u1".into(),
        email: "ann@example.org".into(),
        password_hash: s.hasher().hash(PASS).unwrap(),
        scopes: vec!["notes:read".into()],
        disabled: false,
    });
    assert!(k.check().is_err(), "a POST page needs the page key");
    let s = Arc::new(s);
    s.register(&mut k);
    let sub = |c: &mut seha_core::gateway::Call| {
        let sub = c
            .principal
            .as_ref()
            .map(|p| p.subject.clone())
            .unwrap_or_default();
        Ok(Value::Object(
            [("sub".to_string(), Value::from(sub))].into(),
        ))
    };
    k.handle("me.show", sub);
    k.handle("notes.page", sub);
    k.handle("home.show", |_| {
        Ok(Value::Object(
            [("title".to_string(), Value::from("<Notes>"))].into(),
        ))
    });
    k.handle("login.show", |_| Ok(Value::Object(Default::default())));
    k.handle("login.send", |c| {
        let get = |k: &str| {
            c.input
                .as_ref()
                .and_then(|v| v.get(k))
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string()
        };
        let (e, p) = (get("email"), get("password"));
        c.sign_in(&e, &p)?;
        Ok(Value::Object(Default::default()))
    });
    k.handle("logout.page", |c| {
        c.sign_out()?;
        Ok(Value::Object(Default::default()))
    });
    k.check().unwrap();
    App { k, clock }
}

fn page(a: &App, method: &str, path: &str, cookie: &str, form: &str) -> Response {
    let mut r = Request::new(method, path, "192.0.2.9".parse().unwrap());
    r.headers.push(("host".into(), "site.example".into()));
    if !cookie.is_empty() {
        r.headers.push(("cookie".into(), cookie.into()));
    }
    if method == "POST" {
        r.headers
            .push(("origin".into(), "https://site.example".into()));
        r.headers.push((
            "content-type".into(),
            "application/x-www-form-urlencoded".into(),
        ));
    }
    r.body = Body::Bytes(form.as_bytes().to_vec());
    a.k.respond(&r)
}

fn text(r: &Response) -> String {
    String::from_utf8(r.body.clone()).unwrap()
}

fn token(r: &Response) -> String {
    let b = text(r);
    let at = b.find("name=\"_csrf\" value=\"").expect("csrf field") + 20;
    b[at..at + b[at..].find('"').unwrap()].to_string()
}

fn cookie_value(r: &Response, name: &str) -> String {
    r.headers
        .get("Set-Cookie")
        .into_iter()
        .flatten()
        .find_map(|c| c.strip_prefix(&format!("{name}=")))
        .map(|c| c.split(';').next().unwrap().to_string())
        .unwrap_or_default()
}

#[test]
fn pages_forms_and_sessions() {
    let a = page_app();
    let r = page(&a, "GET", "/", "", "");
    assert_eq!(r.status, 200);
    assert_eq!(text(&r), "<h1>&lt;Notes&gt;</h1>\n");
    assert!(
        r.get("Content-Security-Policy")
            .unwrap()
            .contains("form-action 'self'")
    );
    assert_eq!(r.get("Content-Type"), Some("text/html; charset=utf-8"));
    assert_eq!(r.get("Referrer-Policy"), Some("same-origin"));

    let r = page(&a, "GET", "/notes", "", "");
    assert_eq!(r.status, 401);
    let r = page(&a, "GET", "/nothing", "", "");
    assert_eq!(
        (r.status, text(&r).as_str()),
        (404, "<p>missing: Resource not found.</p>\n")
    );

    let r = page(&a, "GET", "/login", "", "");
    assert_eq!(r.status, 200);
    let pre = cookie_value(&r, "__Host-seha_pre");
    assert_eq!(pre.len(), 43);
    let tok = token(&r);
    let pre_c = format!("__Host-seha_pre={pre}");

    let form = |pw: &str, t: &str| format!("email=ann%40example.org&password={pw}&_csrf={t}");
    assert_eq!(
        page(&a, "POST", "/login", &pre_c, &form("x", "")).status,
        403
    );
    assert_eq!(page(&a, "POST", "/login", "", &form("x", &tok)).status, 403);
    let r = page(&a, "POST", "/login", &pre_c, &form("wrong-password", &tok));
    assert_eq!(r.status, 422);
    let b = text(&r);
    assert!(b.contains("value=\"ann@example.org\""), "{b}");
    assert!(!b.contains("wrong-password"), "{b}");
    assert!(b.contains("<p>Invalid email or password.</p>"), "{b}");

    let r = page(
        &a,
        "POST",
        "/login",
        &pre_c,
        &form("correct+horse+battery", &tok),
    );
    assert_eq!(r.status, 303, "{}", text(&r));
    assert_eq!(r.get("Location"), Some("/notes"));
    let sess = cookie_value(&r, "__Host-seha_page");
    assert_eq!(sess.len(), 43);
    let sess_c = format!("__Host-seha_page={sess}");

    let r = page(&a, "GET", "/notes", &sess_c, "");
    assert_eq!(r.status, 200);
    assert!(text(&r).starts_with("<p>u1 u1</p>"));
    let out_tok = token(&r);
    assert_eq!(
        call(&a, "GET", "/v1/me", &[("Cookie", &sess_c)], "").status,
        401
    );

    // The pre-session token does not stand for the signed-in session.
    assert_eq!(
        page(
            &a,
            "POST",
            "/logout",
            &format!("{sess_c}; {pre_c}"),
            &format!("_csrf={tok}")
        )
        .status,
        403
    );
    let r = page(&a, "POST", "/logout", &sess_c, &format!("_csrf={out_tok}"));
    assert_eq!((r.status, r.get("Location")), (303, Some("/")));
    assert!(
        r.headers["Set-Cookie"]
            .iter()
            .any(|c| c.contains("Max-Age=0"))
    );
    assert_eq!(page(&a, "GET", "/notes", &sess_c, "").status, 401);

    // Sliding expiry.
    let r = page(
        &a,
        "POST",
        "/login",
        &pre_c,
        &form("correct+horse+battery", &tok),
    );
    let sess_c = format!("__Host-seha_page={}", cookie_value(&r, "__Host-seha_page"));
    a.clock.fetch_add(13 * 86_400, Ordering::SeqCst);
    assert_eq!(page(&a, "GET", "/notes", &sess_c, "").status, 200);
    a.clock.fetch_add(13 * 86_400, Ordering::SeqCst);
    assert_eq!(
        page(&a, "GET", "/notes", &sess_c, "").status,
        200,
        "renewed"
    );
    a.clock.fetch_add(15 * 86_400, Ordering::SeqCst);
    assert_eq!(page(&a, "GET", "/notes", &sess_c, "").status, 401);

    // logout_all closes page sessions.
    let r = page(
        &a,
        "POST",
        "/login",
        &pre_c,
        &form("correct+horse+battery", &tok),
    );
    let sess_c = format!("__Host-seha_page={}", cookie_value(&r, "__Host-seha_page"));
    let at = field(&login(&a, "body"), "access_token");
    let r = call(
        &a,
        "POST",
        "/v1/auth/logout-all",
        &[("Authorization", &format!("Bearer {at}"))],
        "{}",
    );
    assert_eq!(r.status, 200, "{}", text(&r));
    assert_eq!(page(&a, "GET", "/notes", &sess_c, "").status, 401);

    // Assets.
    let r = page(&a, "GET", "/assets/css/app.css", "", "");
    assert_eq!(
        (r.status, r.get("Content-Type")),
        (200, Some("text/css; charset=utf-8"))
    );
    for bad in [
        "/assets/.secret.css",
        "/assets/css/../css/app.css",
        "/assets/css/app.exe",
    ] {
        assert_eq!(page(&a, "GET", bad, "", "").status, 404, "{bad}");
    }
}
