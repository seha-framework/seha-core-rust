//! Controllers on SQLite: default actions, pagination, a written action and
//! the start refusals.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use seha_core::Value;
use seha_core::data::Sqlite;
use seha_core::gateway::http::{Body, Request};
use seha_core::gateway::{Kernel, Options};
use seha_core::mvc::{self, Controller};
use seha_core::strata;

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

const NOTE: &str = r#"model = "note"
timestamps = true
order = ["rank"]
filter = ["rank"]

[[field]]
name = "title"
type = "string"
length = 80
required = true

[[field]]
name = "rank"
type = "int"
min = 0
max = 9
default = 0
"#;

const ROUTES: &str = r#"
[[resource]]
name = "notes"
model = "note"
path = "/v1/notes"
access = "public"
public_reason = "Notes are public in this test."
public_write_reason = "Anyone may write notes in this test."
actions = ["index", "show", "create", "update", "delete"]
"#;

static N: AtomicU64 = AtomicU64::new(0);

fn project(note: &str, routes: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "seha-mvc-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["config/env", "contract/models", "contract/schemas"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    std::fs::write(
        dir.join("seha.toml"),
        "[project]\nname = \"notes\"\nlocale = \"en\"\n",
    )
    .unwrap();
    std::fs::write(dir.join("config/base.toml"), BASE).unwrap();
    std::fs::write(dir.join("config/env/test.toml"), "").unwrap();
    std::fs::write(dir.join("contract/routes.toml"), routes).unwrap();
    std::fs::write(dir.join("contract/models/note.toml"), note).unwrap();
    let models = seha_core::model::Set::load(&dir).unwrap();
    let sid = "20261217_000000_create_notes";
    std::fs::create_dir_all(dir.join("data/strata").join(sid)).unwrap();
    std::fs::write(
        dir.join("data/strata").join(sid).join("strata.toml"),
        models.stratum_toml("note", sid),
    )
    .unwrap();
    dir
}

fn boot(
    root: &std::path::Path,
    ctls: BTreeMap<String, Controller>,
    with_db: bool,
) -> (Kernel, Result<(), String>) {
    let mut o = Options::new(root);
    o.env = "test".into();
    o.log = Some(Box::new(std::io::sink()));
    let mut k = Kernel::boot(o).unwrap();
    let db = Sqlite::open(root, "sqlite:var/t.sqlite", 5000).unwrap();
    strata::lay(&db, &strata::load(root).unwrap(), "", false).unwrap();
    let db: Option<Arc<dyn seha_core::repo::Db>> = if with_db { Some(Arc::new(db)) } else { None };
    let r = mvc::mount(
        &mut k,
        mvc::Options {
            db,
            cursor_key: vec![1; 32],
        },
        ctls,
    );
    (k, r)
}

fn call(k: &Kernel, method: &str, target: &str, body: &str) -> (u16, Value) {
    let peer: IpAddr = "203.0.113.7".parse().unwrap();
    let mut r = Request::new(method, target, peer);
    if !body.is_empty() {
        r.headers
            .push(("content-type".into(), "application/json".into()));
    }
    r.body = Body::Bytes(body.as_bytes().to_vec());
    let res = k.respond(&r);
    (
        res.status,
        seha_core::json::decode(&res.body).unwrap_or(Value::Null),
    )
}

fn one(name: &str) -> BTreeMap<String, Controller> {
    BTreeMap::from([(name.to_string(), Controller::default())])
}

#[test]
fn default_actions() {
    let root = project(NOTE, ROUTES);
    let (k, r) = boot(&root, one("notes"), true);
    r.unwrap();
    let mut ids = Vec::new();
    for (i, t) in ["a", "b", "c"].iter().enumerate() {
        let (s, b) = call(
            &k,
            "POST",
            "/v1/notes",
            &format!("{{\"title\":\"{t}\",\"rank\":{i}}}"),
        );
        assert_eq!(s, 201, "{b:?}");
        ids.push(
            b.get("data")
                .unwrap()
                .get("id")
                .unwrap()
                .as_str()
                .unwrap()
                .to_string(),
        );
    }
    let (s, b) = call(&k, "GET", "/v1/notes?limit=2&order=rank", "");
    let page = b.get("meta").unwrap().get("page").unwrap().clone();
    assert_eq!((s, page.get("limit")), (200, Some(&Value::Int(2))));
    let next = page.get("next").unwrap().as_str().unwrap().to_string();
    let (_, b) = call(
        &k,
        "GET",
        &format!("/v1/notes?limit=2&order=rank&cursor={next}"),
        "",
    );
    let items = b
        .get("data")
        .unwrap()
        .get("items")
        .unwrap()
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].get("title"), Some(&Value::from("c")));
    assert_eq!(call(&k, "GET", "/v1/notes?order=title", "").0, 422);
    assert_eq!(call(&k, "GET", &format!("/v1/notes/{}", ids[1]), "").0, 200);
    let (_, b) = call(
        &k,
        "PATCH",
        &format!("/v1/notes/{}", ids[1]),
        "{\"title\":\"B\"}",
    );
    assert_eq!(b.get("data").unwrap().get("title"), Some(&Value::from("B")));
    assert_eq!(
        call(&k, "DELETE", &format!("/v1/notes/{}", ids[1]), "").0,
        200
    );
    assert_eq!(call(&k, "GET", &format!("/v1/notes/{}", ids[1]), "").0, 404);
    std::fs::remove_dir_all(&root).ok();
}

#[test]
fn written_action_and_refusals() {
    let root = project(NOTE, ROUTES);
    let mut ctls = one("notes");
    ctls.get_mut("notes").unwrap().show = Some(Box::new(|c| {
        Ok(Value::object([
            ("id", Value::from(c.params["id"].as_str())),
            ("title", Value::from("written")),
            ("rank", Value::Int(0)),
            ("created_at", Value::from("2026-12-17T00:00:00Z")),
            ("updated_at", Value::from("2026-12-17T00:00:00Z")),
        ]))
    }));
    let (k, r) = boot(&root, ctls, true);
    r.unwrap();
    let (_, b) = call(
        &k,
        "GET",
        "/v1/notes/0193a000-0000-7000-8000-000000000001",
        "",
    );
    assert_eq!(
        b.get("data").unwrap().get("title"),
        Some(&Value::from("written"))
    );
    assert!(
        boot(&root, BTreeMap::new(), true)
            .1
            .unwrap_err()
            .contains("no controller")
    );
    let mut two = one("notes");
    two.insert("ghosts".into(), Controller::default());
    assert!(boot(&root, two, true).1.unwrap_err().contains("ghosts"));
    assert!(
        boot(&root, one("notes"), false)
            .1
            .unwrap_err()
            .contains("no database")
    );
    std::fs::remove_dir_all(&root).ok();
}

/// The same answers when the model is served by a unit through its socket.
#[test]
fn model_served_by_unit() {
    let local = project(NOTE, ROUTES);
    let (lk, r) = boot(&local, one("notes"), true);
    r.unwrap();
    let served = NOTE.replace("timestamps = true", "timestamps = true\nunit = \"data\"");
    let root = project(&served, ROUTES);
    std::fs::write(root.join("config/env/local.toml"), "").unwrap();
    seha_core::auth::keys::rotate(&root.join("var/keys"), 1_800_000_000).unwrap();
    let db = Sqlite::open(&root, "sqlite:var/u.sqlite", 5000).unwrap();
    strata::lay(&db, &strata::load(&root).unwrap(), "", false).unwrap();
    let token = [9u8; 32];
    let mut u = seha_core::unit::Server::new(token);
    let mine = u.serve_models(&root, "data", Some(Arc::new(db))).unwrap();
    assert_eq!(mine, vec!["note".to_string()]);
    let sock = seha_core::unit::socket_path(&root, "data");
    let s = sock.clone();
    std::thread::spawn(move || u.serve(&s));
    for _ in 0..200 {
        if sock.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    let mut o = Options::new(&root);
    o.env = "test".into();
    o.log = Some(Box::new(std::io::sink()));
    let mut gk = Kernel::boot(o).unwrap();
    let opts = mvc::Options {
        db: None,
        cursor_key: vec![1; 32],
    };
    mvc::mount_units(&mut gk, opts, one("notes"), Some(token)).unwrap();

    let volatile = regex::Regex::new(
        r#"[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}|\d{4}-\d\d-\d\dT[0-9:.]+Z|"trace":"[0-9A-Z]{26}"|"next":"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+""#,
    )
    .unwrap();
    let scenario = |k: &Kernel| -> Vec<String> {
        let mut out = Vec::new();
        let mut ids = Vec::new();
        let mut add = |(s, b): (u16, Value)| {
            out.push(format!(
                "{s} {}",
                volatile.replace_all(&seha_core::json::compact(&b), "~")
            ));
            b
        };
        for (i, t) in ["a", "b", "c"].iter().enumerate() {
            let b = add(call(
                k,
                "POST",
                "/v1/notes",
                &format!("{{\"title\":\"{t}\",\"rank\":{i}}}"),
            ));
            ids.push(
                b.get("data")
                    .unwrap()
                    .get("id")
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string(),
            );
        }
        let b = add(call(k, "GET", "/v1/notes?limit=2&order=rank", ""));
        let next = b
            .get("meta")
            .unwrap()
            .get("page")
            .unwrap()
            .get("next")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        add(call(
            k,
            "GET",
            &format!("/v1/notes?limit=2&order=rank&cursor={next}"),
            "",
        ));
        add(call(k, "GET", "/v1/notes?order=title", ""));
        add(call(k, "GET", "/v1/notes?rank=1", ""));
        add(call(
            k,
            "POST",
            "/v1/notes",
            "{\"title\":\"x\",\"rank\":12}",
        ));
        add(call(k, "GET", &format!("/v1/notes/{}", ids[1]), ""));
        add(call(
            k,
            "PATCH",
            &format!("/v1/notes/{}", ids[1]),
            "{\"title\":\"B\"}",
        ));
        add(call(k, "DELETE", &format!("/v1/notes/{}", ids[1]), ""));
        add(call(k, "GET", &format!("/v1/notes/{}", ids[1]), ""));
        out
    };
    assert_eq!(scenario(&lk), scenario(&gk));
    std::fs::remove_dir_all(&local).ok();
    std::fs::remove_dir_all(&root).ok();
}

/// The gateway refuses a unit that does not answer, and one that does not
/// serve the operations of its model.
#[test]
fn unit_operations_checked() {
    let served = NOTE.replace("timestamps = true", "timestamps = true\nunit = \"data\"");
    let root = project(&served, ROUTES);
    let mount = |root: &std::path::Path| {
        let mut o = Options::new(root);
        o.env = "test".into();
        o.log = Some(Box::new(std::io::sink()));
        let mut k = Kernel::boot(o).unwrap();
        let opts = mvc::Options {
            db: None,
            cursor_key: vec![1; 32],
        };
        mvc::mount_units(&mut k, opts, one("notes"), Some([3u8; 32])).unwrap_err()
    };
    let started = std::time::Instant::now();
    let e = mount(&root);
    assert!(
        e.contains("data") && started.elapsed().as_secs() >= 9,
        "{e}"
    );
    let sock = seha_core::unit::socket_path(&root, "data");
    let s = sock.clone();
    std::thread::spawn(move || seha_core::unit::Server::new([3u8; 32]).serve(&s));
    let e = mount(&root);
    assert!(
        e.contains("model:note.find") && e.contains("model:note.delete"),
        "{e}"
    );
    std::fs::remove_dir_all(&root).ok();
}
