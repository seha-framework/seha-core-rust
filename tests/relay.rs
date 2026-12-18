//! Shared delegation cases (spec/conformance/routes): Rust gateway, Python unit.

use seha_core::Value;
use seha_core::gateway::http::{Body, Request};
use seha_core::gateway::{Kernel, Options};
use std::path::{Path, PathBuf};
use std::time::Duration;

fn copy_tree(src: &Path, dst: &Path) {
    for e in std::fs::read_dir(src).unwrap() {
        let p = e.unwrap().path();
        let to = dst.join(p.file_name().unwrap());
        if p.is_dir() {
            std::fs::create_dir_all(&to).unwrap();
            copy_tree(&p, &to);
        } else {
            std::fs::copy(&p, &to).unwrap();
        }
    }
}

fn s(v: &Value, k: &str) -> String {
    v.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

#[test]
fn shared_cases() {
    if std::process::Command::new("python3")
        .arg("-V")
        .output()
        .is_err()
    {
        return;
    }
    let spec = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/routes");
    let cs = seha_core::json::decode(&std::fs::read(spec.join("cases.json")).unwrap()).unwrap();
    let missing = cs.get("missing_check").unwrap();
    let mut b = [0u8; 32];
    seha_core::gateway::support::random(&mut b);
    let token = seha_core::auth::codec::url_encode(&b);
    for extra in ["".to_string(), s(missing, "extra_route")] {
        let mut r = [0u8; 4];
        seha_core::gateway::support::random(&mut r);
        let root = PathBuf::from("/tmp").join(format!("r{}", seha_core::auth::codec::hex(&r)));
        std::fs::create_dir_all(root.join("var/run")).unwrap();
        std::fs::set_permissions(
            root.join("var/run"),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )
        .unwrap();
        copy_tree(&spec.join("project"), &root);
        let routes = root.join("contract/routes.toml");
        let mut text = std::fs::read_to_string(&routes).unwrap();
        text.push_str(&extra);
        std::fs::write(&routes, text).unwrap();
        let sock = root.join(format!("var/run/{}.sock", s(&cs, "unit")));
        let mut unit = std::process::Command::new("python3")
            .arg("-I")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../python/tests/conformance_unit.py"))
            .env("SEHA_UNIT_SOCKET", &sock)
            .env("SEHA_UNIT_TOKEN", &token)
            .spawn()
            .unwrap();
        let mut o = Options::new(&root);
        o.env = "test".into();
        o.log = Some(Box::new(std::io::sink()));
        o.unit_token = Some(b);
        let k = Kernel::boot(o).unwrap();
        k.check().unwrap();
        let checked = k.check_units(Duration::from_secs(10));
        if !extra.is_empty() {
            let e = checked.err().unwrap_or_default();
            assert!(e.contains(&s(missing, "error_contains")), "{e}");
        } else {
            checked.unwrap();
            let Some(Value::Array(cases)) = cs.get("cases") else {
                panic!("no cases")
            };
            for c in cases {
                let name = s(c, "name");
                let mut req =
                    Request::new(&s(c, "method"), &s(c, "path"), "127.0.0.1".parse().unwrap());
                req.headers
                    .push(("content-type".into(), "application/json".into()));
                req.body = Body::Bytes(
                    c.get("body")
                        .map(|b| seha_core::json::compact(b).into_bytes())
                        .unwrap_or_default(),
                );
                let res = k.respond(&req);
                let raw = String::from_utf8_lossy(&res.body).to_string();
                let out = seha_core::json::decode(&res.body).unwrap();
                let want = match c.get("status") {
                    Some(Value::Int(n)) => *n,
                    _ => 0,
                };
                assert_eq!(i64::from(res.status), want, "{name}: {raw}");
                if let Some(d) = c.get("data") {
                    assert_eq!(out.get("data"), Some(d), "{name}: {raw}");
                }
                if let Some(kd) = c.get("kind") {
                    assert_eq!(
                        out.get("error").and_then(|e| e.get("kind")),
                        Some(kd),
                        "{name}"
                    );
                }
                if let Some(p) = c.get("page") {
                    assert_eq!(
                        out.get("meta").and_then(|m| m.get("page")),
                        Some(p),
                        "{name}: {raw}"
                    );
                }
                let absent = s(c, "absent");
                assert!(
                    absent.is_empty() || !raw.contains(&absent),
                    "{name}: leaked"
                );
            }
        }
        let _ = unit.kill();
        let _ = unit.wait();
        let _ = std::fs::remove_dir_all(&root);
    }
}
