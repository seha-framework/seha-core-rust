//! `lode cut gallery` on the shared case of spec/conformance/gallery.

use std::path::{Path, PathBuf};

use seha_core::Value;
use seha_core::contract::Contract;

fn walk(root: &Path, dir: &str, out: &mut Vec<(String, String)>) {
    let Ok(entries) = std::fs::read_dir(root.join(dir)) else {
        return;
    };
    for e in entries.flatten() {
        let rel = format!("{dir}/{}", e.file_name().to_string_lossy());
        if e.path().is_dir() {
            walk(root, &rel, out);
        } else if rel.ends_with(".matcho") || rel.ends_with(".css") {
            out.push((rel, std::fs::read_to_string(e.path()).unwrap()));
        }
    }
}

fn project() -> PathBuf {
    let d = std::env::temp_dir().join(format!("seha-gallery-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    let put = |rel: &str, body: &str| {
        let p = d.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    };
    put(
        "seha.toml",
        "[project]\nname = \"demo\"\n[ui]\nkind = \"matcho\"\n",
    );
    put("contract/routes.toml", "");
    put(
        "app/handlers/mod.rs",
        "//! Handlers.\n\nuse seha_core::gateway::Kernel;\n\npub fn register(k: &mut Kernel) {\n    let _ = k;\n}\n",
    );
    put(
        "app/controllers/mod.rs",
        "//! Controllers.\n\nuse std::collections::BTreeMap;\n\nuse seha_core::mvc::Controller;\n\npub fn all() -> BTreeMap<String, Controller> {\n    BTreeMap::new()\n}\n",
    );
    d
}

#[test]
fn shared_case() {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/gallery/cases.json");
    let c = seha_core::json::decode(&std::fs::read(p).unwrap()).unwrap();
    seha_core::i18n::set_locale("en");
    let root = project();
    for (name, body) in c.get("models").and_then(Value::as_object).unwrap() {
        let p = root.join("contract/models").join(format!("{name}.toml"));
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body.as_str().unwrap()).unwrap();
    }
    let order = c.get("order").and_then(Value::as_array).unwrap();
    for name in order {
        seha_core::cut::gallery(&root, name.as_str().unwrap()).unwrap();
    }
    assert!(
        seha_core::cut::gallery(&root, order[0].as_str().unwrap()).is_err(),
        "second gallery for the same model accepted"
    );
    assert!(seha_core::cut::gallery(&root, "ghost").is_err());

    let ct = Contract::load(&root).unwrap();
    let mut got: Vec<Value> = ct
        .routes
        .values()
        .filter(|r| r.id.starts_with("gallery.") || r.id.starts_with("gallery_"))
        .map(|r| {
            let mut o = vec![
                ("id", Value::from(r.id.as_str())),
                ("method", Value::from(r.method.as_str())),
                ("path", Value::from(r.path.as_str())),
                ("access", Value::from(r.access.as_str())),
            ];
            if !r.scopes.is_empty() {
                let s = r.scopes.iter().map(|s| Value::from(s.as_str())).collect();
                o.push(("scopes", Value::Array(s)));
            }
            if !r.view.is_empty() {
                o.push(("view", Value::from(r.view.as_str())));
            }
            if !r.redirect.is_empty() {
                o.push(("redirect", Value::from(r.redirect.as_str())));
            }
            Value::object(o)
        })
        .collect();
    got.sort_by(|a, b| {
        a.get("id")
            .and_then(Value::as_str)
            .cmp(&b.get("id").and_then(Value::as_str))
    });
    let want = c.get("routes").unwrap();
    assert_eq!(
        seha_core::json::canonical(&Value::Array(got)),
        seha_core::json::canonical(want)
    );

    let mut files = Vec::new();
    walk(&root, "app/views", &mut files);
    walk(&root, "public", &mut files);
    for e in std::fs::read_dir(root.join("contract/schemas"))
        .unwrap()
        .flatten()
    {
        let n = e.file_name().to_string_lossy().to_string();
        if n.starts_with("gallery.") {
            files.push((
                format!("contract/schemas/{n}"),
                std::fs::read_to_string(e.path()).unwrap(),
            ));
        }
    }
    let want = c.get("files").and_then(Value::as_object).unwrap();
    for (rel, body) in &files {
        let w = want.get(rel).and_then(Value::as_str);
        assert_eq!(Some(body.as_str()), w, "{rel}");
    }
    assert_eq!(
        files.len(),
        want.len(),
        "files: {:?}",
        files.iter().map(|f| &f.0).collect::<Vec<_>>()
    );

    let handlers = std::fs::read_to_string(root.join("app/handlers/mod.rs")).unwrap();
    for rid in [
        "gallery.sign_in",
        "gallery.sign_in_send",
        "gallery.home",
        "gallery.sign_out",
    ] {
        assert_eq!(
            handlers.matches(&format!("k.handle(\"{rid}\"")).count(),
            1,
            "{handlers}"
        );
    }
    let ctl = std::fs::read_to_string(root.join("app/controllers/mod.rs")).unwrap();
    assert!(
        ctl.contains("mod gallery_posts;") && ctl.contains("mod gallery_members;"),
        "{ctl}"
    );
}
