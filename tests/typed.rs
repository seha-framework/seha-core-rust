//! Typed model code (app/models/) on the shared case of spec/conformance/typed.

use std::path::{Path, PathBuf};

use seha_core::Value;
use seha_core::model::Set;
use seha_core::typed;

fn project(tag: &str) -> (PathBuf, Value) {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/typed/cases.json");
    let c = seha_core::json::decode(&std::fs::read(p).unwrap()).unwrap();
    let d = std::env::temp_dir().join(format!("seha-typed-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("contract/models")).unwrap();
    std::fs::write(
        d.join("seha.toml"),
        "[project]\nname = \"demo\"\nlang = \"rust\"\n",
    )
    .unwrap();
    std::fs::write(
        d.join("contract/account.toml"),
        c.get("account").and_then(Value::as_str).unwrap(),
    )
    .unwrap();
    for (name, body) in c.get("models").and_then(Value::as_object).unwrap() {
        std::fs::write(
            d.join(format!("contract/models/{name}.toml")),
            body.as_str().unwrap(),
        )
        .unwrap();
    }
    (d, c)
}

#[test]
fn shared_case() {
    let (root, c) = project("shape");
    let set = Set::load(&root).unwrap();
    for (name, want) in c.get("want").and_then(Value::as_object).unwrap() {
        let digest = want.get("digest").and_then(Value::as_str).unwrap();
        assert_eq!(typed::digest(&root, name).unwrap(), digest, "{name}");
        let sh = typed::shape(&set, name).unwrap();
        assert_eq!(
            seha_core::json::canonical(&sh.to_value()),
            seha_core::json::canonical(want.get("shape").unwrap()),
            "{name}"
        );
        let src = typed::source(&set, name, digest).unwrap();
        assert_eq!(typed::source_digest(&src), digest);
        assert!(
            src.contains(&format!("pub struct {} {{", sh.type_name)),
            "{src}"
        );
        for f in &sh.fields {
            let t = match f.kind {
                "int" => "i64",
                "bool" => "bool",
                _ => "String",
            };
            let t = if f.optional {
                format!("Option<{t}>")
            } else {
                t.to_string()
            };
            assert!(
                src.contains(&format!("    pub {}: {t},\n", f.name)),
                "{name}.{}:\n{src}",
                f.name
            );
        }
        let hidden = sh.fields.iter().any(|f| f.hidden);
        let head = &src[..src
            .find(&format!("pub struct {} {{", sh.type_name))
            .unwrap()];
        if hidden {
            assert!(
                !head.lines().next_back().unwrap_or("").contains("Debug"),
                "{src}"
            );
        }
        for r in &sh.relations {
            assert!(
                src.contains(&format!("    pub {}: Option<", r.name)),
                "{src}"
            );
        }
        for s in &sh.seams {
            assert!(src.contains(&format!("pub fn seam_{}(", s.name)), "{src}");
        }
    }
}

#[test]
fn stale_and_write() {
    let (root, _) = project("stale");
    let set = Set::load(&root).unwrap();
    assert_eq!(
        typed::stale(&root, &set),
        ["app/models/author.rs", "app/models/blog_post.rs"]
    );
    for name in set.0.keys() {
        typed::write(&root, &set, name).unwrap();
    }
    assert!(typed::stale(&root, &set).is_empty());
    let m = std::fs::read_to_string(root.join("app/models/mod.rs")).unwrap();
    assert!(
        m.contains("pub mod author;\n") && m.contains("pub mod blog_post;\n"),
        "{m}"
    );
    typed::write(&root, &set, "author").unwrap();
    let again = std::fs::read_to_string(root.join("app/models/mod.rs")).unwrap();
    assert_eq!(m, again);
    let p = root.join("contract/models/author.toml");
    let mut body = std::fs::read_to_string(&p).unwrap();
    body.push('\n');
    std::fs::write(&p, body).unwrap();
    assert_eq!(typed::stale(&root, &set), ["app/models/author.rs"]);
}
