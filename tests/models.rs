//! The model layer against the shared cases of spec/conformance/models.

use std::collections::BTreeMap;
use std::path::Path;

use seha_core::model::{self, KINDS, Set};
use seha_core::schema::Schema;

#[test]
fn conformance() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/models");
    let mut n = 0;
    let mut dirs: Vec<_> = std::fs::read_dir(&base)
        .expect("cases")
        .filter_map(Result::ok)
        .filter(|e| e.path().is_dir())
        .collect();
    dirs.sort_by_key(|e| e.file_name());
    for e in dirs {
        n += 1;
        let dir = e.path();
        let name = e.file_name().to_string_lossy().into_owned();
        let case = std::fs::read_to_string(dir.join("case.json")).unwrap();
        let refused = case.contains("\"refused\":true") || case.contains("\"refused\": true");
        let set = Set::load(&dir);
        if refused {
            assert!(set.is_err(), "{name}: accepted");
            continue;
        }
        let set = set.unwrap_or_else(|e| panic!("{name}: {e}"));
        let mut got = BTreeMap::new();
        for (m, md) in &set.0 {
            for kind in KINDS {
                let v = set.schema(m, kind).unwrap();
                let body = model::canonical(&v);
                Schema::compile(body.as_bytes()).unwrap_or_else(|e| panic!("{name}: {e}"));
                got.insert(
                    format!("{}.json", model::reference(m, kind).replacen(':', ".", 1)),
                    body,
                );
            }
            got.insert(
                format!("stratum.{m}.toml"),
                set.stratum_toml(m, &format!("20261217_000000_create_{}", md.table)),
            );
        }
        let files = std::fs::read_dir(dir.join("expected")).unwrap().count();
        assert_eq!(files, got.len(), "{name}: file count");
        for (f, body) in got {
            let want = std::fs::read_to_string(dir.join("expected").join(&f)).unwrap();
            assert_eq!(body, want, "{name}/{f}");
        }
    }
    assert!(n > 0);
    for (r, ok) in [
        ("model:post", true),
        ("model:post.create", true),
        ("model:post.other", false),
        ("model:", false),
        ("schemas/x.json", false),
        ("model:Post", false),
    ] {
        assert_eq!(model::parse_ref(r).is_some(), ok, "{r}");
    }
}

#[test]
fn resources() {
    use seha_core::contract::Contract;
    use seha_core::emit;
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/resources");
    let mut n = 0;
    for e in std::fs::read_dir(&base)
        .expect("cases")
        .filter_map(Result::ok)
    {
        let dir = e.path();
        if !dir.is_dir() {
            continue;
        }
        n += 1;
        let name = e.file_name().to_string_lossy().into_owned();
        let case = std::fs::read_to_string(dir.join("case.json")).unwrap();
        let c = Contract::load(&dir);
        if case.contains("true") {
            assert!(c.is_err(), "{name}: accepted");
            continue;
        }
        let c = c.unwrap_or_else(|e| panic!("{name}: {e}"));
        let api = emit::openapi(&c, "conformance", "1.0.0").unwrap();
        let ts = emit::typescript(&c).unwrap();
        assert_eq!(
            api,
            std::fs::read_to_string(dir.join("expected/openapi.json")).unwrap(),
            "{name}"
        );
        assert_eq!(
            ts,
            std::fs::read_to_string(dir.join("expected/client.d.ts")).unwrap(),
            "{name}"
        );
        assert_eq!(
            route_table(&c),
            std::fs::read_to_string(dir.join("expected/routes.json")).unwrap(),
            "{name}"
        );
    }
    assert!(n > 0);
}

/// Shared listing of the expanded routes: contract order, empty members left
/// out, keys sorted.
fn route_table(c: &seha_core::contract::Contract) -> String {
    use seha_core::Value;
    let rows = c
        .routes
        .values()
        .map(|r| {
            let mut m = std::collections::BTreeMap::new();
            for (k, v) in [
                ("id", &r.id),
                ("method", &r.method),
                ("path", &r.path),
                ("query", &r.query_file),
                ("input", &r.input_file),
                ("output", &r.output_file),
                ("view", &r.view),
                ("redirect", &r.redirect),
            ] {
                if !v.is_empty() {
                    m.insert(k.to_string(), Value::from(v.as_str()));
                }
            }
            m.insert("access".into(), Value::from(r.access.as_str()));
            m.insert("status".into(), Value::Int(r.status as i64));
            if !r.scopes.is_empty() {
                m.insert(
                    "scopes".into(),
                    Value::Array(r.scopes.iter().map(|s| Value::from(s.as_str())).collect()),
                );
            }
            if !r.params.is_empty() {
                m.insert(
                    "params".into(),
                    Value::Object(
                        r.params
                            .iter()
                            .map(|(k, v)| (k.clone(), Value::from(v.as_str())))
                            .collect(),
                    ),
                );
            }
            Value::Object(m)
        })
        .collect();
    seha_core::json::encode(&Value::Array(rows)) + "\n"
}

#[test]
fn agree() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/agree");
    let mut n = 0;
    for e in std::fs::read_dir(&base).unwrap() {
        let dir = e.unwrap().path();
        if !dir.is_dir() {
            continue;
        }
        n += 1;
        let set = Set::load(&dir).unwrap();
        let all = seha_core::strata::load(&dir).unwrap();
        let got: Vec<seha_core::Value> = seha_core::agree::disagreements(&set, &all)
            .into_iter()
            .map(|d| {
                let mut m = BTreeMap::new();
                m.insert(
                    "model".to_string(),
                    seha_core::Value::from(d.model.as_str()),
                );
                if !d.column.is_empty() {
                    m.insert(
                        "column".to_string(),
                        seha_core::Value::from(d.column.as_str()),
                    );
                }
                m.insert("kind".to_string(), seha_core::Value::from(d.kind.as_str()));
                seha_core::Value::Object(m)
            })
            .collect();
        let want =
            seha_core::json::decode(&std::fs::read(dir.join("expected.json")).unwrap()).unwrap();
        assert_eq!(seha_core::Value::Array(got), want, "{}", dir.display());
    }
    assert!(n > 0);
}
