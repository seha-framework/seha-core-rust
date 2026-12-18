//! Strata: the same SQLite and PostgreSQL SQL as the Python core, then a real round trip
//! through the repository.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use seha_core::Value;
use seha_core::data::{Database, Sqlite};
use seha_core::model::Set;
use seha_core::repo::Repo;
use seha_core::strata;

fn python_sql(root: &Path, driver: &str) -> Option<String> {
    let core = Path::new(env!("CARGO_MANIFEST_DIR")).join("../python");
    let script = "import sys, json\nsys.path.insert(0, sys.argv[1])\nfrom seha.strata import Strata\n\
                  class D:\n    driver = sys.argv[3]\n\
                  e = Strata.load(D(), sys.argv[2])\n\
                  print(json.dumps([[s['id'], e.compile(s)['up'], e.compile(s)['down']] for s in e.strata]))\n";
    let out = Command::new("python3")
        .args(["-I", "-c", script, core.to_str()?, root.to_str()?, driver])
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8(out.stdout).unwrap())
}

#[test]
fn same_sql_as_python() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for root in [
        base.join("examples/forum"),
        base.join("spec/conformance/agree/ok"),
    ] {
        for driver in ["sqlite", "postgres"] {
            let Some(want) = python_sql(&root, driver) else {
                return;
            };
            let all = strata::load(&root).unwrap();
            let got: Vec<Value> = all
                .iter()
                .map(|s| {
                    let (up, down) = strata::compile(s, driver).unwrap();
                    let list =
                        |v: Vec<String>| Value::Array(v.into_iter().map(Value::from).collect());
                    Value::Array(vec![
                        Value::from(s.id.as_str()),
                        list(up),
                        down.map(list).unwrap_or(Value::Null),
                    ])
                })
                .collect();
            let want = seha_core::json::decode(want.trim().as_bytes()).unwrap();
            assert_eq!(Value::Array(got), want, "{} {driver}", root.display());
        }
    }
}

#[test]
fn round_trip() {
    let tmp = std::env::temp_dir().join(format!("seha-strata-{}", std::process::id()));
    std::fs::create_dir_all(&tmp).unwrap();
    let db: Arc<dyn Database> = Arc::new(Sqlite::open(&tmp, "sqlite:t.sqlite", 5000).unwrap());
    exercise(db);
    std::fs::remove_dir_all(&tmp).ok();
}

/// The same round trip on PostgreSQL, in a schema of its own, when
/// SEHA_TEST_PG_URL names a server.
#[test]
fn round_trip_postgres() {
    let Ok(url) = std::env::var("SEHA_TEST_PG_URL") else {
        return;
    };
    let mut b = [0u8; 4];
    getrandom::fill(&mut b).unwrap();
    let schema = format!("seha_test_{}", u32::from_le_bytes(b));
    let admin = seha_core::data::open(Path::new("."), "postgres", &url, 5000).unwrap();
    admin
        .batch(&[format!("CREATE SCHEMA \"{schema}\"")])
        .unwrap();
    let sep = if url.contains('?') { '&' } else { '?' };
    let scoped = format!("{url}{sep}options=-csearch_path%3D{schema}");
    let db = seha_core::data::open(Path::new("."), "postgres", &scoped, 5000).unwrap();
    exercise(db);
    admin
        .batch(&[format!("DROP SCHEMA \"{schema}\" CASCADE")])
        .unwrap();
}

fn exercise(db: Arc<dyn Database>) {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/agree/ok");
    let all = strata::load(&root).unwrap();
    assert_eq!(strata::lay(db.as_ref(), &all, "", false).unwrap().len(), 2);
    assert!(
        strata::lay(db.as_ref(), &all, "", false)
            .unwrap()
            .is_empty()
    );
    let st = strata::status(db.as_ref(), &all).unwrap();
    assert!(st.iter().all(|s| s.applied.is_some() && !s.missing));
    assert!(st[0].applied.as_ref().unwrap().at.ends_with('Z'));
    let models = Set::load(&root).unwrap();
    let key = [7u8; 32];
    let boards = Repo::new(&models, "board", db.clone(), &key).unwrap();
    let topics = Repo::new(&models, "topic", db.clone(), &key).unwrap();
    let obj = |p: &[(&str, Value)]| {
        p.iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect::<BTreeMap<_, _>>()
    };
    let b = boards
        .create(&obj(&[("name", Value::from("News"))]), &BTreeMap::new())
        .unwrap();
    assert_eq!(b.get("id"), Some(&Value::Int(1)));
    let dup = boards
        .create(&obj(&[("name", Value::from("News"))]), &BTreeMap::new())
        .unwrap_err();
    assert_eq!(dup.kind, "resource.conflict");
    let fk = topics
        .create(
            &obj(&[("title", Value::from("x"))]),
            &obj(&[("board_id", Value::Int(99))]),
        )
        .unwrap_err();
    assert_eq!(fk.kind, "input.invalid");
    for (i, t) in ["a", "b", "c", "d", "e"].iter().enumerate() {
        let row = topics
            .create(
                &obj(&[
                    ("title", Value::from(*t)),
                    ("rank", Value::Int(i as i64 % 2)),
                ]),
                &obj(&[("board_id", Value::Int(1))]),
            )
            .unwrap();
        assert_eq!(row.get("open"), Some(&Value::Bool(true)));
    }
    let mut seen = Vec::new();
    let mut cur = String::new();
    loop {
        let (rows, next) = topics
            .list(&obj(&[("board_id", Value::Int(1))]), "rank", false, &cur, 2)
            .unwrap();
        seen.extend(
            rows.iter()
                .map(|r| r.get("title").and_then(Value::as_str).unwrap().to_string()),
        );
        if next.is_empty() {
            break;
        }
        cur = next;
    }
    assert_eq!(seen.len(), 5);
    assert_eq!(
        &seen[..3]
            .iter()
            .filter(|t| ["a", "c", "e"].contains(&t.as_str()))
            .count(),
        &3
    );
    boards.delete(&Value::Int(1)).unwrap();
    assert!(
        topics
            .list(&BTreeMap::new(), "", false, "", 0)
            .unwrap()
            .0
            .is_empty()
    );
    let dry = strata::lift(db.as_ref(), &all, 1, false, true).unwrap();
    assert_eq!(dry.len(), 1);
    assert_eq!(dry[0].0, all[1].id);
    assert_eq!(
        strata::lift(db.as_ref(), &all, 1, true, false)
            .unwrap()
            .len(),
        2
    );
    let st = strata::status(db.as_ref(), &all).unwrap();
    assert!(st.iter().all(|s| s.applied.is_none()));
    assert_eq!(
        strata::lay(db.as_ref(), &all, &all[0].id, false)
            .unwrap()
            .len(),
        1
    );
    assert!(strata::lay(db.as_ref(), &all, "nope", false).is_err());
}
