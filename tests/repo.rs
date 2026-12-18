//! The repository against the shared cases of spec/conformance/repo.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use seha_core::Value;
use seha_core::gateway::Fail;
use seha_core::json;
use seha_core::model::Set;
use seha_core::repo::{Db, Repo, Row, parse_time};

#[derive(Default)]
struct Recorder(Mutex<Vec<Value>>);

impl Recorder {
    fn add(&self, sql: &str, params: &[Value]) {
        self.0.lock().unwrap().push(Value::object([
            ("sql", Value::from(sql)),
            ("params", Value::Array(params.to_vec())),
        ]));
    }
}

impl Db for Recorder {
    fn select(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Fail> {
        self.add(sql, params);
        Ok(Vec::new())
    }
    fn exec(&self, sql: &str, params: &[Value]) -> Result<u64, Fail> {
        self.add(sql, params);
        Ok(1)
    }
    fn insert_id(&self, sql: &str, params: &[Value]) -> Result<i64, Fail> {
        self.add(sql, params);
        Ok(7)
    }
}

fn numbered(sql: &str) -> String {
    let mut n = 0;
    sql.chars()
        .map(|c| {
            if c == '?' {
                n += 1;
                format!("${n}")
            } else {
                c.to_string()
            }
        })
        .collect()
}

fn object(v: Option<&Value>) -> BTreeMap<String, Value> {
    match v {
        Some(Value::Object(m)) => m.clone(),
        _ => BTreeMap::new(),
    }
}

#[test]
fn conformance() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/repo");
    let case = json::decode(&std::fs::read(dir.join("case.json")).unwrap()).unwrap();
    let key: Vec<u8> = (0..32).map(|_| 0u8).collect();
    let models = Set::load(&dir).unwrap();
    let ops = case.get("ops").and_then(Value::as_array).unwrap().clone();
    for dialect in ["postgres", "sqlite"] {
        let want =
            json::decode(&std::fs::read(dir.join(format!("expected/{dialect}.json"))).unwrap())
                .unwrap();
        let want = want.as_array().unwrap();
        assert_eq!(want.len(), ops.len());
        for (i, op) in ops.iter().enumerate() {
            let rec = Arc::new(Recorder::default());
            let model = op.get("model").and_then(Value::as_str).unwrap();
            let mut r = Repo::new(&models, model, rec.clone(), &key).unwrap();
            if let Some(now) = op.get("now").and_then(Value::as_str) {
                let ns = parse_time(now).unwrap();
                r.now = Box::new(move || ns);
            }
            if let Some(Value::Str(id)) = op.get("id") {
                let id = id.clone();
                r.new_id = Box::new(move |_| id.clone());
            }
            let id = op.get("id").cloned().unwrap_or(Value::Null);
            let mut out = BTreeMap::new();
            let res = match op.get("op").and_then(Value::as_str).unwrap() {
                "find" => r.find(&id).map(|_| ()),
                "list" => {
                    let o = object(op.get("options"));
                    let mut cur = o
                        .get("raw_cursor")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    if let Some(c) = o.get("cursor") {
                        let s = |k| c.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                        cur = r.sign(
                            &s("m"),
                            &s("o"),
                            c.get("d") == Some(&Value::Bool(true)),
                            c.get("v").unwrap_or(&Value::Null),
                            c.get("k").unwrap_or(&Value::Null),
                        );
                        out.insert("cursor".to_string(), Value::from(cur.as_str()));
                    }
                    r.list(
                        &object(o.get("filter")),
                        o.get("order").and_then(Value::as_str).unwrap_or(""),
                        o.get("desc") == Some(&Value::Bool(true)),
                        &cur,
                        o.get("limit").and_then(Value::as_int).unwrap_or(0),
                    )
                    .map(|_| ())
                }
                "create" => r
                    .create(&object(op.get("input")), &object(op.get("fixed")))
                    .map(|_| ()),
                "update" => r.update(&id, &object(op.get("input"))).map(|_| ()),
                _ => r.delete(&id).map(|_| ()),
            };
            if let Err(e) = res {
                out.insert("error".to_string(), Value::from(e.kind.as_str()));
                if let Some(f) = e.fields.first() {
                    out.insert(
                        "field".to_string(),
                        Value::from(format!("{}:{}", f.path, f.rule)),
                    );
                }
            }
            let stmts = rec
                .0
                .lock()
                .unwrap()
                .iter()
                .map(|s| {
                    let sql = s.get("sql").and_then(Value::as_str).unwrap();
                    let sql = if dialect == "postgres" {
                        numbered(sql)
                    } else {
                        sql.to_string()
                    };
                    Value::object([
                        ("sql", Value::from(sql)),
                        ("params", s.get("params").unwrap().clone()),
                    ])
                })
                .collect();
            out.insert("statements".to_string(), Value::Array(stmts));
            assert_eq!(Value::Object(out), want[i], "{dialect} op {i}");
        }
    }
}
