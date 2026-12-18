//! Relations and named filters against the shared cases of spec/conformance/vein.
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, Mutex};

use seha_core::Value;
use seha_core::gateway::Fail;
use seha_core::json;
use seha_core::model::{Set, parse_ref};
use seha_core::repo::{Db, ListQuery, Repo, Row, Vein};

#[derive(Default)]
struct Recorder(Mutex<Vec<Value>>);

impl Db for Recorder {
    fn select(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Fail> {
        self.0.lock().unwrap().push(Value::object([
            ("params", Value::Array(params.to_vec())),
            ("sql", Value::from(sql)),
        ]));
        Ok(Vec::new())
    }
    fn exec(&self, _sql: &str, _params: &[Value]) -> Result<u64, Fail> {
        Ok(0)
    }
    fn insert_id(&self, _sql: &str, _params: &[Value]) -> Result<i64, Fail> {
        Ok(0)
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

fn names(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

fn object(v: Option<&Value>) -> BTreeMap<String, Value> {
    v.and_then(Value::as_object).cloned().unwrap_or_default()
}

fn dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/vein")
}

#[test]
fn conformance() {
    let dir = dir();
    let case = json::decode(&std::fs::read(dir.join("case.json")).unwrap()).unwrap();
    let key: Vec<u8> = (0..case.get("key_hex").and_then(Value::as_str).unwrap().len() / 2)
        .map(|i| {
            u8::from_str_radix(
                &case.get("key_hex").and_then(Value::as_str).unwrap()[2 * i..2 * i + 2],
                16,
            )
            .unwrap()
        })
        .collect();
    let models = Set::load(&dir).unwrap();
    let ops = case.get("ops").and_then(Value::as_array).unwrap().clone();
    for dialect in ["postgres", "sqlite", "mysql"] {
        let want =
            json::decode(&std::fs::read(dir.join(format!("expected/{dialect}.json"))).unwrap())
                .unwrap();
        let want = want.as_array().unwrap();
        assert_eq!(want.len(), ops.len());
        for (i, op) in ops.iter().enumerate() {
            let rec = Arc::new(Recorder::default());
            let model = op.get("model").and_then(Value::as_str).unwrap();
            let r = Repo::new(&models, model, rec.clone(), &key).unwrap();
            let res = if op.get("op").and_then(Value::as_str) == Some("load") {
                let mut rows: Vec<Row> = op
                    .get("rows")
                    .and_then(Value::as_array)
                    .unwrap()
                    .iter()
                    .map(|x| x.as_object().cloned().unwrap())
                    .collect();
                r.load(&mut rows, &names(op.get("with")))
            } else {
                let o = op.get("options").unwrap();
                let filter = object(o.get("filter"));
                let q = ListQuery {
                    filter: &filter,
                    order: o.get("order").and_then(Value::as_str).unwrap_or(""),
                    desc: false,
                    cursor: "",
                    limit: 0,
                };
                let v = Vein {
                    with: names(o.get("with")),
                    seams: names(o.get("seams")),
                    args: object(o.get("args")),
                };
                r.list_with(&q, &v).map(|_| ())
            };
            let mut out = BTreeMap::new();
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
                        ("params", s.get("params").unwrap().clone()),
                        ("sql", Value::from(sql)),
                    ])
                })
                .collect();
            out.insert("statements".to_string(), Value::Array(stmts));
            assert_eq!(
                json::canonical(&Value::Object(out)),
                json::canonical(&want[i]),
                "{dialect} op {i}"
            );
        }
    }
}

const BASE: &str = "model = \"post\"\ntable = \"posts\"\nkey = \"serial\"\norder = [\"rank\"]\n\n[[field]]\nname = \"rank\"\ntype = \"int\"\nmin = 0\nmax = 9\nrequired = true\n\n[[field]]\nname = \"title\"\ntype = \"string\"\nlength = 40\nrequired = true\n\n[[field]]\nname = \"token\"\ntype = \"string\"\nlength = 40\nsecret = true\n";

#[test]
fn refused() {
    let cases = [
        (
            "[[seam]]\nname = \"s\"\nwhere = [{ field = \"rank\", like = \"1\" }]\n",
            "unknown operator",
        ),
        (
            "[[seam]]\nname = \"s\"\nwhere = [{ field = \"rank\", eq = 1, ne = 2 }]\n",
            "exactly one operator",
        ),
        (
            "[[seam]]\nname = \"s\"\nwhere = [{ field = \"token\", eq = \"x\" }]\n",
            "non-secret",
        ),
        (
            "[[seam]]\nname = \"s\"\nwhere = [{ field = \"rank\", eq = 10 }]\n",
            "does not match",
        ),
        (
            "[[seam]]\nname = \"s\"\nwhere = [{ field = \"rank\", eq = \"$p\" }, { field = \"title\", eq = \"$p\" }]\n",
            "two types",
        ),
        ("[[seam]]\nname = \"s\"\nwhere = []\n", "must not be empty"),
        (
            "[[has]]\nname = \"rank\"\nmodel = \"post\"\nby = \"x\"\n",
            "invalid name",
        ),
        (
            "[[has]]\nname = \"kids\"\nmodel = \"nope\"\nby = \"x\"\n",
            "unknown model",
        ),
        (
            "[[has]]\nname = \"kids\"\nmodel = \"post\"\nby = \"title\"\n",
            "must be a ref field",
        ),
        (
            "[[has]]\nname = \"kids\"\nmodel = \"post\"\nby = \"x\"\nlimit = 101\n",
            "between 1 and 100",
        ),
    ];
    let tmp = std::env::temp_dir().join(format!("seha-vein-{}", std::process::id()));
    for (extra, want) in cases {
        let d = tmp.join("contract").join("models");
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("post.toml"), format!("{BASE}\n{extra}")).unwrap();
        let e = Set::load(&tmp).unwrap_err();
        assert!(e.0.contains(want), "{extra}: {}", e.0);
    }
    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn schemas() {
    assert_eq!(
        parse_ref("model:topic.list+board"),
        Some(("topic".into(), "list+board".into()))
    );
    assert_eq!(parse_ref("model:topic+b+a"), None);
    assert_eq!(parse_ref("model:topic.create+board"), None);
    let models = Set::load(&dir()).unwrap();
    let s = models.schema("board", "list+topics").unwrap();
    assert_eq!(
        s.get("$id").and_then(Value::as_str),
        Some("model:board.list+topics")
    );
    let topics = s
        .get("properties")
        .and_then(|p| p.get("items"))
        .and_then(|p| p.get("items"))
        .and_then(|p| p.get("properties"))
        .and_then(|p| p.get("topics"))
        .unwrap();
    assert_eq!(topics.get("maxItems"), Some(&Value::Int(2)));
    let q = models.schema("topic", "query+ranked").unwrap();
    assert_eq!(
        q.get("required"),
        Some(&Value::Array(vec![Value::from("min")]))
    );
    assert!(models.schema("topic", "query+picked").is_err());
    assert!(models.schema("topic", "+nope").is_err());
}

#[test]
fn cut_account() {
    let root = std::env::temp_dir().join(format!("seha-cut-account-{}", std::process::id()));
    std::fs::create_dir_all(root.join("contract")).unwrap();
    let files = seha_core::cut::account(
        &root,
        &["display_name:string:60:public".to_string()],
        "20261218_102121",
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(root.join(&files[0])).unwrap(),
        "# Columns added to the account; public = true lets a relation show them.\n\n[[field]]\nname = \"display_name\"\ntype = \"string\"\nlength = 60\npublic = true\n"
    );
    assert_eq!(
        std::fs::read_to_string(root.join(&files[1])).unwrap(),
        "# Generated by lode cut account from contract/account.toml.\nid          = \"20261218_102121_account_columns\"\ndescription = \"Account columns\"\nreversible  = true\n\n[[op]]\nadd_column = \"accounts\"\ncolumn = { name = \"display_name\", type = \"string\", length = 60, nullable = true }\n"
    );
    assert!(
        seha_core::cut::account(&root, &["email:string:60".to_string()], "20261218_102122")
            .is_err()
    );
    assert!(
        !root
            .join("data/strata/20261218_102122_account_columns")
            .exists()
    );
    std::fs::remove_dir_all(&root).unwrap();
}
