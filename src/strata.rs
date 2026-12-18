//! Migrations of data/strata/ for SQLite: the same SQL, checksums and history
//! table as the other cores, so a project can change language.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::data::Database;
use crate::repo::stamp;
use crate::value::Value;

pub const DIR: &str = "data/strata";
pub const HISTORY: &str = "seha_strata";

static ID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{8}_[0-9]{6}_[a-z0-9_]{1,80}$").unwrap());
static FILES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(strata\.toml|(up|down)\.(postgres|sqlite|mysql|sqlserver|oracle)\.sql)$")
        .unwrap()
});
static IDENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z_][a-z0-9_]{0,62}$").unwrap());
const OP_KEYS: [&str; 14] = [
    "create_table",
    "drop_table",
    "add_column",
    "drop_column",
    "create_index",
    "drop_index",
    "create_collection",
    "indexes",
    "validator",
    "columns",
    "column",
    "table",
    "keys",
    "unique",
];
const COL_KEYS: [&str; 10] = [
    "name",
    "type",
    "length",
    "primary",
    "unique",
    "nullable",
    "default",
    "secret",
    "references",
    "on_delete",
];
const VERBS: [&str; 7] = [
    "create_table",
    "drop_table",
    "add_column",
    "drop_column",
    "create_index",
    "drop_index",
    "create_collection",
];

/// One folder of data/strata/.
pub struct Stratum {
    pub id: String,
    pub checksum: String,
    pub reversible: bool,
    pub ops: Vec<Value>,
    pub files: BTreeMap<String, String>,
}

fn visible(d: &Path) -> Result<Vec<String>, String> {
    let mut v: Vec<String> = std::fs::read_dir(d)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with('.'))
        .collect();
    v.sort();
    Ok(v)
}

fn load_one(d: &Path) -> Result<Stratum, String> {
    let mut h = Sha256::new();
    let mut files = BTreeMap::new();
    let mut meta = None;
    for name in visible(d)? {
        let p = d.join(&name);
        let md = std::fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if !md.file_type().is_file() || !FILES.is_match(&name) {
            return Err(format!("unexpected file \"{name}\""));
        }
        let b = std::fs::read(&p).map_err(|e| e.to_string())?;
        h.update(format!("{name}\0{}\0", b.len()).as_bytes());
        h.update(&b);
        if name == "strata.toml" {
            meta = Some(b);
        } else {
            files.insert(
                name,
                String::from_utf8(b).map_err(|_| "not UTF-8".to_string())?,
            );
        }
    }
    let meta = meta.ok_or("strata.toml missing")?;
    let doc = crate::toml::parse(&meta).map_err(|e| e.to_string())?;
    let Value::Object(top) = &doc else {
        return Err("strata.toml: table expected".into());
    };
    for k in top.keys() {
        if !["id", "description", "reversible", "op"].contains(&k.as_str()) {
            return Err(format!("unknown key \"{k}\""));
        }
    }
    let ops = doc
        .get("op")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    for op in &ops {
        let Value::Object(o) = op else {
            return Err("op: table expected".into());
        };
        for k in o.keys() {
            if !OP_KEYS.contains(&k.as_str()) {
                return Err(format!("unknown key \"op.{k}\""));
            }
        }
        let mut cols = op
            .get("columns")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        cols.extend(op.get("column").cloned());
        for c in cols {
            if let Value::Object(c) = c {
                for k in c.keys() {
                    if !COL_KEYS.contains(&k.as_str()) {
                        return Err(format!("unknown key \"op.columns.{k}\""));
                    }
                }
            }
        }
    }
    if ops.is_empty() && files.is_empty() {
        return Err("no operation".into());
    }
    Ok(Stratum {
        id: doc
            .get("id")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string(),
        checksum: h.finalize().iter().map(|b| format!("{b:02x}")).collect(),
        reversible: doc.get("reversible") == Some(&Value::Bool(true)),
        ops,
        files,
    })
}

/// Reads every stratum of root/data/strata, in id order.
pub fn load(root: &Path) -> Result<Vec<Stratum>, String> {
    let d = root.join(DIR);
    if !d.is_dir() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for name in visible(&d)? {
        let p = d.join(&name);
        let md = std::fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if !md.file_type().is_dir() || !ID.is_match(&name) {
            return Err(format!(
                "{DIR}/{name}: expected a directory named YYYYMMDD_HHMMSS_name"
            ));
        }
        let s = load_one(&p).map_err(|e| format!("{DIR}/{name}: {e}"))?;
        if s.id != name {
            return Err(format!(
                "{DIR}/{name}: id \"{}\" differs from the directory name",
                s.id
            ));
        }
        out.push(s);
    }
    Ok(out)
}

fn q(i: &str) -> String {
    format!("\"{i}\"")
}

fn ident(kind: &str, v: Option<&Value>) -> Result<String, String> {
    match v.and_then(Value::as_str) {
        Some(s) if IDENT.is_match(s) => Ok(s.to_string()),
        _ => Err(format!(
            "invalid {kind} name {}",
            v.map(crate::json::encode).unwrap_or_else(|| "null".into())
        )),
    }
}

fn flag(c: &Value, k: &str) -> bool {
    c.get(k) == Some(&Value::Bool(true))
}

fn column_type(c: &Value, driver: &str) -> Result<String, String> {
    let name = c.get("name").and_then(Value::as_str).unwrap_or("");
    let t = c.get("type").and_then(Value::as_str).unwrap_or("");
    if driver == "mysql" {
        let fixed = match t {
            "uuid" => "char(36)",
            "text" => "longtext",
            "integer" => "int",
            "bigint" | "boolean" | "json" => t,
            "timestamp" => "datetime(6)",
            "string" => {
                let ln = c.get("length").and_then(Value::as_int).unwrap_or(0);
                if !(1..=16_383).contains(&ln) {
                    return Err(format!(
                        "column {name}: length must be between 1 and 16383 for string"
                    ));
                }
                return Ok(format!("varchar({ln})"));
            }
            _ => return Err(format!("column {name}: unknown type \"{t}\"")),
        };
        return Ok(fixed.to_string());
    }
    if driver == "postgres" {
        let fixed = match t {
            "uuid" | "text" | "integer" | "bigint" | "boolean" => t,
            "timestamp" => "timestamptz",
            "json" => "jsonb",
            "string" => {
                let ln = c.get("length").and_then(Value::as_int).unwrap_or(0);
                if !(1..=10_485_760).contains(&ln) {
                    return Err(format!("column {name}: length is required for string"));
                }
                return Ok(format!("varchar({ln})"));
            }
            _ => return Err(format!("column {name}: unknown type \"{t}\"")),
        };
        return Ok(fixed.to_string());
    }
    let fixed = match t {
        "uuid" | "text" | "json" => "TEXT",
        "integer" | "bigint" => "INTEGER",
        "boolean" => "BOOLEAN",
        "timestamp" => "TIMESTAMP",
        "string" => {
            let ln = c.get("length").and_then(Value::as_int).unwrap_or(0);
            if ln < 1 {
                return Err(format!("column {name}: length is required for string"));
            }
            return Ok(format!("TEXT CHECK (length({}) <= {ln})", q(name)));
        }
        _ => return Err(format!("column {name}: unknown type \"{t}\"")),
    };
    Ok(fixed.to_string())
}

fn default_literal(c: &Value, driver: &str) -> Result<String, String> {
    let pg = driver == "postgres";
    let name = c.get("name").and_then(Value::as_str).unwrap_or("");
    match c.get("default") {
        Some(Value::Str(v)) => {
            if v == "now" && c.get("type").and_then(Value::as_str) == Some("timestamp") {
                return Ok(match driver {
                    "postgres" => "now()",
                    "mysql" => "CURRENT_TIMESTAMP(6)",
                    _ => "CURRENT_TIMESTAMP",
                }
                .into());
            }
            if v.contains('\0') || v.len() > 255 {
                return Err(format!("column {name}: invalid default"));
            }
            Ok(format!("'{}'", v.replace('\'', "''")))
        }
        Some(Value::Bool(b)) => Ok(match (pg, *b) {
            (true, true) => "TRUE",
            (true, false) => "FALSE",
            (false, true) => "1",
            (false, false) => "0",
        }
        .into()),
        Some(Value::Int(n)) => Ok(n.to_string()),
        _ => Err(format!("column {name}: unsupported default")),
    }
}

fn column_def(c: &Value, in_table: bool, driver: &str) -> Result<String, String> {
    let name = ident("column", c.get("name"))?;
    let mut d = format!("{} {}", q(&name), column_type(c, driver)?);
    let primary = flag(c, "primary");
    if !flag(c, "nullable") || primary {
        d += " NOT NULL";
    }
    if flag(c, "unique") && !primary {
        d += " UNIQUE";
    }
    if c.get("default").is_some() {
        d += &format!(" DEFAULT {}", default_literal(c, driver)?);
    }
    let on_delete = c.get("on_delete").and_then(Value::as_str).unwrap_or("");
    match c.get("references").and_then(Value::as_str).unwrap_or("") {
        "" if !on_delete.is_empty() => {
            return Err(format!("column {name}: on_delete needs references"));
        }
        "" => {}
        r => {
            let (t, col) = r
                .split_once('.')
                .filter(|(t, col)| IDENT.is_match(t) && IDENT.is_match(col))
                .ok_or_else(|| format!("column {name}: references must be \"table.column\""))?;
            d += &format!(" REFERENCES {} ({})", q(t), q(col));
            match on_delete {
                "cascade" => d += " ON DELETE CASCADE",
                "set_null" if flag(c, "nullable") => d += " ON DELETE SET NULL",
                "set_null" => {
                    return Err(format!(
                        "column {name}: on_delete = \"set_null\" needs nullable = true"
                    ));
                }
                "" | "restrict" => {}
                _ => {
                    return Err(format!(
                        "column {name}: on_delete must be restrict, cascade or set_null"
                    ));
                }
            }
        }
    }
    if primary && !in_table {
        return Err(format!(
            "column {name}: primary keys are declared in create_table"
        ));
    }
    Ok(d)
}

fn create_table(
    table: Option<&Value>,
    cols: Option<&Value>,
    driver: &str,
) -> Result<String, String> {
    let table = ident("table", table)?;
    let cols = cols.and_then(Value::as_array).cloned().unwrap_or_default();
    if cols.is_empty() {
        return Err("columns are required".into());
    }
    let mut seen = Vec::new();
    let mut defs = Vec::new();
    let mut pk = Vec::new();
    for c in &cols {
        let n = c
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if seen.contains(&n) {
            return Err(format!("duplicate column \"{n}\""));
        }
        defs.push(column_def(c, true, driver)?);
        if flag(c, "primary") {
            pk.push(q(&n));
        }
        seen.push(n);
    }
    if pk.is_empty() {
        return Err("a primary key is required".into());
    }
    defs.push(format!("PRIMARY KEY ({})", pk.join(", ")));
    Ok(format!(
        "CREATE TABLE {} (\n  {}\n){}",
        q(&table),
        defs.join(",\n  "),
        table_options(driver)
    ))
}

/// InnoDB and a binary collation on MySQL, so comparisons are exact as in
/// PostgreSQL and SQLite.
fn table_options(driver: &str) -> &'static str {
    if driver == "mysql" {
        " ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
    } else {
        ""
    }
}

type Plan = (Vec<String>, Option<Vec<String>>);

fn compile_op(op: &Value, driver: &str) -> Result<Plan, String> {
    let verbs: Vec<&str> = VERBS
        .iter()
        .copied()
        .filter(|v| op.get(v).is_some_and(|x| x != &Value::from("")))
        .collect();
    let [verb] = verbs[..] else {
        return Err("exactly one operation verb is required".into());
    };
    match verb {
        "create_collection" => Err("create_collection requires a document database driver".into()),
        "create_table" => {
            let t = op.get("create_table");
            Ok((
                vec![create_table(t, op.get("columns"), driver)?],
                Some(vec![format!("DROP TABLE {}", q(&ident("table", t)?))]),
            ))
        }
        "drop_table" => {
            let t = ident("table", op.get("drop_table"))?;
            let up = vec![format!("DROP TABLE {}", q(&t))];
            if op
                .get("columns")
                .and_then(Value::as_array)
                .is_some_and(|c| !c.is_empty())
            {
                Ok((
                    up,
                    Some(vec![create_table(
                        op.get("drop_table"),
                        op.get("columns"),
                        driver,
                    )?]),
                ))
            } else {
                Ok((up, None))
            }
        }
        "add_column" | "drop_column" => {
            let t = ident("table", op.get(verb))?;
            let col = op
                .get("column")
                .filter(|c| matches!(c, Value::Object(_)))
                .ok_or("column is required")?;
            let add = format!(
                "ALTER TABLE {} ADD COLUMN {}",
                q(&t),
                column_def(col, false, driver)?
            );
            let drop = format!(
                "ALTER TABLE {} DROP COLUMN {}",
                q(&t),
                q(col.get("name").and_then(Value::as_str).unwrap_or(""))
            );
            if verb == "add_column" {
                if !flag(col, "nullable") && col.get("default").is_none() {
                    return Err(format!(
                        "column {}: a new column must be nullable or have a default",
                        col.get("name").and_then(Value::as_str).unwrap_or("")
                    ));
                }
                Ok((vec![add], Some(vec![drop])))
            } else {
                Ok((vec![drop], Some(vec![add])))
            }
        }
        _ => {
            let name = ident("index", op.get(verb))?;
            let drop = format!("DROP INDEX {}", q(&name));
            let keys = op
                .get("keys")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            if verb == "drop_index" && keys.is_empty() {
                return Ok((vec![drop], None));
            }
            let table = ident("table", op.get("table"))?;
            if keys.is_empty() {
                return Err("keys are required".into());
            }
            let cols = keys
                .iter()
                .map(|k| ident("column", Some(k)).map(|c| q(&c)))
                .collect::<Result<Vec<_>, _>>()?
                .join(", ");
            let kind = if flag(op, "unique") {
                "CREATE UNIQUE INDEX"
            } else {
                "CREATE INDEX"
            };
            let create = format!("{kind} {} ON {} ({cols})", q(&name), q(&table));
            if verb == "create_index" {
                Ok((vec![create], Some(vec![drop])))
            } else {
                Ok((vec![drop], Some(vec![create])))
            }
        }
    }
}

/// Splits a SQL script on semicolons outside quotes; comments are dropped.
pub fn split_sql(script: &str) -> Vec<String> {
    let (mut out, mut b, mut quote) = (Vec::new(), String::new(), None);
    let mut it = script.chars().peekable();
    while let Some(c) = it.next() {
        match quote {
            Some(qc) => {
                if c == qc {
                    quote = None;
                }
            }
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '-' && it.peek() == Some(&'-') => {
                for x in it.by_ref() {
                    if x == '\n' {
                        break;
                    }
                }
                b.push('\n');
                continue;
            }
            None if c == ';' => {
                if !b.trim().is_empty() {
                    out.push(b.trim().to_string());
                }
                b.clear();
                continue;
            }
            None => {}
        }
        b.push(c);
    }
    if !b.trim().is_empty() {
        out.push(b.trim().to_string());
    }
    out
}

/// The statements of a stratum for a driver (sqlite or postgres): up, and
/// down when it can be reverted.
pub fn compile(s: &Stratum, driver: &str) -> Result<Plan, String> {
    let (mut up, mut downs, mut reversible) = (Vec::new(), Vec::new(), s.reversible);
    for (i, op) in s.ops.iter().enumerate() {
        let (u, d) = compile_op(op, driver).map_err(|e| format!("op {}: {e}", i + 1))?;
        up.extend(u);
        if d.is_none() {
            reversible = false;
        }
        downs.push(d.unwrap_or_default());
    }
    let mut down = reversible.then(|| downs.into_iter().rev().flatten().collect::<Vec<_>>());
    if let Some(f) = s.files.get(&format!("up.{driver}.sql")) {
        up = split_sql(f);
    }
    if let Some(f) = s.files.get(&format!("down.{driver}.sql")) {
        down = Some(split_sql(f));
    } else if !s.reversible {
        down = None;
    }
    if up.is_empty() {
        return Err(format!("no SQL for dialect {driver}"));
    }
    Ok((up, down))
}

/// A stratum recorded in the history table.
#[derive(Debug, Clone)]
pub struct Applied {
    pub checksum: String,
    pub batch: i64,
    /// RFC 3339, in UTC.
    pub at: String,
}

/// One row of the state of the strata.
#[derive(Debug)]
pub struct State {
    pub id: String,
    pub applied: Option<Applied>,
    /// Applied but no longer on disk.
    pub missing: bool,
}

fn applied(db: &dyn Database) -> Result<BTreeMap<String, Applied>, String> {
    db.batch(&[format!(
        "CREATE TABLE IF NOT EXISTS {} (\"id\" varchar(120) PRIMARY KEY, \"checksum\" char(64) NOT NULL, \
         \"applied_at\" {} NOT NULL, \"applied_by\" varchar(255) NOT NULL, \"duration_ms\" bigint NOT NULL, \
         \"batch\" integer NOT NULL)",
        q(HISTORY),
        match db.driver() {
            "postgres" => "timestamptz",
            "mysql" => "datetime(6)",
            _ => "TIMESTAMP",
        }
    ) + table_options(db.driver())])?;
    let rows = db
        .select(
            &format!(
                "SELECT \"id\", \"checksum\", \"applied_at\", \"batch\" FROM {}",
                q(HISTORY)
            ),
            &[],
        )
        .map_err(|e| e.cause.unwrap_or(e.kind))?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let s = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            (
                s("id"),
                Applied {
                    checksum: s("checksum"),
                    batch: r.get("batch").and_then(Value::as_int).unwrap_or(0),
                    at: rfc3339(&s("applied_at")),
                },
            )
        })
        .collect())
}

/// Turns a stored applied_at ("2026-12-17 10:00:00.5 +0000 UTC",
/// "2026-12-17 10:00:00+00:00" or RFC 3339) into "2026-12-17T10:00:00Z".
fn rfc3339(v: &str) -> String {
    let b = v.as_bytes();
    if b.len() < 19 || !v.is_char_boundary(19) {
        return v.to_string();
    }
    format!("{}T{}Z", &v[..10], &v[11..19])
}

fn verify(done: &BTreeMap<String, Applied>, all: &[Stratum]) -> Result<(), String> {
    for s in all {
        if done.get(&s.id).is_some_and(|a| a.checksum != s.checksum) {
            return Err(format!(
                "checksum mismatch: {} was modified after being applied",
                s.id
            ));
        }
    }
    for id in done.keys() {
        if !all.iter().any(|s| &s.id == id) {
            return Err(format!("{id} is applied but missing from {DIR}"));
        }
    }
    Ok(())
}

/// The value written in applied_at, as the other cores write it.
fn db_time(driver: &str) -> String {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let s = stamp(d.as_nanos() as i64);
    let (date, rest) = s.split_once('T').unwrap_or((&s, ""));
    let rest = rest.trim_end_matches('Z');
    let (secs, frac) = rest.split_once('.').unwrap_or((rest, ""));
    let frac = frac.trim_end_matches('0');
    let frac = if frac.is_empty() {
        String::new()
    } else {
        format!(".{frac}")
    };
    if driver == "postgres" {
        format!("{date} {secs}{frac}+00:00")
    } else if driver == "mysql" {
        format!("{date} {secs}{frac}")
    } else {
        format!("{date} {secs}{frac} +0000 UTC")
    }
}

/// Lays the pending strata up to `to` (all when empty), each in its own
/// transaction; returns their ids and SQL.
pub fn lay(
    db: &dyn Database,
    all: &[Stratum],
    to: &str,
    dry_run: bool,
) -> Result<Vec<(String, Vec<String>)>, String> {
    db.lock()?;
    let r = lay_locked(db, all, to, dry_run);
    db.unlock();
    r
}

fn lay_locked(
    db: &dyn Database,
    all: &[Stratum],
    to: &str,
    dry_run: bool,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let done = applied(db)?;
    verify(&done, all)?;
    if !to.is_empty() && !all.iter().any(|s| s.id == to) {
        return Err(format!("unknown stratum \"{to}\""));
    }
    let batch = 1 + done.values().map(|a| a.batch).max().unwrap_or(0);
    let user = std::env::var("USER").unwrap_or_else(|_| "unknown".into());
    let mut out = Vec::new();
    for s in all {
        if !to.is_empty() && s.id.as_str() > to {
            break;
        }
        if done.contains_key(&s.id) {
            continue;
        }
        let (up, _) = compile(s, db.driver()).map_err(|e| format!("{}: {e}", s.id))?;
        if !dry_run {
            let start = std::time::Instant::now();
            db.apply(
                &up,
                &format!(
                    "INSERT INTO {} (\"id\", \"checksum\", \"applied_at\", \"applied_by\", \"duration_ms\", \"batch\") \
                     VALUES (?, ?, ?, ?, ?, ?)",
                    q(HISTORY)
                ),
                &[
                    Value::from(s.id.as_str()),
                    Value::from(s.checksum.as_str()),
                    Value::from(db_time(db.driver())),
                    Value::from(user.as_str()),
                    Value::Int(start.elapsed().as_millis() as i64),
                    Value::Int(batch),
                ],
            )
            .map_err(|e| format!("{}: {e}", s.id))?;
        }
        out.push((s.id.clone(), up));
    }
    Ok(out)
}

/// Lifts the last `steps` laid strata, or the whole last batch; returns
/// their ids and SQL.
pub fn lift(
    db: &dyn Database,
    all: &[Stratum],
    steps: usize,
    batch: bool,
    dry_run: bool,
) -> Result<Vec<(String, Vec<String>)>, String> {
    db.lock()?;
    let r = lift_locked(db, all, steps.max(1), batch, dry_run);
    db.unlock();
    r
}

fn lift_locked(
    db: &dyn Database,
    all: &[Stratum],
    steps: usize,
    batch: bool,
    dry_run: bool,
) -> Result<Vec<(String, Vec<String>)>, String> {
    let done = applied(db)?;
    verify(&done, all)?;
    let last = done.values().map(|a| a.batch).max().unwrap_or(0);
    let mut out = Vec::new();
    for s in all.iter().rev() {
        if !batch && out.len() >= steps {
            break;
        }
        let Some(a) = done.get(&s.id) else { continue };
        if batch && a.batch != last {
            continue;
        }
        let (_, down) = compile(s, db.driver()).map_err(|e| format!("{}: {e}", s.id))?;
        let Some(down) = down else {
            return Err(format!(
                "{} is not reversible (add down.{}.sql or reversible operations)",
                s.id,
                db.driver()
            ));
        };
        if !dry_run {
            db.apply(
                &down,
                &format!("DELETE FROM {} WHERE \"id\" = ?", q(HISTORY)),
                &[Value::from(s.id.as_str())],
            )
            .map_err(|e| format!("{}: {e}", s.id))?;
        }
        out.push((s.id.clone(), down));
    }
    Ok(out)
}

/// The state of every stratum on disk, then of those applied but missing.
pub fn status(db: &dyn Database, all: &[Stratum]) -> Result<Vec<State>, String> {
    db.lock()?;
    let done = applied(db);
    db.unlock();
    let mut done = done?;
    let mut out: Vec<State> = all
        .iter()
        .map(|s| State {
            id: s.id.clone(),
            applied: done.remove(&s.id),
            missing: false,
        })
        .collect();
    out.extend(done.into_iter().map(|(id, a)| State {
        id,
        applied: Some(a),
        missing: true,
    }));
    Ok(out)
}

/// Whether a path holds strata (data/strata exists).
pub fn present(root: &Path) -> bool {
    root.join(DIR).is_dir()
}
