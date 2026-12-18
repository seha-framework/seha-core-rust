//! Seeders of data/deposits and factories of data/ore: same files and
//! generators as the other cores.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use regex::Regex;

use crate::value::Value;

const ALPHA: &[u8] = b"abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const FIRST: [&str; 12] = [
    "ada", "alan", "grace", "linus", "margaret", "ken", "barbara", "dennis", "frances", "edsger",
    "radia", "niklaus",
];
const LAST: [&str; 12] = [
    "lovelace", "turing", "hopper", "torvalds", "hamilton", "thompson", "liskov", "ritchie",
    "allen", "dijkstra", "perlman", "wirth",
];

fn re(p: &str) -> Regex {
    Regex::new(p).expect("static pattern")
}

fn is_name(s: &str) -> bool {
    re(r"\A[a-z][a-z0-9_]{0,62}\z").is_match(s)
}

fn is_ident(s: &str) -> bool {
    re(r"\A[a-z_][a-z0-9_]{0,62}\z").is_match(s)
}

fn is_int(s: &str) -> bool {
    re(r"\A[+-]?[0-9]+\z").is_match(s)
}

#[derive(Debug, Clone)]
struct Gen {
    func: String,
    args: Vec<String>,
    sub: Option<Box<Gen>>,
}

fn arity(f: &str) -> Option<(usize, usize)> {
    Some(match f {
        "uuid7" | "email" | "name" | "now" | "bool" => (0, 0),
        "int" | "date_between" => (2, 2),
        "pick" => (1, 50),
        "random" | "argon2id" | "same" | "text" => (1, 1),
        _ => return None,
    })
}

fn offset(s: &str) -> Result<i64, String> {
    if s == "now" {
        return Ok(0);
    }
    let n = s
        .strip_suffix('d')
        .filter(|n| is_int(n))
        .and_then(|n| n.parse::<i64>().ok())
        .filter(|n| n.abs() <= 36500)
        .ok_or_else(|| format!("invalid date offset \"{s}\" (use now or ±Nd)"))?;
    Ok(n * 86400)
}

fn parse(expr: &str) -> Result<Gen, String> {
    let expr = expr.trim();
    if expr == "now" {
        return Ok(Gen {
            func: "now".into(),
            args: vec![],
            sub: None,
        });
    }
    let caps = re(r"(?s)\A([a-z_0-9]+)\((.*)\)\z")
        .captures(expr)
        .ok_or_else(|| format!("invalid generator \"{expr}\""))?;
    let func = caps[1].to_string();
    let inner = caps[2].trim();
    let (lo, hi) = arity(&func).ok_or_else(|| format!("unknown generator \"{func}\""))?;
    if func == "argon2id" {
        return Ok(Gen {
            func,
            args: vec![],
            sub: Some(Box::new(parse(inner)?)),
        });
    }
    let args: Vec<String> = if inner.is_empty() {
        vec![]
    } else {
        inner
            .split(',')
            .map(|a| a.trim().trim_matches(['"', '\'']).to_string())
            .collect()
    };
    if args.len() < lo || args.len() > hi {
        return Err(format!("{func} expects {lo} to {hi} arguments"));
    }
    match func.as_str() {
        "int" => {
            let ok = is_int(&args[0])
                && is_int(&args[1])
                && matches!((args[0].parse::<i64>(), args[1].parse::<i64>()), (Ok(a), Ok(b)) if a <= b);
            if !ok {
                return Err("int(a, b) expects integers with a <= b".into());
            }
        }
        "random" => {
            if !is_int(&args[0]) || !matches!(args[0].parse::<i64>(), Ok(8..=128)) {
                return Err("random(n) expects 8 to 128".into());
            }
        }
        "date_between" => {
            offset(&args[0])?;
            offset(&args[1])?;
        }
        "same" if !is_ident(&args[0]) => {
            return Err("same(field) expects a field name".into());
        }
        _ => {}
    }
    Ok(Gen {
        func,
        args,
        sub: None,
    })
}

struct Ore {
    table: String,
    fields: BTreeMap<String, Gen>,
}

struct Record {
    table: String,
    values: BTreeMap<String, Value>,
}

struct Deposit {
    reference: bool,
    depends: Vec<String>,
    records: Vec<Record>,
    produce: Vec<(String, i64)>,
}

/// The deposits and ores of a project.
pub struct Deposits {
    deposits: BTreeMap<String, Deposit>,
    ores: BTreeMap<String, Ore>,
}

/// One row to insert.
pub struct Insert {
    pub deposit: String,
    pub sql: String,
    pub params: Vec<Value>,
}

type Doc = (String, BTreeMap<String, Value>);

fn files(dir: &Path) -> Result<Vec<Doc>, String> {
    if !dir.is_dir() {
        return Ok(vec![]);
    }
    let label = format!(
        "{}/{}",
        dir.parent()
            .and_then(Path::file_name)
            .map(|s| s.to_string_lossy())
            .unwrap_or_default(),
        dir.file_name()
            .map(|s| s.to_string_lossy())
            .unwrap_or_default()
    );
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| !n.starts_with('.'))
        .collect();
    names.sort();
    let mut out = Vec::new();
    for n in names {
        let p = dir.join(&n);
        let base = n.strip_suffix(".toml").unwrap_or("");
        let meta = std::fs::symlink_metadata(&p).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() || !meta.is_file() || !is_name(base) {
            return Err(format!("{label}/{n}: expected <name>.toml"));
        }
        match crate::toml::load(&p).map_err(|e| e.0)? {
            Value::Object(doc) => out.push((base.to_string(), doc)),
            _ => return Err(format!("{label}/{n}: expected a table")),
        }
    }
    Ok(out)
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        _ => vec![],
    }
}

fn tables(v: Option<&Value>) -> Vec<&BTreeMap<String, Value>> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| match x {
                Value::Object(o) => Some(o),
                _ => None,
            })
            .collect(),
        _ => vec![],
    }
}

impl Deposits {
    pub fn load(root: &Path) -> Result<Deposits, String> {
        let mut ores = BTreeMap::new();
        for (name, doc) in files(&root.join("data").join("ore"))? {
            let label = format!("data/ore/{name}.toml");
            if let Some(k) = doc
                .keys()
                .find(|k| !matches!(k.as_str(), "model" | "table" | "fields"))
            {
                return Err(format!("{label}: unknown key \"{k}\""));
            }
            let table = doc
                .get("table")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            if !is_ident(&table) {
                return Err(format!("{label}: table \"{table}\" is invalid or missing"));
            }
            let fields = match doc.get("fields") {
                Some(Value::Object(f)) if !f.is_empty() => f,
                _ => return Err(format!("{label}: no fields")),
            };
            let mut gens = BTreeMap::new();
            for (k, expr) in fields {
                let Some(expr) = expr.as_str().filter(|_| is_ident(k)) else {
                    return Err(format!("{label}: invalid column \"{k}\""));
                };
                let g = parse(expr).map_err(|e| format!("{label}: field {k}: {e}"))?;
                if g.func == "same" && !fields.contains_key(&g.args[0]) {
                    return Err(format!(
                        "{label}: field {k}: same({}) refers to an unknown field",
                        g.args[0]
                    ));
                }
                gens.insert(k.clone(), g);
            }
            ores.insert(
                name,
                Ore {
                    table,
                    fields: gens,
                },
            );
        }
        let mut deposits = BTreeMap::new();
        for (name, doc) in files(&root.join("data").join("deposits"))? {
            let label = format!("data/deposits/{name}.toml");
            if let Some(k) = doc
                .keys()
                .find(|k| !matches!(k.as_str(), "reference" | "depends" | "records" | "produce"))
            {
                return Err(format!("{label}: unknown key \"{k}\""));
            }
            let reference = doc.get("reference") == Some(&Value::Bool(true));
            let mut records = Vec::new();
            for rec in tables(doc.get("records")) {
                let table = rec.get("table").and_then(Value::as_str).unwrap_or("");
                let values = match rec.get("values") {
                    Some(Value::Object(v)) if !v.is_empty() && is_ident(table) => v,
                    _ => return Err(format!("{label}: record: invalid table or no values")),
                };
                if let Some(c) = values.keys().find(|c| !is_ident(c)) {
                    return Err(format!("{label}: record: invalid column \"{c}\""));
                }
                records.push(Record {
                    table: table.to_string(),
                    values: values.clone(),
                });
            }
            let mut produce = Vec::new();
            for p in tables(doc.get("produce")) {
                let ore = p.get("ore").and_then(Value::as_str).unwrap_or("");
                if !ores.contains_key(ore) {
                    return Err(format!("{label}: unknown ore \"{ore}\""));
                }
                let count = match p.get("count") {
                    Some(Value::Int(n)) if (1..=100_000).contains(n) => *n,
                    _ => {
                        return Err(format!("{label}: produce {ore}: count must be 1 to 100000"));
                    }
                };
                if reference {
                    return Err(format!(
                        "{label}: a reference deposit cannot produce generated rows"
                    ));
                }
                produce.push((ore.to_string(), count));
            }
            deposits.insert(
                name,
                Deposit {
                    reference,
                    depends: strings(doc.get("depends")),
                    records,
                    produce,
                },
            );
        }
        for (name, d) in &deposits {
            if let Some(dep) = d.depends.iter().find(|x| !deposits.contains_key(*x)) {
                return Err(format!("deposit {name} depends on unknown \"{dep}\""));
            }
        }
        Ok(Deposits { deposits, ores })
    }

    /// Deposits to run, dependencies first; every deposit when targets is empty.
    pub fn order(&self, targets: &[String]) -> Result<Vec<String>, String> {
        let all: Vec<String> = self.deposits.keys().cloned().collect();
        let targets = if targets.is_empty() { &all } else { targets };
        let mut out = Vec::new();
        let mut state: HashMap<String, u8> = HashMap::new();
        fn visit(
            s: &Deposits,
            n: &str,
            state: &mut HashMap<String, u8>,
            out: &mut Vec<String>,
        ) -> Result<(), String> {
            let d = s
                .deposits
                .get(n)
                .ok_or_else(|| format!("unknown deposit \"{n}\""))?;
            match state.get(n) {
                Some(1) => return Err(format!("dependency cycle through \"{n}\"")),
                Some(2) => return Ok(()),
                _ => {}
            }
            state.insert(n.to_string(), 1);
            let mut deps = d.depends.clone();
            deps.sort();
            for x in deps {
                visit(s, &x, state, out)?;
            }
            state.insert(n.to_string(), 2);
            out.push(n.to_string());
            Ok(())
        }
        for t in targets {
            visit(self, t, &mut state, &mut out)?;
        }
        Ok(out)
    }

    /// The rows of the named deposits, in insertion order. Nothing is written:
    /// the caller inserts them in one transaction.
    pub fn plan(
        &self,
        names: &[String],
        prod: bool,
        seed: u64,
        now_ns: i64,
        hash: &dyn Fn(&str) -> Result<String, String>,
    ) -> Result<Vec<Insert>, String> {
        if prod {
            if let Some(n) = names.iter().find(|n| !self.deposits[*n].reference) {
                return Err(format!(
                    "deposit {n} is not a reference deposit and is refused in prod"
                ));
            }
        }
        let mut g = Generator {
            rng: Rng::new(seed),
            now_ns,
            serial: 0,
            hash,
        };
        let mut out = Vec::new();
        for name in names {
            let d = &self.deposits[name];
            for rec in &d.records {
                out.push(insert(name, &rec.table, &rec.values));
            }
            for (ore, count) in &d.produce {
                let ore = &self.ores[ore];
                for _ in 0..*count {
                    let row = g.row(ore)?;
                    out.push(insert(name, &ore.table, &row));
                }
            }
        }
        Ok(out)
    }
}

fn insert(deposit: &str, table: &str, values: &BTreeMap<String, Value>) -> Insert {
    let cols: Vec<String> = values.keys().map(|c| format!("\"{c}\"")).collect();
    let marks = vec!["?"; cols.len()].join(", ");
    Insert {
        deposit: deposit.to_string(),
        sql: format!(
            "INSERT INTO \"{table}\" ({}) VALUES ({marks})",
            cols.join(", ")
        ),
        params: values
            .values()
            .map(|v| match v {
                Value::Array(_) | Value::Object(_) => Value::Str(crate::json::compact(v)),
                other => other.clone(),
            })
            .collect(),
    }
}

/// SplitMix64: a fixed seed gives the same rows on every run.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Rng {
        if seed != 0 {
            return Rng(seed);
        }
        let mut b = [0u8; 8];
        crate::gateway::support::random(&mut b);
        Rng(u64::from_le_bytes(b))
    }
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in [lo, hi].
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        let span = (hi as i128 - lo as i128 + 1) as u128;
        (lo as i128 + (self.next() as u128 % span) as i128) as i64
    }
    fn pick<'a>(&mut self, a: &'a [&'a str]) -> &'a str {
        a[self.range(0, a.len() as i64 - 1) as usize]
    }
}

struct Generator<'a> {
    rng: Rng,
    now_ns: i64,
    serial: u64,
    hash: &'a dyn Fn(&str) -> Result<String, String>,
}

impl Generator<'_> {
    fn row(&mut self, ore: &Ore) -> Result<BTreeMap<String, Value>, String> {
        self.serial += 1;
        let mut row = BTreeMap::new();
        for (k, g) in &ore.fields {
            if g.func != "same" {
                row.insert(k.clone(), self.eval(g)?);
            }
        }
        for (k, g) in &ore.fields {
            if g.func == "same" {
                let v = row.get(&g.args[0]).cloned().unwrap_or(Value::Null);
                row.insert(k.clone(), v);
            }
        }
        Ok(row)
    }

    fn eval(&mut self, g: &Gen) -> Result<Value, String> {
        let a = &g.args;
        Ok(match g.func.as_str() {
            "now" => Value::Str(time(self.now_ns)),
            "uuid7" => {
                let ms = (self.now_ns / 1_000_000) as u64 & 0xFFFF_FFFF_FFFF;
                let mut b = [0u8; 16];
                b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
                for x in &mut b[6..] {
                    *x = self.rng.next() as u8;
                }
                b[6] = b[6] & 0x0f | 0x70;
                b[8] = b[8] & 0x3f | 0x80;
                let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
                Value::Str(format!(
                    "{}-{}-{}-{}-{}",
                    &h[..8],
                    &h[8..12],
                    &h[12..16],
                    &h[16..20],
                    &h[20..]
                ))
            }
            "name" => Value::Str(format!(
                "{} {}",
                self.rng.pick(&FIRST),
                self.rng.pick(&LAST)
            )),
            "email" => Value::Str(format!(
                "{}.{}{}@example.org",
                self.rng.pick(&FIRST),
                self.rng.pick(&LAST),
                self.serial
            )),
            "int" => Value::Int(
                self.rng
                    .range(a[0].parse().unwrap_or(0), a[1].parse().unwrap_or(0)),
            ),
            "bool" => Value::Bool(self.rng.range(0, 1) == 1),
            "pick" => {
                let i = self.rng.range(0, a.len() as i64 - 1) as usize;
                Value::Str(a[i].clone())
            }
            "text" => Value::Str(a[0].clone()),
            "date_between" => {
                let (x, y) = (offset(&a[0])?, offset(&a[1])?);
                let (lo, hi) = (x.min(y), x.max(y));
                let d = if hi > lo {
                    self.rng.range(lo, hi - 1)
                } else {
                    lo
                };
                let sec = self.now_ns.div_euclid(1_000_000_000) + d;
                Value::Str(time(sec * 1_000_000_000))
            }
            "random" => {
                let n: usize = a[0].parse().unwrap_or(8);
                Value::Str(
                    (0..n)
                        .map(|_| ALPHA[self.rng.range(0, ALPHA.len() as i64 - 1) as usize] as char)
                        .collect(),
                )
            }
            "argon2id" => {
                let sub = g.sub.as_deref().ok_or("argon2id() expects a generator")?;
                let Value::Str(v) = self.eval(sub)? else {
                    return Err("argon2id() expects a string".into());
                };
                Value::Str((self.hash)(&v)?)
            }
            f => return Err(format!("generator \"{f}\" cannot be evaluated here")),
        })
    }
}

/// A timestamp as the SQLite tables of the other cores hold it, to the microsecond.
fn time(ns: i64) -> String {
    crate::auth::sqlstore::db_time(ns - ns.rem_euclid(1000))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(files: &[(&str, &str)]) -> std::path::PathBuf {
        let mut b = [0u8; 8];
        crate::gateway::support::random(&mut b);
        let root = std::env::temp_dir().join(format!("seha-dep-{}", u64::from_le_bytes(b)));
        for (p, body) in files {
            let f = root.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, body).unwrap();
        }
        root
    }

    const ORE: &str = "model = \"account\"\ntable = \"accounts\"\n[fields]\nid = \"uuid7()\"\nemail = \"email()\"\npassword_hash = \"argon2id(random(24))\"\ncreated_at = \"date_between(-365d, now)\"\nupdated_at = \"same(created_at)\"\n";
    const REF: &str =
        "reference = true\n[[records]]\ntable = \"tiers\"\nvalues = { id = \"a\", amount = 5 }\n";
    const DEMO: &str = "depends = [\"reference\"]\n[[produce]]\nore = \"account\"\ncount = 3\n";

    fn hash(s: &str) -> Result<String, String> {
        Ok(format!("h:{s}"))
    }

    #[test]
    fn order_seed_and_prod() {
        let root = project(&[
            ("data/ore/account.toml", ORE),
            ("data/deposits/reference.toml", REF),
            ("data/deposits/demo.toml", DEMO),
        ]);
        let d = Deposits::load(&root).unwrap();
        let names = d.order(&["demo".into()]).unwrap();
        assert_eq!(names, ["reference", "demo"]);
        let a = d
            .plan(&names, false, 42, 1_800_000_000_000_000_000, &hash)
            .unwrap();
        let b = d
            .plan(&names, false, 42, 1_800_000_000_000_000_000, &hash)
            .unwrap();
        assert_eq!(a.len(), 4);
        assert_eq!(
            a[0].sql,
            "INSERT INTO \"tiers\" (\"amount\", \"id\") VALUES (?, ?)"
        );
        assert_eq!(
            a[1].sql,
            "INSERT INTO \"accounts\" (\"created_at\", \"email\", \"id\", \"password_hash\", \"updated_at\") VALUES (?, ?, ?, ?, ?)"
        );
        assert_eq!(a[3].params, b[3].params);
        let p = &a[1].params;
        assert_eq!(p[0], p[4]);
        assert!(p[1].as_str().unwrap().ends_with("1@example.org"));
        assert!(p[3].as_str().unwrap().starts_with("h:"));
        assert_eq!(p[3].as_str().unwrap().len(), 26);
        let id = p[2].as_str().unwrap();
        assert_eq!(&id[14..15], "7");
        let err = d.plan(&names, true, 1, 0, &hash).err().unwrap();
        assert!(err.contains("refused in prod"), "{err}");
        assert_eq!(
            d.plan(&["reference".into()], true, 1, 0, &hash)
                .unwrap()
                .len(),
            1
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn refusals() {
        let cases: &[(&[(&str, &str)], &str)] = &[
            (
                &[("data/deposits/a.toml", "depends = [\"b\"]\n")],
                "unknown \"b\"",
            ),
            (&[("data/deposits/a.toml", "x = 1\n")], "unknown key \"x\""),
            (&[("data/deposits/A.toml", "")], "expected <name>.toml"),
            (
                &[(
                    "data/ore/o.toml",
                    "table = \"t\"\n[fields]\na = \"int(3, 1)\"\n",
                )],
                "a <= b",
            ),
            (
                &[(
                    "data/ore/o.toml",
                    "table = \"t\"\n[fields]\na = \"random(4)\"\n",
                )],
                "8 to 128",
            ),
            (
                &[(
                    "data/ore/o.toml",
                    "table = \"t\"\n[fields]\na = \"same(b)\"\n",
                )],
                "unknown field",
            ),
            (
                &[(
                    "data/ore/o.toml",
                    "table = \"t\"\n[fields]\na = \"exec(1)\"\n",
                )],
                "unknown generator",
            ),
            (
                &[(
                    "data/ore/o.toml",
                    "table = \"t; drop\"\n[fields]\na = \"now\"\n",
                )],
                "invalid or missing",
            ),
            (
                &[
                    ("data/ore/o.toml", "table = \"t\"\n[fields]\na = \"now\"\n"),
                    (
                        "data/deposits/r.toml",
                        "reference = true\n[[produce]]\nore = \"o\"\ncount = 1\n",
                    ),
                ],
                "cannot produce",
            ),
        ];
        for (files, want) in cases {
            let root = project(files);
            let err = Deposits::load(&root).err().unwrap_or_default();
            assert!(err.contains(want), "{want}: {err}");
            std::fs::remove_dir_all(root).unwrap();
        }
        let root = project(&[
            ("data/deposits/a.toml", "depends = [\"b\"]\n"),
            ("data/deposits/b.toml", "depends = [\"a\"]\n"),
        ]);
        let d = Deposits::load(&root).unwrap();
        assert!(d.order(&[]).err().unwrap().contains("cycle"));
        std::fs::remove_dir_all(root).unwrap();
    }
}
