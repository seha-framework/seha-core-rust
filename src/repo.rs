//! Reads and writes the rows of a declared model: bound parameters only,
//! columns and sorts from the model. The SQL is the same text as in the Go,
//! PHP and Python cores.

use std::collections::BTreeMap;
use std::sync::Arc;

use hmac::{Hmac, Mac};
use sha2::Sha256;

use crate::auth::codec::{format_rfc3339, parse_rfc3339, url_decode, url_encode};
use crate::gateway::Fail;
use crate::json;
use crate::model::{Model, Set};
use crate::schema::FieldError;
use crate::value::Value;

pub const DEFAULT_LIMIT: i64 = 50;
pub const MAX_LIMIT: i64 = 100;

/// One row: column name to value.
pub type Row = BTreeMap<String, Value>;

/// The operations of a model's repository, local or served by a unit.
pub trait Store: Send + Sync {
    fn find(&self, id: &Value) -> Result<Row, Fail>;
    fn list(
        &self,
        filter: &BTreeMap<String, Value>,
        order: &str,
        desc: bool,
        cursor: &str,
        limit: i64,
    ) -> Result<(Vec<Row>, String), Fail>;
    fn create(
        &self,
        input: &BTreeMap<String, Value>,
        fixed: &BTreeMap<String, Value>,
    ) -> Result<Row, Fail>;
    fn update(&self, id: &Value, input: &BTreeMap<String, Value>) -> Result<Row, Fail>;
    fn delete(&self, id: &Value) -> Result<Row, Fail>;
    /// list with relations and named filters; only a local repository has them.
    fn list_vein(&self, _q: &ListQuery, _v: &Vein) -> Result<(Vec<Row>, String), Fail> {
        Err(Fail::fault(
            "with and seam need a model of this unit".to_string(),
        ))
    }
    fn find_with(&self, _id: &Value, _with: &[String]) -> Result<Row, Fail> {
        Err(Fail::fault("with needs a model of this unit".to_string()))
    }
}

/// The paging part of a list.
pub struct ListQuery<'a> {
    pub filter: &'a BTreeMap<String, Value>,
    pub order: &'a str,
    pub desc: bool,
    pub cursor: &'a str,
    pub limit: i64,
}

/// Relations to load and named filters with their arguments.
#[derive(Default, Clone)]
pub struct Vein {
    pub with: Vec<String>,
    pub seams: Vec<String>,
    pub args: BTreeMap<String, Value>,
}

impl Store for Repo {
    fn find(&self, id: &Value) -> Result<Row, Fail> {
        Repo::find(self, id)
    }

    fn list(
        &self,
        filter: &BTreeMap<String, Value>,
        order: &str,
        desc: bool,
        cursor: &str,
        limit: i64,
    ) -> Result<(Vec<Row>, String), Fail> {
        Repo::list(self, filter, order, desc, cursor, limit)
    }

    fn create(
        &self,
        input: &BTreeMap<String, Value>,
        fixed: &BTreeMap<String, Value>,
    ) -> Result<Row, Fail> {
        Repo::create(self, input, fixed)
    }

    fn update(&self, id: &Value, input: &BTreeMap<String, Value>) -> Result<Row, Fail> {
        Repo::update(self, id, input)
    }

    fn delete(&self, id: &Value) -> Result<Row, Fail> {
        Repo::delete(self, id)
    }

    fn list_vein(&self, q: &ListQuery, v: &Vein) -> Result<(Vec<Row>, String), Fail> {
        Repo::list_with(self, q, v)
    }

    fn find_with(&self, id: &Value, with: &[String]) -> Result<Row, Fail> {
        Repo::find_with(self, id, with)
    }
}

/// What the repository needs from a database. SQL uses `?` placeholders.
pub trait Db: Send + Sync {
    fn select(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Fail>;
    /// Runs a statement and returns the number of rows it changed.
    fn exec(&self, sql: &str, params: &[Value]) -> Result<u64, Fail>;
    /// Runs an INSERT and returns the key the database gave the row.
    fn insert_id(&self, sql: &str, params: &[Value]) -> Result<i64, Fail>;
    /// The SQL dialect: sqlite, postgres or mysql.
    fn dialect(&self) -> &'static str {
        "sqlite"
    }
}

fn invalid(path: &str, rule: &'static str) -> Fail {
    let mut f = Fail::new("input.invalid", "");
    f.fields = vec![FieldError {
        path: path.to_string(),
        rule,
    }];
    f
}

fn q(name: &str) -> String {
    format!("\"{name}\"")
}

/// How timestamps are bound: fixed width, so that stored text sorts in time order.
pub fn stamp(ns: i64) -> String {
    let s = format_rfc3339(ns - ns.rem_euclid(1_000_000_000));
    let micro = ns.rem_euclid(1_000_000_000) / 1000;
    format!("{}.{micro:06}Z", s.trim_end_matches('Z'))
}

/// Parses the timestamp forms a database or a client may send.
pub fn parse_time(s: &str) -> Option<i64> {
    let mut t = s.replacen(' ', "T", 1);
    let has_zone = t.ends_with('Z') || t.len() > 19 && t[19..].contains(['+', '-']);
    if !has_zone {
        t.push('Z');
    }
    parse_rfc3339(&t)
}

/// An RFC 9562 version 7 UUID.
pub fn new_id(now_ns: i64) -> String {
    let ms = (now_ns / 1_000_000) as u64;
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&(ms << 16).to_be_bytes());
    let mut rnd = [0u8; 10];
    crate::gateway::support::random(&mut rnd);
    b[6..].copy_from_slice(&rnd);
    b[6] = b[6] & 0x0f | 0x70;
    b[8] = b[8] & 0x3f | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

fn now_ns() -> i64 {
    let d = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    (d.as_nanos() / 1000 * 1000) as i64
}

/// A cursor as a client sends it back, opened and checked.
struct Cursor {
    v: Value,
    k: Value,
}

/// The repository of one model.
fn marks(n: usize) -> String {
    vec!["?"; n].join(", ")
}

fn seam_sql(op: &str) -> &'static str {
    match op {
        "eq" => "=",
        "ne" => "!=",
        "lt" => "<",
        "le" => "<=",
        "gt" => ">",
        _ => ">=",
    }
}

fn match_key(v: &Value) -> String {
    match v {
        Value::Str(s) => format!("s{}", s.to_lowercase()),
        other => format!("n{}", json::encode(other)),
    }
}

/// Distinct non-null values of col, sorted.
fn keys(rows: &[Row], col: &str) -> Vec<Value> {
    let mut seen: BTreeMap<String, Value> = BTreeMap::new();
    for row in rows {
        let v = match row.get(col) {
            None | Some(Value::Null) => continue,
            Some(Value::Str(s)) => Value::Str(s.to_lowercase()),
            Some(v) => v.clone(),
        };
        seen.entry(match_key(&v)).or_insert(v);
    }
    let mut vals: Vec<Value> = seen.into_values().collect();
    if vals.iter().all(|v| matches!(v, Value::Int(_))) {
        vals.sort_by_key(|v| v.as_int().unwrap_or(0));
    } else {
        vals.sort_by_key(|v| match v {
            Value::Str(s) => s.clone(),
            other => json::encode(other),
        });
    }
    vals
}

fn bind(kind: &str, v: Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.into_iter().map(|x| bind(kind, x)).collect()),
        Value::Str(s) if kind == "timestamp" => match parse_time(&s) {
            Some(ns) => Value::Str(stamp(ns)),
            None => Value::Str(s),
        },
        v => v,
    }
}

pub struct Repo {
    models: Set,
    m: Model,
    name: String,
    db: Arc<dyn Db>,
    key: Vec<u8>,
    serial: bool,
    cols: Vec<String>,
    types: BTreeMap<String, String>,
    select: String,
    /// Clock in nanoseconds since 1970.
    pub now: Box<dyn Fn() -> i64 + Send + Sync>,
    /// Identifier of a new row.
    pub new_id: Box<dyn Fn(i64) -> String + Send + Sync>,
}

impl Repo {
    pub fn new(set: &Set, name: &str, db: Arc<dyn Db>, cursor_key: &[u8]) -> Result<Repo, String> {
        let m = set
            .0
            .get(name)
            .cloned()
            .ok_or_else(|| format!("unknown model {name}"))?;
        if cursor_key.len() < 32 {
            return Err("cursor key: 32 bytes at least".into());
        }
        let mut cols = vec!["id".to_string()];
        let mut types = BTreeMap::from([("id".to_string(), "key".to_string())]);
        for f in &m.fields {
            types.insert(f.name.clone(), f.kind.clone());
            if !f.secret {
                cols.push(f.name.clone());
            }
        }
        if m.timestamps {
            for c in ["created_at", "updated_at"] {
                cols.push(c.into());
                types.insert(c.into(), "timestamp".into());
            }
        }
        let select = format!(
            "SELECT {} FROM {}",
            cols.iter().map(|c| q(c)).collect::<Vec<_>>().join(", "),
            q(&m.table)
        );
        Ok(Repo {
            models: set.clone(),
            serial: m.key == "serial",
            m,
            name: name.to_string(),
            db,
            key: cursor_key.to_vec(),
            cols,
            types,
            select,
            now: Box::new(now_ns),
            new_id: Box::new(new_id),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    fn row(&self, raw: &Row) -> Row {
        let mut out = Row::new();
        for c in &self.cols {
            let Some(v) = raw.get(c) else { continue };
            if *v == Value::Null {
                continue;
            }
            let t = self.types[c].as_str();
            let v = match (t, v) {
                ("bool", Value::Int(n)) => Value::Bool(*n != 0),
                ("timestamp", Value::Str(s)) => match parse_time(s) {
                    Some(ns) => Value::Str(format_rfc3339(ns)),
                    None => v.clone(),
                },
                ("key", Value::Str(s)) if !self.serial => Value::Str(s.to_lowercase()),
                _ => v.clone(),
            };
            out.insert(c.clone(), v);
        }
        out
    }

    /// The row with this id, or resource.not_found.
    pub fn find(&self, id: &Value) -> Result<Row, Fail> {
        let rows = self.db.select(
            &format!("{} WHERE \"id\" = ? LIMIT 1", self.select),
            std::slice::from_ref(id),
        )?;
        rows.first()
            .map(|r| self.row(r))
            .ok_or_else(|| Fail::new("resource.not_found", ""))
    }

    fn mac(&self, payload: &[u8]) -> Vec<u8> {
        let mut m = <Hmac<Sha256>>::new_from_slice(&self.key).expect("any key length");
        m.update(payload);
        m.finalize().into_bytes().to_vec()
    }

    /// Signs a cursor; the payload keeps Go's field order m, o, d, v, k.
    pub fn sign(&self, m: &str, o: &str, d: bool, v: &Value, k: &Value) -> String {
        let s = |x: &str| json::encode(&Value::from(x));
        let payload = format!(
            "{{\"m\":{},\"o\":{},\"d\":{d},\"v\":{},\"k\":{}}}",
            s(m),
            s(o),
            json::encode(v),
            json::encode(k)
        );
        format!(
            "{}.{}",
            url_encode(payload.as_bytes()),
            url_encode(&self.mac(payload.as_bytes()))
        )
    }

    fn open(&self, s: &str, order: &str, desc: bool) -> Result<Cursor, Fail> {
        let bad = || invalid("/cursor", "cursor");
        let (p, m) = s.split_once('.').ok_or_else(bad)?;
        if s.len() > 2048 {
            return Err(bad());
        }
        let payload = url_decode(p).ok_or_else(bad)?;
        let mac = url_decode(m).ok_or_else(bad)?;
        let mut h = <Hmac<Sha256>>::new_from_slice(&self.key).expect("any key length");
        h.update(&payload);
        h.verify_slice(&mac).map_err(|_| bad())?;
        let c = json::decode(&payload).map_err(|_| bad())?;
        if c.get("m").and_then(Value::as_str) != Some(self.name.as_str())
            || c.get("o").and_then(Value::as_str) != Some(order)
            || c.get("d") != Some(&Value::Bool(desc))
        {
            return Err(bad());
        }
        Ok(Cursor {
            v: c.get("v").cloned().unwrap_or(Value::Null),
            k: c.get("k").cloned().unwrap_or(Value::Null),
        })
    }

    /// A page of rows and the cursor of the next one ("" on the last page).
    pub fn list(
        &self,
        filter: &BTreeMap<String, Value>,
        order: &str,
        desc: bool,
        cursor: &str,
        limit: i64,
    ) -> Result<(Vec<Row>, String), Fail> {
        let q = ListQuery {
            filter,
            order,
            desc,
            cursor,
            limit,
        };
        self.list_with(&q, &Vein::default())
    }

    /// list, then the named seams and relations.
    pub fn list_with(&self, lq: &ListQuery, vein: &Vein) -> Result<(Vec<Row>, String), Fail> {
        let (filter, order, desc, cursor, limit) =
            (lq.filter, lq.order, lq.desc, lq.cursor, lq.limit);
        let order = if order.is_empty() { "id" } else { order };
        if order != "id" && !self.m.order.iter().any(|o| o == order) {
            return Err(invalid("/order", "enum"));
        }
        let limit = if limit == 0 { DEFAULT_LIMIT } else { limit };
        if !(1..=MAX_LIMIT).contains(&limit) {
            return Err(invalid("/limit", "range"));
        }
        let mut conds = Vec::new();
        let mut params = Vec::new();
        for (k, v) in filter {
            if !self.m.filter.iter().any(|f| f == k) {
                return Err(invalid(&format!("/{k}"), "unknown_field"));
            }
            conds.push(format!("{} = ?", q(k)));
            params.push(v.clone());
        }
        self.check_with(&vein.with)?;
        for (col, op, v) in self.apply_seams(&vein.seams, &vein.args)? {
            match (op.as_str(), v) {
                ("null", v) => conds.push(format!(
                    "{}{}",
                    q(&col),
                    if v == Value::Bool(true) {
                        " IS NULL"
                    } else {
                        " IS NOT NULL"
                    }
                )),
                ("in", Value::Array(a)) => {
                    conds.push(format!("{} IN ({})", q(&col), marks(a.len())));
                    params.extend(a);
                }
                (op, v) => {
                    conds.push(format!("{} {} ?", q(&col), seam_sql(op)));
                    params.push(v);
                }
            }
        }
        let (op, dir) = if desc { ("<", "DESC") } else { (">", "ASC") };
        if !cursor.is_empty() {
            let c = self.open(cursor, order, desc)?;
            let mut v = c.v;
            if self.types.get(order).map(String::as_str) == Some("timestamp") {
                if let Value::Str(s) = &v {
                    if let Some(ns) = parse_time(s) {
                        v = Value::Str(stamp(ns));
                    }
                }
            }
            if order == "id" {
                conds.push(format!("\"id\" {op} ?"));
                params.push(c.k);
            } else {
                let col = q(order);
                conds.push(format!("({col} {op} ? OR ({col} = ? AND \"id\" {op} ?))"));
                params.extend([v.clone(), v, c.k]);
            }
        }
        let mut sql = self.select.clone();
        if !conds.is_empty() {
            sql += &format!(" WHERE {}", conds.join(" AND "));
        }
        sql += &format!(" ORDER BY {} {dir}", q(order));
        if order != "id" {
            sql += &format!(", \"id\" {dir}");
        }
        sql += &format!(" LIMIT {}", limit + 1);
        let mut rows: Vec<Row> = self
            .db
            .select(&sql, &params)?
            .iter()
            .map(|r| self.row(r))
            .collect();
        let mut next = String::new();
        if rows.len() as i64 > limit {
            rows.truncate(limit as usize);
            let last = &rows[rows.len() - 1];
            next = self.sign(
                &self.name,
                order,
                desc,
                last.get(order).unwrap_or(&Value::Null),
                last.get("id").unwrap_or(&Value::Null),
            );
        }
        self.load(&mut rows, &vein.with)?;
        Ok((rows, next))
    }

    /// find followed by load.
    pub fn find_with(&self, id: &Value, with: &[String]) -> Result<Row, Fail> {
        let mut rows = vec![self.find(id)?];
        if !with.is_empty() {
            self.load(&mut rows, with)?;
        }
        Ok(rows.remove(0))
    }

    /// Adds the named relations to rows: one query per relation, whatever
    /// the number of rows, relations in name order.
    pub fn load(&self, rows: &mut [Row], with: &[String]) -> Result<(), Fail> {
        for name in self.check_with(with)? {
            let bel = crate::vein::belongs(&self.m)
                .get(&name)
                .map(|f| (*f).clone());
            match bel {
                Some(f) => self.load_belongs(rows, &name, &f)?,
                None => {
                    let h = crate::vein::has_named(&self.m, &name)
                        .cloned()
                        .expect("checked");
                    self.load_has(rows, &h)?;
                }
            }
        }
        Ok(())
    }

    fn check_with(&self, with: &[String]) -> Result<Vec<String>, Fail> {
        let mut names = with.to_vec();
        names.sort();
        let bel = crate::vein::belongs(&self.m);
        for (i, name) in names.iter().enumerate() {
            if i > 0 && names[i - 1] == *name {
                return Err(invalid("/with", "unique"));
            }
            let ok = match bel.get(name) {
                Some(f) if f.model == "account" => crate::vein::account_view(&self.m).is_some(),
                Some(f) => self
                    .models
                    .0
                    .get(&f.model)
                    .is_some_and(|c| c.unit == self.m.unit),
                None => false,
            };
            if !ok && crate::vein::has_named(&self.m, name).is_none() {
                return Err(invalid("/with", "enum"));
            }
        }
        Ok(names)
    }

    fn child(&self, set: &Set, name: &str) -> Result<Repo, Fail> {
        Repo::new(set, name, self.db.clone(), &self.key).map_err(Fail::fault)
    }

    fn load_belongs(
        &self,
        rows: &mut [Row],
        name: &str,
        f: &crate::model::Field,
    ) -> Result<(), Fail> {
        let ids = keys(rows, &f.name);
        if ids.is_empty() {
            return Ok(());
        }
        let c = if f.model == "account" {
            let mut s = Set::default();
            s.0.insert(
                "account".into(),
                crate::vein::account_view(&self.m).expect("checked"),
            );
            self.child(&s, "account")?
        } else {
            self.child(&self.models, &f.model)?
        };
        let sql = format!(
            "{} WHERE \"id\" IN ({}) ORDER BY \"id\" ASC",
            c.select,
            marks(ids.len())
        );
        let mut found = BTreeMap::new();
        for raw in c.db.select(&sql, &ids)? {
            let r = c.row(&raw);
            found.insert(match_key(r.get("id").unwrap_or(&Value::Null)), r);
        }
        for row in rows.iter_mut() {
            let hit = row
                .get(&f.name)
                .and_then(|v| found.get(&match_key(v)))
                .cloned();
            if let Some(r) = hit {
                row.insert(name.to_string(), Value::Object(r));
            }
        }
        Ok(())
    }

    fn load_has(&self, rows: &mut [Row], h: &crate::vein::Has) -> Result<(), Fail> {
        for row in rows.iter_mut() {
            row.insert(h.name.clone(), Value::Array(Vec::new()));
        }
        let ids = keys(rows, "id");
        if ids.is_empty() {
            return Ok(());
        }
        let c = self.child(&self.models, &h.model)?;
        let cols = c.cols.iter().map(|x| q(x)).collect::<Vec<_>>().join(", ");
        let mut order = format!("{} ASC", q(&h.order));
        if h.order != "id" {
            order += ", \"id\" ASC";
        }
        let by = q(&h.by);
        let sql = format!(
            "SELECT {cols} FROM (SELECT {cols}, ROW_NUMBER() OVER (PARTITION BY {by} ORDER BY {order}) AS \"seha_rank\" FROM {} WHERE {by} IN ({})) AS \"seha_part\" WHERE \"seha_rank\" <= {} ORDER BY {by} ASC, \"seha_rank\" ASC",
            q(&c.m.table),
            marks(ids.len()),
            h.limit.unwrap_or(crate::vein::HAS_LIMIT)
        );
        let mut by_parent: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        for raw in c.db.select(&sql, &ids)? {
            let r = c.row(&raw);
            let k = match_key(r.get(&h.by).unwrap_or(&Value::Null));
            by_parent.entry(k).or_default().push(Value::Object(r));
        }
        for row in rows.iter_mut() {
            let k = match_key(row.get("id").unwrap_or(&Value::Null));
            if let Some(list) = by_parent.get(&k) {
                row.insert(h.name.clone(), Value::Array(list.clone()));
            }
        }
        Ok(())
    }

    /// Checks the seams and their arguments; the conditions to add.
    fn apply_seams(
        &self,
        names: &[String],
        args: &BTreeMap<String, Value>,
    ) -> Result<Vec<(String, String, Value)>, Fail> {
        if names.is_empty() && args.is_empty() {
            return Ok(Vec::new());
        }
        let mut names = names.to_vec();
        names.sort();
        for (i, n) in names.iter().enumerate() {
            if (i > 0 && names[i - 1] == *n) || crate::vein::seam_named(&self.m, n).is_none() {
                return Err(invalid("/seam", "enum"));
            }
        }
        let params = crate::vein::seam_params(&self.models, &self.m, &names)
            .map_err(|_| invalid("/seam", "enum"))?;
        if let Some(k) = args.keys().find(|k| !params.contains_key(*k)) {
            return Err(invalid(&format!("/{k}"), "unknown_field"));
        }
        let mut values = BTreeMap::new();
        for (k, c) in &params {
            let Some(a) = args.get(k) else {
                return Err(invalid(&format!("/{k}"), "required"));
            };
            let f = crate::vein::column(&self.m, &c.field).flatten();
            let v = crate::vein::cond_value(&self.models, &self.m, f, &c.field, &c.op, a)
                .map_err(|_| invalid(&format!("/{k}"), "type"))?;
            values.insert(k.clone(), v);
        }
        let mut out = Vec::new();
        for n in &names {
            let s = crate::vein::seam_named(&self.m, n).expect("checked");
            let conds = crate::vein::seam_conds(&self.models, &self.m, s)
                .map_err(|_| invalid("/seam", "enum"))?;
            for c in conds {
                let v = if c.param.is_empty() {
                    c.value
                } else {
                    values[&c.param].clone()
                };
                let t = self.types.get(&c.field).cloned().unwrap_or_default();
                out.push((c.field, c.op, bind(&t, v)));
            }
        }
        Ok(out)
    }

    fn values(
        &self,
        input: &BTreeMap<String, Value>,
        fixed: &BTreeMap<String, Value>,
        create: bool,
    ) -> Result<BTreeMap<String, Value>, Fail> {
        let mut vals = BTreeMap::new();
        for (k, v) in input {
            match self.m.fields.iter().find(|f| f.name == *k) {
                Some(f) if !f.readonly => {
                    vals.insert(k.clone(), v.clone());
                }
                _ => return Err(invalid(&format!("/{k}"), "unknown_field")),
            }
        }
        for (k, v) in fixed {
            match self.m.fields.iter().find(|f| f.name == *k) {
                Some(f) if f.readonly => {
                    vals.insert(k.clone(), v.clone());
                }
                _ => {
                    return Err(Fail::fault(format!(
                        "fixed value for {k}: only readonly fields are set apart from the input"
                    )));
                }
            }
        }
        if create {
            for f in &self.m.fields {
                if let Some(d) = &f.default {
                    if !vals.contains_key(&f.name) && d != &Value::from("now") {
                        vals.insert(f.name.clone(), d.clone());
                    }
                }
            }
        }
        Ok(vals)
    }

    /// Inserts a row from the validated model:<m>.create input; fixed holds
    /// the readonly fields, named one by one by the controller.
    pub fn create(
        &self,
        input: &BTreeMap<String, Value>,
        fixed: &BTreeMap<String, Value>,
    ) -> Result<Row, Fail> {
        let mut vals = self.values(input, fixed, true)?;
        let now = (self.now)();
        let mut id = Value::Null;
        if !self.serial {
            id = Value::Str((self.new_id)(now));
            vals.insert("id".into(), id.clone());
        }
        if self.m.timestamps {
            vals.insert("created_at".into(), Value::Str(stamp(now)));
            vals.insert("updated_at".into(), Value::Str(stamp(now)));
        }
        let keys: Vec<&String> = vals.keys().collect();
        let sql = format!(
            "INSERT INTO {} ({}) VALUES ({})",
            q(&self.m.table),
            keys.iter().map(|k| q(k)).collect::<Vec<_>>().join(", "),
            keys.iter().map(|_| "?").collect::<Vec<_>>().join(", ")
        );
        let params: Vec<Value> = vals.values().cloned().collect();
        if self.serial {
            id = Value::Int(self.db.insert_id(&sql, &params)?);
        } else {
            self.db.exec(&sql, &params)?;
        }
        self.find(&id)
    }

    /// Changes the fields of the validated model:<m>.update input.
    pub fn update(&self, id: &Value, input: &BTreeMap<String, Value>) -> Result<Row, Fail> {
        let mut vals = self.values(input, &BTreeMap::new(), false)?;
        if self.m.timestamps {
            vals.insert("updated_at".into(), Value::Str(stamp((self.now)())));
        }
        if vals.is_empty() {
            return self.find(id);
        }
        let sql = format!(
            "UPDATE {} SET {} WHERE \"id\" = ?",
            q(&self.m.table),
            vals.keys()
                .map(|k| format!("{} = ?", q(k)))
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut params: Vec<Value> = vals.values().cloned().collect();
        params.push(id.clone());
        if self.db.exec(&sql, &params)? == 0 {
            return Err(Fail::new("resource.not_found", ""));
        }
        self.find(id)
    }

    /// Removes the row and returns {id}.
    pub fn delete(&self, id: &Value) -> Result<Row, Fail> {
        let sql = format!("DELETE FROM {} WHERE \"id\" = ?", q(&self.m.table));
        if self.db.exec(&sql, std::slice::from_ref(id))? == 0 {
            return Err(Fail::new("resource.not_found", ""));
        }
        Ok(Row::from([("id".to_string(), id.clone())]))
    }
}
