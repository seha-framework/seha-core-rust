//! Relations ([[has]], ref fields) and named filters ([[seam]]) of the models.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::LazyLock;

use regex::Regex;

use crate::i18n::{t, tf};
use crate::json;
use crate::model::{Error, Field, Model, Set, reference};
use crate::schema::Schema;
use crate::value::Value;

pub const HAS_LIMIT: i64 = 20;
pub const HAS_MAX_LIMIT: i64 = 100;
pub const SEAM_OPS: [&str; 8] = ["eq", "ne", "lt", "le", "gt", "ge", "in", "null"];
static PARAM: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\$([a-z][a-z0-9_]{0,30})$").unwrap());

#[derive(Debug, Clone, Default)]
pub struct Has {
    pub name: String,
    pub model: String,
    pub by: String,
    pub order: String,
    /// None when the value is not an integer.
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Default)]
pub struct Seam {
    pub name: String,
    pub conds: Vec<BTreeMap<String, Value>>,
}

#[derive(Debug, Clone)]
pub struct Cond {
    pub field: String,
    pub op: String,
    pub value: Value,
    pub param: String,
}

fn text(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

fn tables(v: Option<&Value>) -> Vec<BTreeMap<String, Value>> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_object().cloned()).collect())
        .unwrap_or_default()
}

impl Has {
    pub(crate) fn list(v: Option<&Value>) -> Vec<Has> {
        tables(v)
            .iter()
            .map(|d| Has {
                name: text(d.get("name")),
                model: text(d.get("model")),
                by: text(d.get("by")),
                order: match text(d.get("order")) {
                    o if o.is_empty() => "id".into(),
                    o => o,
                },
                limit: match d.get("limit") {
                    None => Some(HAS_LIMIT),
                    Some(Value::Int(0)) => Some(HAS_LIMIT),
                    Some(Value::Int(n)) => Some(*n),
                    Some(_) => None,
                },
            })
            .collect()
    }
}

impl Seam {
    pub(crate) fn list(v: Option<&Value>) -> Vec<Seam> {
        tables(v)
            .iter()
            .map(|d| Seam {
                name: text(d.get("name")),
                conds: tables(d.get("where")),
            })
            .collect()
    }
}

/// Relation name (the ref field without "_id") -> ref field.
pub fn belongs(m: &Model) -> BTreeMap<String, &Field> {
    m.fields
        .iter()
        .filter(|f| f.kind == "ref" && !f.secret && f.name.len() > 3)
        .filter_map(|f| f.name.strip_suffix("_id").map(|n| (n.to_string(), f)))
        .collect()
}

pub fn has_named<'a>(m: &'a Model, name: &str) -> Option<&'a Has> {
    m.has.iter().find(|h| h.name == name)
}

pub fn seam_named<'a>(m: &'a Model, name: &str) -> Option<&'a Seam> {
    m.seams.iter().find(|s| s.name == name)
}

/// The field behind an output column (Some(None) for id and timestamps), or None when name is not one.
pub fn column<'a>(m: &'a Model, name: &str) -> Option<Option<&'a Field>> {
    if name == "id" || (m.timestamps && (name == "created_at" || name == "updated_at")) {
        return Some(None);
    }
    match m.field(name) {
        Some(f) if !f.secret => Some(Some(f)),
        _ => None,
    }
}

pub(crate) fn check(set: &Set, m: &Model, name_re: &Regex, reserved: &[&str]) -> Vec<String> {
    let mut errs = Vec::new();
    let mut bad = |msg: String| errs.push(tf("model %s: %w", &[&m.name, &msg]));
    let mut names: BTreeSet<String> = belongs(m).into_keys().collect();
    for h in &m.has {
        if !name_re.is_match(&h.name)
            || reserved.contains(&h.name.as_str())
            || m.field(&h.name).is_some()
            || names.contains(&h.name)
        {
            bad(tf(
                "has %s: invalid name, or already a field or relation",
                &[&h.name],
            ));
            continue;
        }
        let Some(child) = set.0.get(&h.model) else {
            bad(tf("has %s: unknown model %q", &[&h.name, &h.model]));
            continue;
        };
        names.insert(h.name.clone());
        let ok = child
            .field(&h.by)
            .is_some_and(|f| f.kind == "ref" && f.model == m.name && !f.secret);
        if !ok {
            bad(tf(
                "has %s: by %q must be a ref field of %s that points to %s",
                &[&h.name, &h.by, &h.model, &m.name],
            ));
        }
        if h.order != "id" && !child.order.contains(&h.order) {
            bad(tf(
                "has %s: order %q is not in the order list of %s",
                &[&h.name, &h.order, &h.model],
            ));
        }
        if !h.limit.is_some_and(|n| (1..=HAS_MAX_LIMIT).contains(&n)) {
            bad(tf("has %s: limit must lie between 1 and 100", &[&h.name]));
        }
        if child.unit != m.unit {
            bad(tf(
                "has %s: %s is served by another unit",
                &[&h.name, &h.model],
            ));
        }
    }
    let mut seen = BTreeSet::new();
    for s in &m.seams {
        if !name_re.is_match(&s.name) || !seen.insert(s.name.clone()) {
            bad(tf("seam %s: invalid or repeated name", &[&s.name]));
            continue;
        }
        if let Err(e) = seam_conds(set, m, s) {
            bad(tf("seam %s: %w", &[&s.name, &e]));
        }
    }
    errs
}

/// Checks a seam; its conditions in declared order.
pub fn seam_conds(set: &Set, m: &Model, s: &Seam) -> Result<Vec<Cond>, Error> {
    if s.conds.is_empty() {
        return Err(Error(t("where must not be empty")));
    }
    let mut params: BTreeMap<String, String> = BTreeMap::new();
    let mut out = Vec::new();
    for w in &s.conds {
        let name = text(w.get("field"));
        let Some(f) = column(m, &name) else {
            return Err(Error(tf(
                "%q is not a declared, non-secret field",
                &[&name],
            )));
        };
        if w.len() != 2 {
            return Err(Error(tf(
                "field %s: exactly one operator expected",
                &[&name],
            )));
        }
        let (op, v) = w.iter().find(|(k, _)| *k != "field").expect("two keys");
        if !SEAM_OPS.contains(&op.as_str()) {
            return Err(Error(tf("field %s: unknown operator %q", &[&name, op])));
        }
        let mut c = Cond {
            field: name.clone(),
            op: op.clone(),
            value: Value::Null,
            param: String::new(),
        };
        if let Some(p) = v.as_str().and_then(|x| PARAM.captures(x)) {
            if op == "null" {
                return Err(Error(tf("field %s: null takes true or false", &[&name])));
            }
            c.param = p[1].to_string();
            let sig = if op == "in" {
                format!("{name}/{op}")
            } else {
                name.clone()
            };
            if params.get(&c.param).is_some_and(|x| *x != sig) {
                return Err(Error(tf(
                    "parameter $%s is used with two types",
                    &[&c.param],
                )));
            }
            params.insert(c.param.clone(), sig);
        } else {
            c.value = cond_value(set, m, f, &name, op, v)?;
        }
        out.push(c);
    }
    Ok(out)
}

pub fn cond_schema(set: &Set, m: &Model, f: Option<&Field>, name: &str, op: &str) -> Value {
    let one = match f {
        Some(f) => set.field_schema(f, false),
        None if name == "id" => set.key_schema(&m.name),
        None => Value::object([("type", "string".into()), ("format", "date-time".into())]),
    };
    match op {
        "null" => Value::object([("type", "boolean".into())]),
        "in" => Value::object([
            ("type", "array".into()),
            ("minItems", Value::Int(1)),
            ("maxItems", Value::Int(100)),
            ("items", one),
        ]),
        _ => one,
    }
}

/// A literal or argument checked against the field.
pub fn cond_value(
    set: &Set,
    m: &Model,
    f: Option<&Field>,
    name: &str,
    op: &str,
    v: &Value,
) -> Result<Value, Error> {
    let doc = json::encode(&cond_schema(set, m, f, name, op));
    let s = Schema::compile(doc.as_bytes()).map_err(|e| Error(e.to_string()))?;
    s.validate(v)
        .map_err(|_| Error(tf("field %s: value does not match the type", &[&name])))
}

/// The parameters of the given seams, sorted, with the condition that types each one.
pub fn seam_params(
    set: &Set,
    m: &Model,
    names: &[String],
) -> Result<BTreeMap<String, Cond>, Error> {
    let mut out = BTreeMap::new();
    for n in names {
        let Some(s) = seam_named(m, n) else {
            return Err(Error(tf("unknown seam %q", &[n])));
        };
        for c in seam_conds(set, m, s)? {
            if !c.param.is_empty() {
                out.insert(c.param.clone(), c);
            }
        }
    }
    Ok(out)
}

/// The account as a relation sees it: id and public fields, or None.
pub fn account_view(m: &Model) -> Option<Model> {
    let public: Vec<Field> = m.account.iter().filter(|f| f.public).cloned().collect();
    if public.is_empty() {
        return None;
    }
    Some(Model {
        name: "account".into(),
        table: "accounts".into(),
        key: "uuid".into(),
        fields: public,
        ..Model::default()
    })
}

fn strip_id(mut v: Value) -> Value {
    if let Value::Object(o) = &mut v {
        o.remove("$id");
    }
    v
}

pub fn rel_schema(set: &Set, m: &Model, rel: &str) -> Result<Value, Error> {
    let unknown = || Error(tf("unknown relation %q", &[&rel]));
    if let Some(f) = belongs(m).get(rel) {
        if f.model == "account" {
            let view = account_view(m).ok_or_else(unknown)?;
            let mut s = Set::default();
            s.0.insert("account".into(), view);
            return s.schema("account", "").map(strip_id);
        }
        if set.0.get(&f.model).is_some_and(|c| c.unit == m.unit) {
            return set.schema(&f.model, "").map(strip_id);
        }
    }
    if let Some(h) = has_named(m, rel) {
        let item = strip_id(set.schema(&h.model, "")?);
        return Ok(Value::object([
            ("type", "array".into()),
            ("maxItems", Value::Int(h.limit.unwrap_or(HAS_LIMIT))),
            ("items", item),
        ]));
    }
    Err(unknown())
}

fn props(v: &mut Value) -> &mut BTreeMap<String, Value> {
    match v {
        Value::Object(o) => match o.get_mut("properties") {
            Some(Value::Object(p)) => p,
            _ => unreachable!("derived schemas have properties"),
        },
        _ => unreachable!("derived schemas are objects"),
    }
}

/// model:<m>+<rel>..., model:<m>.list+<rel>... and model:<m>.query+<seam>....
pub fn schema(set: &Set, name: &str, base: &str, extra: &[String]) -> Result<Value, Error> {
    let m = &set.0[name];
    let id = format!("{}+{}", reference(name, base), extra.join("+"));
    let set_id = |mut v: Value| {
        if let Value::Object(o) = &mut v {
            o.insert("$id".into(), Value::from(id.as_str()));
        }
        v
    };
    match base {
        "" => {
            let mut out = set.schema(name, "")?;
            for rel in extra {
                if props(&mut out).contains_key(rel) {
                    return Err(Error(tf("unknown relation %q", &[rel])));
                }
                let r = rel_schema(set, m, rel)?;
                props(&mut out).insert(rel.clone(), r);
            }
            Ok(set_id(out))
        }
        "list" => {
            let item = strip_id(schema(set, name, "", extra)?);
            let items = Value::object([
                ("type", "array".into()),
                ("maxItems", Value::Int(100)),
                ("items", item),
            ]);
            Ok(Set::object(
                &id,
                BTreeMap::from([("items".to_string(), items)]),
                vec!["items".into()],
            ))
        }
        "query" => {
            let mut out = set.schema(name, "query")?;
            let params = seam_params(set, m, extra)?;
            for (p, c) in &params {
                if c.op == "in" {
                    return Err(Error(tf(
                        "seam parameter $%s: a list cannot come from the query",
                        &[p],
                    )));
                }
                if props(&mut out).contains_key(p) {
                    return Err(Error(tf(
                        "seam parameter $%s: already a query parameter",
                        &[p],
                    )));
                }
                let f = column(m, &c.field).flatten();
                let s = cond_schema(set, m, f, &c.field, &c.op);
                props(&mut out).insert(p.clone(), s);
            }
            if let Value::Object(o) = &mut out {
                let mut req: Vec<Value> = o
                    .get("required")
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                req.extend(params.keys().map(|k| Value::from(k.as_str())));
                o.insert("required".into(), Value::Array(req));
            }
            Ok(set_id(out))
        }
        _ => Err(Error(tf("unknown derived schema %q", &[&id]))),
    }
}
