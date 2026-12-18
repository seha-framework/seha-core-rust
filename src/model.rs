//! Models of contract/models/*.toml: strict reading, derived JSON Schemas and
//! the first stratum of each model.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::i18n::{t, tf};
use crate::json;
use crate::toml;
use crate::value::Value;

pub const KINDS: [&str; 7] = ["", "create", "update", "list", "deleted", "query", "delete"];
const QUERY_NAMES: [&str; 4] = ["cursor", "limit", "order", "desc"];
pub const TEXT_MAX: i64 = 65535;

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]{0,62}$").unwrap());
const RESERVED: [&str; 3] = ["id", "created_at", "updated_at"];
const TYPES: [&str; 7] = ["string", "text", "int", "bool", "timestamp", "enum", "ref"];
const MODEL_KEYS: [&str; 11] = [
    "has",
    "seam",
    "model",
    "table",
    "key",
    "timestamps",
    "order",
    "filter",
    "unit",
    "verified_by",
    "field",
];
const FIELD_KEYS: [&str; 18] = [
    "public",
    "name",
    "type",
    "length",
    "min_length",
    "max_length",
    "pattern",
    "min",
    "max",
    "values",
    "model",
    "on_delete",
    "required",
    "unique",
    "default",
    "secret",
    "readonly",
    "index",
];

#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

fn err<T>(format: &str, args: &[&dyn std::fmt::Display]) -> Result<T, Error> {
    Err(Error(tf(format, args)))
}

#[derive(Debug, Clone, Default)]
pub struct Field {
    pub name: String,
    pub kind: String,
    pub length: i64,
    pub min_length: i64,
    pub max_length: i64,
    pub pattern: String,
    pub min: Option<i64>,
    pub max: Option<i64>,
    pub values: Vec<String>,
    pub model: String,
    pub on_delete: String,
    pub required: bool,
    pub unique: bool,
    pub default: Option<Value>,
    pub secret: bool,
    pub readonly: bool,
    pub index: bool,
    /// Shown to relations; only in contract/account.toml.
    pub public: bool,
}

#[derive(Debug, Clone, Default)]
pub struct Model {
    pub name: String,
    pub table: String,
    pub key: String,
    pub timestamps: bool,
    pub order: Vec<String>,
    pub filter: Vec<String>,
    pub unit: String,
    pub verified_by: String,
    pub fields: Vec<Field>,
    pub has: Vec<crate::vein::Has>,
    pub seams: Vec<crate::vein::Seam>,
    /// The fields contract/account.toml adds to accounts.
    pub account: Vec<Field>,
}

/// The models of a project, by name.
#[derive(Debug, Clone, Default)]
pub struct Set(pub BTreeMap<String, Model>);

fn s(v: Option<&Value>) -> String {
    v.and_then(Value::as_str).unwrap_or_default().to_string()
}

fn int(v: Option<&Value>) -> i64 {
    v.and_then(Value::as_int).unwrap_or(0)
}

fn flag(v: Option<&Value>) -> bool {
    matches!(v, Some(Value::Bool(true)))
}

fn strings(v: Option<&Value>) -> Vec<String> {
    v.and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().unwrap_or_default().to_string())
                .collect()
        })
        .unwrap_or_default()
}

impl Field {
    fn from(d: &BTreeMap<String, Value>) -> Field {
        Field {
            name: s(d.get("name")),
            kind: s(d.get("type")),
            length: int(d.get("length")),
            min_length: int(d.get("min_length")),
            max_length: int(d.get("max_length")),
            pattern: s(d.get("pattern")),
            min: d.get("min").and_then(Value::as_int),
            max: d.get("max").and_then(Value::as_int),
            values: strings(d.get("values")),
            model: s(d.get("model")),
            on_delete: s(d.get("on_delete")),
            required: flag(d.get("required")),
            unique: flag(d.get("unique")),
            default: d.get("default").cloned(),
            secret: flag(d.get("secret")),
            readonly: flag(d.get("readonly")),
            index: flag(d.get("index")),
            public: flag(d.get("public")),
        }
    }

    fn validate(&mut self) -> Result<(), Error> {
        if !NAME.is_match(&self.name)
            || RESERVED.contains(&self.name.as_str())
            || self.name.starts_with("seha_")
        {
            return err("invalid or reserved name", &[]);
        }
        let k = self.kind.as_str();
        if !TYPES.contains(&k) {
            return err("unknown type %q", &[&k]);
        }
        let mut errs = Vec::new();
        for (ok, key) in [
            (self.length == 0 || k == "string", "length"),
            (self.min_length == 0 || k == "string", "min_length"),
            (self.pattern.is_empty() || k == "string", "pattern"),
            (self.max_length == 0 || k == "text", "max_length"),
            (
                (self.min.is_none() && self.max.is_none()) || k == "int",
                "min/max",
            ),
            (self.values.is_empty() || k == "enum", "values"),
            (
                (self.model.is_empty() && self.on_delete.is_empty()) || k == "ref",
                "model/on_delete",
            ),
        ] {
            if !ok {
                errs.push(tf("%s is not accepted for type %s", &[&key, &k]));
            }
        }
        if !errs.is_empty() {
            return Err(Error(errs.join("\n")));
        }
        match k {
            "string" => {
                if !(1..=10_485_760).contains(&self.length) {
                    return err("length is required (1 to 10485760)", &[]);
                }
                if !(0..=self.length).contains(&self.min_length) {
                    return err("min_length must lie between 0 and length", &[]);
                }
                if !self.pattern.is_empty() {
                    if let Err(e) = Regex::new(&self.pattern) {
                        return err("invalid pattern: %v", &[&e]);
                    }
                }
            }
            "text" => {
                if self.max_length == 0 {
                    self.max_length = TEXT_MAX;
                }
                if !(1..=10_485_760).contains(&self.max_length) {
                    return err("max_length must lie between 1 and 10485760", &[]);
                }
            }
            "int" => match (self.min, self.max) {
                (Some(a), Some(b)) if a <= b => {}
                _ => return err("min and max are required, min <= max", &[]),
            },
            "enum" => {
                if self.values.is_empty() {
                    return err("values must not be empty", &[]);
                }
                let mut seen = BTreeSet::new();
                for v in &self.values {
                    if v.is_empty() || v.len() > 64 || !seen.insert(v.clone()) {
                        return err("invalid or repeated value %q", &[v]);
                    }
                }
            }
            "ref" => {
                if !NAME.is_match(&self.model) {
                    return err("ref needs a model", &[]);
                }
                if self.on_delete.is_empty() {
                    self.on_delete = "restrict".into();
                }
                if !["restrict", "cascade", "set_null"].contains(&self.on_delete.as_str()) {
                    return err(
                        "on_delete %q: restrict, cascade or set_null expected",
                        &[&self.on_delete],
                    );
                }
                if self.on_delete == "set_null" && self.required {
                    return err(
                        "on_delete = \"set_null\" needs a field that is not required",
                        &[],
                    );
                }
            }
            _ => {}
        }
        if self.default.is_some() && !self.default_ok() {
            return err("default does not match the type", &[]);
        }
        if self.secret && self.unique {
            return err("a secret field cannot be unique", &[]);
        }
        Ok(())
    }

    fn default_ok(&self) -> bool {
        match &self.default {
            Some(Value::Bool(_)) => self.kind == "bool",
            Some(Value::Int(n)) => {
                self.kind == "int"
                    && self.min.is_some_and(|a| *n >= a)
                    && self.max.is_some_and(|b| *n <= b)
            }
            Some(Value::Str(v)) => match self.kind.as_str() {
                "string" => v.chars().count() as i64 <= self.length,
                "text" => v.chars().count() as i64 <= self.max_length,
                "enum" => self.values.contains(v),
                "timestamp" => v == "now",
                _ => false,
            },
            _ => false,
        }
    }
}

impl Model {
    pub fn field(&self, name: &str) -> Option<&Field> {
        self.fields.iter().find(|f| f.name == name)
    }
}

/// Decodes and checks one model on its own.
pub fn parse(raw: &[u8]) -> Result<Model, Error> {
    let doc = toml::parse(raw).map_err(|e| Error(e.0))?;
    let d = doc.as_object().cloned().unwrap_or_default();
    let mut unknown: Vec<String> = d
        .keys()
        .filter(|k| !MODEL_KEYS.contains(&k.as_str()))
        .cloned()
        .collect();
    let raw_fields = match d.get("field") {
        None => Vec::new(),
        Some(Value::Array(a)) => a.clone(),
        Some(_) => return err("at least one [[field]] is required", &[]),
    };
    let mut tables = Vec::new();
    for f in &raw_fields {
        let Value::Object(f) = f else {
            return err("at least one [[field]] is required", &[]);
        };
        unknown.extend(
            f.keys()
                .filter(|k| !FIELD_KEYS.contains(&k.as_str()))
                .map(|k| format!("field.{k}")),
        );
        tables.push(f.clone());
    }
    for (table, allowed) in [
        ("has", &["name", "model", "by", "order", "limit"][..]),
        ("seam", &["name", "where"][..]),
    ] {
        match d.get(table) {
            None => {}
            Some(Value::Array(a)) => {
                for x in a {
                    match x {
                        Value::Object(o) => unknown.extend(
                            o.keys()
                                .filter(|k| !allowed.contains(&k.as_str()))
                                .map(|k| format!("{table}.{k}")),
                        ),
                        _ => unknown.push(format!("{table}.")),
                    }
                }
            }
            Some(_) => unknown.push(table.to_string()),
        }
    }
    if !unknown.is_empty() {
        return err("unknown keys: %s", &[&unknown.join(", ")]);
    }
    let name = s(d.get("model"));
    let table = match s(d.get("table")) {
        t if t.is_empty() => format!("{name}s"),
        t => t,
    };
    let key = match s(d.get("key")) {
        k if k.is_empty() => "uuid".to_string(),
        k => k,
    };
    let mut m = Model {
        name,
        table,
        key,
        timestamps: flag(d.get("timestamps")),
        order: strings(d.get("order")),
        filter: strings(d.get("filter")),
        unit: s(d.get("unit")),
        verified_by: s(d.get("verified_by")),
        fields: Vec::new(),
        has: crate::vein::Has::list(d.get("has")),
        seams: crate::vein::Seam::list(d.get("seam")),
        account: Vec::new(),
    };
    let mut errs = Vec::new();
    if !NAME.is_match(&m.name) || m.name.starts_with("seha_") {
        errs.push(tf("invalid model name %q", &[&m.name]));
    }
    if !NAME.is_match(&m.table) || m.table.starts_with("seha_") {
        errs.push(tf("invalid table name %q", &[&m.table]));
    }
    if m.key != "uuid" && m.key != "serial" {
        errs.push(tf("key %q: uuid or serial expected", &[&m.key]));
    }
    if !m.verified_by.is_empty() && m.verified_by != "sql" {
        errs.push(tf(
            "verified_by %q: only \"sql\" is accepted",
            &[&m.verified_by],
        ));
    }
    if !m.unit.is_empty() && !NAME.is_match(&m.unit) {
        errs.push(tf("invalid unit %q", &[&m.unit]));
    }
    if tables.is_empty() {
        errs.push(t("at least one [[field]] is required"));
    }
    let mut seen = BTreeSet::new();
    for raw in &tables {
        let mut f = Field::from(raw);
        if let Err(e) = f.validate() {
            errs.push(tf("field %s: %w", &[&f.name, &e]));
        }
        if f.public {
            errs.push(tf(
                "field %s: public is accepted only in contract/account.toml",
                &[&f.name],
            ));
        }
        if !seen.insert(f.name.clone()) {
            errs.push(tf("field %s: declared twice", &[&f.name]));
        }
        m.fields.push(f);
    }
    for (kind, names) in [("order", &m.order), ("filter", &m.filter)] {
        for n in names {
            let ok = m.field(n).is_some_and(|f| !f.secret)
                || n == "id"
                || (m.timestamps && (n == "created_at" || n == "updated_at"));
            if !ok {
                errs.push(tf(
                    "%s: %q is not a declared, non-secret field",
                    &[&kind, n],
                ));
            }
        }
    }
    for n in &m.filter {
        if QUERY_NAMES.contains(&n.as_str()) {
            errs.push(tf("filter: %q is a reserved query parameter", &[n]));
        }
    }
    for n in &m.order {
        if m.field(n)
            .is_some_and(|f| !f.required && f.default.is_none())
        {
            errs.push(tf("order: %q can be null", &[n]));
        }
    }
    if !errs.is_empty() {
        return Err(Error(errs.join("\n")));
    }
    Ok(m)
}

const ACCOUNT_RESERVED: [&str; 5] = ["id", "email", "password_hash", "scopes", "disabled"];

/// The fields contract/account.toml adds to accounts; none when the file is absent.
pub fn load_account(root: &Path) -> Result<Vec<Field>, Error> {
    let p = root.join("contract").join("account.toml");
    let Ok(raw) = std::fs::read(&p) else {
        return Ok(Vec::new());
    };
    parse_account(&raw).map_err(|e| Error(tf("contract/account.toml: %w", &[&e])))
}

pub fn parse_account(raw: &[u8]) -> Result<Vec<Field>, Error> {
    let doc = toml::parse(raw).map_err(|e| Error(e.0))?;
    let d = doc.as_object().cloned().unwrap_or_default();
    let mut unknown: Vec<String> = d.keys().filter(|k| *k != "field").cloned().collect();
    let tables: Vec<BTreeMap<String, Value>> = d
        .get("field")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_object().cloned()).collect())
        .unwrap_or_default();
    for f in &tables {
        unknown.extend(
            f.keys()
                .filter(|k| !FIELD_KEYS.contains(&k.as_str()))
                .map(|k| format!("field.{k}")),
        );
    }
    if !unknown.is_empty() {
        unknown.sort();
        return err("unknown keys: %s", &[&unknown.join(", ")]);
    }
    let mut errs = Vec::new();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in &tables {
        let mut f = Field::from(raw);
        if ACCOUNT_RESERVED.contains(&f.name.as_str()) {
            errs.push(tf("field %s: reserved by the account", &[&f.name]));
        } else if f.kind == "ref" {
            errs.push(tf("field %s: an account field cannot be a ref", &[&f.name]));
        } else if f.public && (f.secret || f.unique) {
            errs.push(tf(
                "field %s: a public field cannot be secret or unique",
                &[&f.name],
            ));
        } else if f.required && f.default.is_none() {
            errs.push(tf(
                "field %s: a required account field needs a default",
                &[&f.name],
            ));
        } else if !seen.insert(f.name.clone()) {
            errs.push(tf("field %s: declared twice", &[&f.name]));
        } else if let Err(e) = f.validate() {
            errs.push(tf("field %s: %w", &[&f.name, &e]));
        }
        out.push(f);
    }
    if !errs.is_empty() {
        return Err(Error(errs.join("\n")));
    }
    Ok(out)
}

/// The stratum that adds the given account fields to accounts.
pub fn account_stratum_toml(added: &[Field], id: &str) -> String {
    let q = json::quote;
    let mut out = format!(
        "# Generated by lode cut account from contract/account.toml.\nid          = {}\ndescription = {}\nreversible  = true\n",
        q(id),
        q("Account columns")
    );
    for f in added {
        let (typ, len) = match f.kind.as_str() {
            "string" => ("string", f.length),
            "enum" => ("string", 64),
            "text" => ("text", 0),
            "int" => ("bigint", 0),
            "bool" => ("boolean", 0),
            _ => ("timestamp", 0),
        };
        let mut parts = vec![
            format!("name = {}", q(&f.name)),
            format!("type = {}", q(typ)),
        ];
        if len > 0 {
            parts.push(format!("length = {len}"));
        }
        if !f.required && f.default.is_none() {
            parts.push("nullable = true".into());
        }
        if f.secret {
            parts.push("secret = true".into());
        }
        match &f.default {
            Some(Value::Str(v)) => parts.push(format!("default = {}", q(v))),
            Some(Value::Bool(b)) => parts.push(format!("default = {b}")),
            Some(Value::Int(n)) => parts.push(format!("default = {n}")),
            _ => {}
        }
        out.push_str(&format!(
            "\n[[op]]\nadd_column = {}\ncolumn = {{ {} }}\n",
            q("accounts"),
            parts.join(", ")
        ));
    }
    out
}

/// The contract name of a derived schema: "model:post", "model:post.create".
pub fn reference(model: &str, kind: &str) -> String {
    if kind.is_empty() {
        format!("model:{model}")
    } else {
        format!("model:{model}.{kind}")
    }
}

/// Splits "model:post.create" into ("post", "create").
pub fn parse_ref(r: &str) -> Option<(String, String)> {
    let rest = r.strip_prefix("model:")?;
    let (main, extra) = match rest.split_once('+') {
        Some((m, e)) => (m, Some(e)),
        None => (rest, None),
    };
    let (model, kind) = main.split_once('.').unwrap_or((main, ""));
    if !KINDS.contains(&kind) || !NAME.is_match(model) {
        return None;
    }
    let Some(extra) = extra else {
        return Some((model.to_string(), kind.to_string()));
    };
    if !["", "list", "query"].contains(&kind) {
        return None;
    }
    let mut prev = "";
    for x in extra.split('+') {
        if !NAME.is_match(x) || x <= prev {
            return None;
        }
        prev = x;
    }
    Some((model.to_string(), format!("{kind}+{extra}")))
}

fn obj(fields: Vec<(&str, Value)>) -> Value {
    Value::object(fields)
}

impl Set {
    /// Reads every model of <root>/contract/models. A missing folder is an empty set.
    pub fn load(root: &Path) -> Result<Set, Error> {
        let dir = root.join("contract").join("models");
        let account = load_account(root)?;
        let Ok(rd) = std::fs::read_dir(&dir) else {
            return Ok(Set::default());
        };
        let mut names: Vec<String> = rd
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| !n.starts_with('.'))
            .collect();
        names.sort();
        let mut set = Set::default();
        let mut errs = Vec::new();
        for name in names {
            let p = dir.join(&name);
            let regular = std::fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_file());
            let Some(stem) = name.strip_suffix(".toml").filter(|_| regular) else {
                errs.push(tf(
                    "model %s: only <model>.toml files are accepted",
                    &[&name],
                ));
                continue;
            };
            let raw = std::fs::read(&p).map_err(|e| Error(e.to_string()))?;
            let m = parse(&raw).and_then(|m| {
                if m.name == stem {
                    Ok(m)
                } else {
                    err("the file must be named %s.toml", &[&m.name])
                }
            });
            match m {
                Ok(mut m) => {
                    m.account = account.clone();
                    set.0.insert(m.name.clone(), m);
                }
                Err(e) => errs.push(tf("model %s: %w", &[&stem, &e])),
            }
        }
        if !errs.is_empty() {
            return Err(Error(errs.join("\n")));
        }
        set.check()?;
        Ok(set)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        for (name, m) in &self.0 {
            for f in &m.fields {
                if f.kind == "ref" && f.model != "account" && !self.0.contains_key(&f.model) {
                    return err(
                        "model %s: field %s: unknown model %q",
                        &[name, &f.name, &f.model],
                    );
                }
            }
        }
        let mut state: BTreeMap<String, u8> = BTreeMap::new();
        fn visit(s: &Set, n: &str, state: &mut BTreeMap<String, u8>) -> bool {
            match state.get(n) {
                Some(1) => return true,
                Some(2) => return false,
                _ => {}
            }
            let Some(m) = s.0.get(n) else {
                return false;
            };
            state.insert(n.to_string(), 1);
            for f in &m.fields {
                if f.kind == "ref" && f.on_delete == "cascade" && visit(s, &f.model, state) {
                    return true;
                }
            }
            state.insert(n.to_string(), 2);
            false
        }
        for n in self.0.keys() {
            if visit(self, n, &mut state) {
                return err(
                    "model %s: cycle of on_delete = \"cascade\" references",
                    &[n],
                );
            }
        }
        let mut errs = Vec::new();
        for m in self.0.values() {
            errs.extend(crate::vein::check(self, m, &NAME, &RESERVED));
        }
        if !errs.is_empty() {
            return Err(Error(errs.join("\n")));
        }
        Ok(())
    }

    pub(crate) fn key_schema(&self, target: &str) -> Value {
        if self.0.get(target).is_some_and(|m| m.key == "serial") {
            obj(vec![("type", "integer".into()), ("minimum", Value::Int(1))])
        } else {
            obj(vec![("type", "string".into()), ("format", "uuid".into())])
        }
    }

    pub(crate) fn field_schema(&self, f: &Field, input: bool) -> Value {
        let mut out = match f.kind.as_str() {
            "string" => {
                let mut v = vec![
                    ("type", Value::from("string")),
                    ("maxLength", Value::Int(f.length)),
                ];
                if f.min_length > 0 {
                    v.push(("minLength", Value::Int(f.min_length)));
                }
                if !f.pattern.is_empty() {
                    v.push(("pattern", Value::from(f.pattern.as_str())));
                }
                obj(v)
            }
            "text" => obj(vec![
                ("type", "string".into()),
                ("maxLength", Value::Int(f.max_length)),
            ]),
            "int" => obj(vec![
                ("type", "integer".into()),
                ("minimum", Value::Int(f.min.unwrap_or(0))),
                ("maximum", Value::Int(f.max.unwrap_or(0))),
            ]),
            "bool" => obj(vec![("type", "boolean".into())]),
            "timestamp" => obj(vec![
                ("type", "string".into()),
                ("format", "date-time".into()),
            ]),
            "enum" => obj(vec![
                ("type", "string".into()),
                (
                    "enum",
                    Value::Array(f.values.iter().map(|v| Value::from(v.as_str())).collect()),
                ),
            ]),
            _ => self.key_schema(&f.model),
        };
        if input && f.secret {
            if let Value::Object(o) = &mut out {
                o.insert("x-seha-secret".into(), Value::Bool(true));
            }
        }
        out
    }

    pub(crate) fn object(
        id: &str,
        props: BTreeMap<String, Value>,
        mut required: Vec<String>,
    ) -> Value {
        required.sort();
        obj(vec![
            ("$id", id.into()),
            ("type", "object".into()),
            ("additionalProperties", Value::Bool(false)),
            ("properties", Value::Object(props)),
            (
                "required",
                Value::Array(required.into_iter().map(Value::from).collect()),
            ),
        ])
    }

    /// The derived schema of the given kind.
    pub fn schema(&self, name: &str, kind: &str) -> Result<Value, Error> {
        let Some(m) = self.0.get(name) else {
            return err("unknown model %q", &[&name]);
        };
        if let Some((base, rest)) = kind.split_once('+') {
            let extra: Vec<String> = rest.split('+').map(str::to_string).collect();
            return crate::vein::schema(self, name, base, &extra);
        }
        let id = reference(name, kind);
        let mut props = BTreeMap::new();
        let mut required = Vec::new();
        match kind {
            "" => {
                props.insert("id".to_string(), self.key_schema(name));
                required.push("id".to_string());
                if m.timestamps {
                    for t in ["created_at", "updated_at"] {
                        props.insert(
                            t.to_string(),
                            obj(vec![
                                ("type", "string".into()),
                                ("format", "date-time".into()),
                            ]),
                        );
                        required.push(t.to_string());
                    }
                }
                for f in m.fields.iter().filter(|f| !f.secret) {
                    props.insert(f.name.clone(), self.field_schema(f, false));
                    if f.required || f.default.is_some() {
                        required.push(f.name.clone());
                    }
                }
            }
            "create" | "update" => {
                for f in m.fields.iter().filter(|f| !f.readonly) {
                    props.insert(f.name.clone(), self.field_schema(f, true));
                    if kind == "create" && f.required && f.default.is_none() {
                        required.push(f.name.clone());
                    }
                }
            }
            "list" => {
                let mut item = self.schema(name, "")?;
                if let Value::Object(o) = &mut item {
                    o.remove("$id");
                }
                props.insert(
                    "items".to_string(),
                    obj(vec![
                        ("type", "array".into()),
                        ("maxItems", Value::Int(100)),
                        ("items", item),
                    ]),
                );
                required.push("items".to_string());
            }
            "deleted" => {
                props.insert("id".to_string(), self.key_schema(name));
                required.push("id".to_string());
            }
            "delete" => {}
            "query" => {
                let mut orders = vec![Value::from("id")];
                orders.extend(
                    m.order
                        .iter()
                        .filter(|o| *o != "id")
                        .map(|o| Value::from(o.as_str())),
                );
                props.insert(
                    "cursor".into(),
                    obj(vec![
                        ("type", "string".into()),
                        ("maxLength", Value::Int(2048)),
                    ]),
                );
                props.insert(
                    "limit".into(),
                    obj(vec![
                        ("type", "integer".into()),
                        ("minimum", Value::Int(1)),
                        ("maximum", Value::Int(100)),
                    ]),
                );
                props.insert(
                    "order".into(),
                    obj(vec![
                        ("type", "string".into()),
                        ("enum", Value::Array(orders)),
                    ]),
                );
                props.insert("desc".into(), obj(vec![("type", "boolean".into())]));
                for n in &m.filter {
                    let v = match n.as_str() {
                        "id" => self.key_schema(name),
                        "created_at" | "updated_at" => obj(vec![
                            ("type", "string".into()),
                            ("format", "date-time".into()),
                        ]),
                        _ => match m.field(n) {
                            Some(f) => self.field_schema(f, false),
                            None => continue,
                        },
                    };
                    props.insert(n.clone(), v);
                }
            }
            _ => return err("unknown derived schema %q", &[&id]),
        }
        Ok(Set::object(&id, props, required))
    }

    fn table(&self, model: &str) -> String {
        self.0
            .get(model)
            .map_or_else(|| format!("{model}s"), |m| m.table.clone())
    }

    /// The first stratum of the model: create_table, then one create_index per
    /// indexed or referencing field.
    pub fn stratum_toml(&self, name: &str, id: &str) -> String {
        let m = &self.0[name];
        let q = json::quote;
        let mut out = format!(
            "# Generated by lode cut model from contract/models/{name}.toml.\nid          = {}\ndescription = {}\nreversible  = true\n\n[[op]]\ncreate_table = {}\ncolumns = [\n",
            q(id),
            q(&format!("Table {}", m.table)),
            q(&m.table)
        );
        let key = if m.key == "serial" { "bigint" } else { "uuid" };
        out.push_str(&format!(
            "  {{ name = \"id\", type = {}, primary = true }},\n",
            q(key)
        ));
        for f in &m.fields {
            let (typ, len) = match f.kind.as_str() {
                "string" => ("string", f.length),
                "enum" => ("string", 64),
                "text" => ("text", 0),
                "int" => ("bigint", 0),
                "bool" => ("boolean", 0),
                "timestamp" => ("timestamp", 0),
                _ => (
                    if self.0.get(&f.model).is_some_and(|t| t.key == "serial") {
                        "bigint"
                    } else {
                        "uuid"
                    },
                    0,
                ),
            };
            let mut parts = vec![
                format!("name = {}", q(&f.name)),
                format!("type = {}", q(typ)),
            ];
            if len > 0 {
                parts.push(format!("length = {len}"));
            }
            if f.unique {
                parts.push("unique = true".into());
            }
            if !f.required && f.default.is_none() {
                parts.push("nullable = true".into());
            }
            if f.secret {
                parts.push("secret = true".into());
            }
            match &f.default {
                Some(Value::Str(v)) => parts.push(format!("default = {}", q(v))),
                Some(Value::Bool(b)) => parts.push(format!("default = {b}")),
                Some(Value::Int(n)) => parts.push(format!("default = {n}")),
                _ => {}
            }
            if f.kind == "ref" {
                parts.push(format!(
                    "references = {}",
                    q(&format!("{}.id", self.table(&f.model)))
                ));
                parts.push(format!("on_delete = {}", q(&f.on_delete)));
            }
            out.push_str(&format!("  {{ {} }},\n", parts.join(", ")));
        }
        if m.timestamps {
            for c in ["created_at", "updated_at"] {
                out.push_str(&format!(
                    "  {{ name = \"{c}\", type = \"timestamp\", default = \"now\" }},\n"
                ));
            }
        }
        out.push_str("]\n");
        for f in &m.fields {
            if (f.index || f.kind == "ref") && !f.unique {
                out.push_str(&format!(
                    "\n[[op]]\ncreate_index = {}\ntable = {}\nkeys = [{}]\n",
                    q(&format!("{}_{}_idx", m.table, f.name)),
                    q(&m.table),
                    q(&f.name)
                ));
            }
        }
        out
    }
}

/// Compact JSON with sorted keys and no HTML escaping: the form every core
/// produces byte for byte.
pub fn canonical(v: &Value) -> String {
    json::compact(v)
}
