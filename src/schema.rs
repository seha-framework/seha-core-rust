//! The SEHA JSON Schema dialect: a closed subset of draft 2020-12, with the
//! same rules and error codes as the other cores.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::i18n::tf;
use crate::json;
use crate::value::Value;

pub const DRAFT: &str = "https://json-schema.org/draft/2020-12/schema";
pub const MAX_ERRORS: usize = 50;
const MAX_SAFE_INT: f64 = 9007199254740991.0;

const ALLOWED: [&str; 18] = [
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "enum",
    "format",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minItems",
    "maxItems",
    "minLength",
    "maxLength",
    "pattern",
    "minimum",
    "maximum",
];
const TYPES: [&str; 7] = [
    "object", "array", "string", "integer", "number", "boolean", "null",
];
const FORMATS: [&str; 5] = ["uuid", "date-time", "date", "email", "uri"];

fn bounded(format: &str) -> Option<usize> {
    match format {
        "uuid" => Some(36),
        "date-time" => Some(35),
        "date" => Some(10),
        "email" => Some(254),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A field that breaks a rule, named by JSON Pointer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub path: String,
    pub rule: &'static str,
}

impl FieldError {
    pub fn to_value(&self) -> Value {
        let mut m = BTreeMap::new();
        m.insert("path".to_string(), Value::Str(self.path.clone()));
        m.insert("rule".to_string(), Value::Str(self.rule.to_string()));
        Value::Object(m)
    }
}

/// A compiled schema.
#[derive(Debug, Clone)]
pub struct Schema {
    pub types: Vec<String>,
    pub properties: BTreeMap<String, Schema>,
    pub required: Vec<String>,
    pub items: Option<Box<Schema>>,
    pub min_items: Option<usize>,
    pub max_items: Option<usize>,
    pub min_length: Option<usize>,
    pub max_length: Option<usize>,
    pub pattern: Option<Regex>,
    pub format: String,
    pub enumeration: Option<Vec<Value>>,
    pub minimum: Option<f64>,
    pub maximum: Option<f64>,
    pub secret: bool,
    pub description: String,
    /// The source document, kept for the OpenAPI export.
    pub raw: Value,
}

fn err<T>(format: &str, args: &[&dyn fmt::Display]) -> Result<T, Error> {
    Err(Error(tf(format, args)))
}

fn int_kw(n: &BTreeMap<String, Value>, k: &str, at: &str) -> Result<Option<usize>, Error> {
    match n.get(k) {
        None => Ok(None),
        Some(Value::Int(i)) if (0..=1 << 24).contains(i) => Ok(Some(*i as usize)),
        Some(Value::Int(_)) => err("%s: %s out of range", &[&at, &k]),
        Some(_) => err("%s: %s must be an integer", &[&at, &k]),
    }
}

fn num_kw(n: &BTreeMap<String, Value>, k: &str, at: &str) -> Result<Option<f64>, Error> {
    match n.get(k) {
        None => Ok(None),
        Some(Value::Int(i)) => Ok(Some(*i as f64)),
        Some(Value::Float(f)) => Ok(Some(*f)),
        Some(_) => err("%s: %s must be a number", &[&at, &k]),
    }
}

fn show(v: &Value) -> String {
    match v {
        Value::Str(s) => s.clone(),
        other => json::encode(other),
    }
}

impl Schema {
    /// Reads and checks a JSON schema document.
    pub fn compile(data: &[u8]) -> Result<Schema, Error> {
        let v = json::decode(data).map_err(|e| Error(e.to_string()))?;
        let Value::Object(root) = &v else {
            return err("the schema must be a JSON object", &[]);
        };
        if let Some(d) = root.get("$schema") {
            if d.as_str() != Some(DRAFT) {
                return err("$schema must be %q", &[&DRAFT]);
            }
        }
        Self::node(&v, "#")
    }

    pub fn has(&self, t: &str) -> bool {
        self.types.iter().any(|x| x == t)
    }

    pub fn is_scalar(&self) -> bool {
        !self.has("object") && !self.has("array")
    }

    fn node(v: &Value, at: &str) -> Result<Schema, Error> {
        let n = v.as_object().expect("object checked by the caller");
        for k in n.keys() {
            if !ALLOWED.contains(&k.as_str()) && k != "x-seha-secret" {
                return err(
                    "%s: keyword %q is not accepted by the SEHA dialect",
                    &[&at, k],
                );
            }
        }
        let types: Vec<String> = match n.get("type") {
            Some(Value::Str(t)) => vec![t.clone()],
            Some(Value::Array(a)) => {
                let mut out = Vec::new();
                for x in a {
                    match x {
                        Value::Str(s) => out.push(s.clone()),
                        _ => return err("%s: invalid type", &[&at]),
                    }
                }
                out
            }
            None => return err("%s: `type` is required", &[&at]),
            Some(_) => return err("%s: invalid `type`", &[&at]),
        };
        if types.is_empty() || types.len() > 2 {
            return err("%s: one type, or one type and null", &[&at]);
        }
        for t in &types {
            if !TYPES.contains(&t.as_str()) {
                return err("%s: unknown type %q", &[&at, t]);
            }
        }
        if types.len() == 2 && !types.iter().any(|t| t == "null") {
            return err("%s: two types only as [T, \"null\"]", &[&at]);
        }
        let mut s = Schema {
            types,
            properties: BTreeMap::new(),
            required: Vec::new(),
            items: None,
            min_items: int_kw(n, "minItems", at)?,
            max_items: int_kw(n, "maxItems", at)?,
            min_length: int_kw(n, "minLength", at)?,
            max_length: int_kw(n, "maxLength", at)?,
            pattern: None,
            format: String::new(),
            enumeration: None,
            minimum: num_kw(n, "minimum", at)?,
            maximum: num_kw(n, "maximum", at)?,
            secret: false,
            description: n
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string(),
            raw: v.clone(),
        };
        if let Some(x) = n.get("x-seha-secret") {
            match x {
                Value::Bool(b) => s.secret = *b,
                _ => return err("%s: x-seha-secret must be a boolean", &[&at]),
            }
        }
        if let Some(f) = n.get("format") {
            match f.as_str() {
                Some(f) if FORMATS.contains(&f) => s.format = f.to_string(),
                _ => return err("%s: unknown format %v", &[&at, &show(f)]),
            }
        }
        if let Some(p) = n.get("pattern") {
            let Some(p) = p.as_str() else {
                return err("%s: pattern must be a string", &[&at]);
            };
            match Regex::new(p) {
                Ok(r) => s.pattern = Some(r),
                Err(e) => return err("%s: pattern: %v", &[&at, &e]),
            }
        }
        if let Some(e) = n.get("enum") {
            match e {
                Value::Array(a) if !a.is_empty() => s.enumeration = Some(a.clone()),
                _ => return err("%s: enum must be a non-empty array", &[&at]),
            }
        }
        if s.has("object") {
            if n.get("additionalProperties") != Some(&Value::Bool(false)) {
                return err("%s: objects require additionalProperties: false", &[&at]);
            }
            if let Some(props) = n.get("properties") {
                let Value::Object(pm) = props else {
                    return err("%s: properties must be an object", &[&at]);
                };
                for (name, sub) in pm {
                    if !matches!(sub, Value::Object(_)) {
                        return err("%s/properties/%s: object expected", &[&at, name]);
                    }
                    let c = Self::node(sub, &format!("{at}/properties/{name}"))?;
                    s.properties.insert(name.clone(), c);
                }
            }
            if let Some(req) = n.get("required") {
                let Value::Array(arr) = req else {
                    return err("%s: required must be an array", &[&at]);
                };
                for r in arr {
                    match r.as_str() {
                        Some(name) if s.properties.contains_key(name) => {
                            s.required.push(name.to_string())
                        }
                        _ => {
                            return err(
                                "%s: required %v is missing from properties",
                                &[&at, &show(r)],
                            );
                        }
                    }
                }
            }
        } else if n.contains_key("properties") {
            return err("%s: properties on a non-object type", &[&at]);
        }
        if s.has("array") {
            let Some(items @ Value::Object(_)) = n.get("items") else {
                return err("%s: array without `items`", &[&at]);
            };
            if s.max_items.is_none() {
                return err("%s: arrays require maxItems", &[&at]);
            }
            s.items = Some(Box::new(Self::node(items, &format!("{at}/items"))?));
        }
        if s.has("string")
            && s.max_length.is_none()
            && s.enumeration.is_none()
            && bounded(&s.format).is_none()
        {
            return err("%s: strings require maxLength", &[&at]);
        }
        Ok(s)
    }

    /// Checks x and returns the normalised value (strings in NFC), or the
    /// field errors sorted by path.
    pub fn validate(&self, x: &Value) -> Result<Value, Vec<FieldError>> {
        let mut v = Validator { errs: Vec::new() };
        let out = v.check(self, x, "");
        if v.errs.is_empty() {
            return Ok(out);
        }
        v.errs.sort_by(|a, b| a.path.cmp(&b.path));
        Err(v.errs)
    }
}

pub fn escape_pointer(s: &str) -> String {
    s.replace('~', "~0").replace('/', "~1")
}

fn type_of(x: &Value) -> &'static str {
    x.json_type()
}

fn num(x: &Value) -> Option<f64> {
    match x {
        Value::Int(i) => Some(*i as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

fn in_enum(e: &[Value], x: &Value) -> bool {
    e.iter().any(|c| match (num(c), num(x)) {
        (Some(a), Some(b)) => a == b,
        (Some(_), None) | (None, Some(_)) => false,
        (None, None) => c == x,
    })
}

struct Validator {
    errs: Vec<FieldError>,
}

impl Validator {
    fn add(&mut self, path: &str, rule: &'static str) {
        if self.errs.len() < MAX_ERRORS {
            self.errs.push(FieldError {
                path: path.to_string(),
                rule,
            });
        }
    }

    fn check(&mut self, s: &Schema, x: &Value, path: &str) -> Value {
        let t = type_of(x);
        if !(s.has(t) || (t == "integer" && s.has("number"))) {
            self.add(path, "type");
            return Value::Null;
        }
        if let Some(e) = &s.enumeration {
            if !in_enum(e, x) {
                self.add(path, "enum");
                return Value::Null;
            }
        }
        match x {
            Value::Object(m) => {
                let mut out = BTreeMap::new();
                for (k, val) in m {
                    let p = format!("{path}/{}", escape_pointer(k));
                    match s.properties.get(k) {
                        Some(sub) => {
                            let c = self.check(sub, val, &p);
                            out.insert(k.clone(), c);
                        }
                        None => self.add(&p, "unknown_field"),
                    }
                }
                for r in &s.required {
                    if !m.contains_key(r) {
                        self.add(&format!("{path}/{}", escape_pointer(r)), "required");
                    }
                }
                Value::Object(out)
            }
            Value::Array(a) => {
                if s.min_items.is_some_and(|n| a.len() < n) {
                    self.add(path, "minItems");
                }
                if s.max_items.is_some_and(|n| a.len() > n) {
                    self.add(path, "maxItems");
                    return Value::Null;
                }
                let items = s.items.as_deref().expect("arrays have items");
                Value::Array(
                    a.iter()
                        .enumerate()
                        .map(|(i, e)| self.check(items, e, &format!("{path}/{i}")))
                        .collect(),
                )
            }
            Value::Str(st) => self.string(s, st, path),
            Value::Int(_) | Value::Float(_) => {
                let f = num(x).expect("number");
                if t == "integer" && f.abs() > MAX_SAFE_INT {
                    self.add(path, "range");
                    return Value::Null;
                }
                if s.minimum.is_some_and(|m| f < m) {
                    self.add(path, "minimum");
                }
                if s.maximum.is_some_and(|m| f > m) {
                    self.add(path, "maximum");
                }
                x.clone()
            }
            _ => x.clone(),
        }
    }

    fn string(&mut self, s: &Schema, st: &str, path: &str) -> Value {
        if st
            .chars()
            .any(|c| c < ' ' && !matches!(c, '\t' | '\n' | '\r'))
        {
            self.add(path, "control_char");
            return Value::Null;
        }
        let st: String = st.nfc().collect();
        let n = st.chars().count();
        if s.min_length.is_some_and(|m| n < m) {
            self.add(path, "minLength");
        }
        if let Some(max) = s.max_length.or_else(|| bounded(&s.format)) {
            if n > max {
                self.add(path, "maxLength");
                return Value::Null;
            }
        }
        if s.pattern.as_ref().is_some_and(|p| !p.is_match(&st)) {
            self.add(path, "pattern");
        }
        if !s.format.is_empty() && !valid_format(&s.format, &st) {
            self.add(path, "format");
        }
        Value::Str(st)
    }
}

static UUID: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").expect("regex")
});
static DATETIME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(\.\d+)?([Zz]|[+-](\d{2}):(\d{2}))$",
    )
    .expect("regex")
});
static DATE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{4})-(\d{2})-(\d{2})$").expect("regex"));
static EMAIL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
        .expect("regex")
});
static URI: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^https?://[^\s/?#@]+(?:[/?#]\S*)?$").expect("regex"));

fn valid_date(y: &str, m: &str, d: &str) -> bool {
    let (Ok(y), Ok(m), Ok(d)) = (y.parse::<u32>(), m.parse::<u32>(), d.parse::<u32>()) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

pub fn valid_format(f: &str, s: &str) -> bool {
    match f {
        "uuid" => UUID.is_match(s),
        "date-time" => DATETIME.captures(s).is_some_and(|c| {
            let n = |i: usize| {
                c.get(i)
                    .map_or(0, |m| m.as_str().parse::<u32>().unwrap_or(99))
            };
            valid_date(&c[1], &c[2], &c[3])
                && n(4) < 24
                && n(5) < 60
                && n(6) < 60
                && n(9) < 24
                && n(10) < 60
        }),
        "date" => DATE
            .captures(s)
            .is_some_and(|c| valid_date(&c[1], &c[2], &c[3])),
        "email" => {
            let at = s.rfind('@');
            at.is_some_and(|at| at > 0 && at <= 64 && s[at + 1..].contains('.'))
                && !s.contains([' ', '<', '>', '"'])
                && EMAIL.is_match(s)
        }
        "uri" => URI.is_match(s),
        _ => false,
    }
}

/// Fails unless every property is a scalar or an array of scalars.
pub fn check_query(s: &Schema) -> Result<(), Error> {
    if !s.has("object") {
        return err("query schema: object expected", &[]);
    }
    for (name, p) in &s.properties {
        if p.has("array") {
            if !p.items.as_deref().is_some_and(Schema::is_scalar) {
                return err("query schema: %s: array of scalars expected", &[name]);
            }
        } else if !p.is_scalar() {
            return err("query schema: %s: scalar expected", &[name]);
        }
    }
    Ok(())
}

static QUERY_NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$").expect("regex")
});

fn query_scalar(s: Option<&Schema>, x: &str) -> Value {
    let Some(s) = s else {
        return Value::Str(x.to_string());
    };
    if (s.has("integer") || s.has("number")) && QUERY_NUMBER.is_match(x) {
        if let Ok(i) = x.parse::<i64>() {
            return Value::Int(i);
        }
        if let Ok(f) = x.parse::<f64>() {
            return Value::Float(f);
        }
    }
    if s.has("boolean") && (x == "true" || x == "false") {
        return Value::Bool(x == "true");
    }
    Value::Str(x.to_string())
}

/// Result of reading query parameters against a schema.
#[derive(Debug, PartialEq)]
pub enum Query {
    Ok(Value),
    Invalid(Vec<FieldError>),
    Repeated,
}

/// Converts query parameters (name → raw values in request order) to typed
/// values and validates them.
pub fn coerce_query(s: Option<&Schema>, vals: &BTreeMap<String, Vec<String>>) -> Query {
    if vals.is_empty() && s.is_none_or(|s| s.required.is_empty()) {
        return Query::Ok(Value::Object(BTreeMap::new()));
    }
    let Some(s) = s else {
        return Query::Invalid(
            vals.keys()
                .map(|k| FieldError {
                    path: format!("/{}", escape_pointer(k)),
                    rule: "unknown_field",
                })
                .collect(),
        );
    };
    let mut raw = BTreeMap::new();
    for (k, vs) in vals {
        let Some(first) = vs.first() else { continue };
        let v = match s.properties.get(k) {
            None => Value::Str(first.clone()),
            Some(p) if p.has("array") => Value::Array(
                vs.iter()
                    .map(|x| query_scalar(p.items.as_deref(), x))
                    .collect(),
            ),
            Some(_) if vs.len() > 1 => return Query::Repeated,
            Some(p) => query_scalar(Some(p), first),
        };
        raw.insert(k.clone(), v);
    }
    match s.validate(&Value::Object(raw)) {
        Ok(v) => Query::Ok(v),
        Err(e) => Query::Invalid(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compile(s: &str) -> Result<Schema, Error> {
        Schema::compile(s.as_bytes())
    }

    fn rules(s: &Schema, x: &str) -> Vec<(String, &'static str)> {
        match s.validate(&json::decode(x.as_bytes()).unwrap()) {
            Ok(_) => vec![],
            Err(e) => e.into_iter().map(|f| (f.path, f.rule)).collect(),
        }
    }

    #[test]
    fn dialect() {
        assert!(compile(r#"{"type":"object","additionalProperties":false}"#).is_ok());
        for (bad, want) in [
            (r#"{"type":"object"}"#, "additionalProperties"),
            (r#"{"type":"string"}"#, "maxLength"),
            (r#"{"type":"array","items":{"type":"integer"}}"#, "maxItems"),
            (r#"{"type":"array","maxItems":2}"#, "items"),
            (r#"{"type":"integer","oneOf":[]}"#, "oneOf"),
            (r#"{"type":["string","integer"],"maxLength":2}"#, "null"),
            (r#"{"type":"string","maxLength":2,"format":"ipv4"}"#, "ipv4"),
            (
                r#"{"type":"object","additionalProperties":false,"required":["a"]}"#,
                "required",
            ),
            (r#"{"$schema":"x","type":"null"}"#, "$schema"),
            (
                r#"{"type":"string","maxLength":2,"pattern":"("}"#,
                "pattern",
            ),
        ] {
            let e = compile(bad).expect_err(bad).0;
            assert!(e.contains(want), "{bad}: {e}");
        }
    }

    #[test]
    fn validation() {
        let s = compile(
            r#"{"type":"object","additionalProperties":false,"required":["email","n"],
            "properties":{"email":{"type":"string","format":"email"},
            "n":{"type":"integer","minimum":1,"maximum":10},
            "tags":{"type":"array","maxItems":2,"items":{"type":"string","maxLength":3,"pattern":"^[a-z]+$"}},
            "kind":{"enum":["a",1],"type":["string","null"],"maxLength":1}}}"#,
        )
        .unwrap();
        assert!(rules(&s, r#"{"email":"a@b.fr","n":3,"tags":["ab"]}"#).is_empty());
        assert_eq!(
            rules(
                &s,
                r#"{"email":"nope","n":11,"x":1,"tags":["ABCD","a","b"]}"#
            ),
            vec![
                ("/email".into(), "format"),
                ("/n".into(), "maximum"),
                ("/tags".into(), "maxItems"),
                ("/x".into(), "unknown_field")
            ]
        );
        assert_eq!(
            rules(&s, r#"{"email":"a@b.fr","n":1.5}"#),
            vec![("/n".into(), "type")]
        );
        assert_eq!(
            rules(&s, r#"{"email":"a@b.fr","n":2,"kind":"b"}"#),
            vec![("/kind".into(), "enum")]
        );
        assert_eq!(rules(&s, r#"{"n":2}"#), vec![("/email".into(), "required")]);
        assert_eq!(
            rules(&s, "{\"email\":\"a\\u0001@b.fr\",\"n\":2}"),
            vec![("/email".into(), "control_char")]
        );
        let v = s.validate(
            &json::decode("{\"email\":\"a@b.fr\",\"n\":2,\"tags\":[\"e\\u0301\"]}".as_bytes())
                .unwrap(),
        );
        assert!(v.is_err(), "NFC é is not [a-z]");
    }

    #[test]
    fn formats() {
        assert!(valid_format("date-time", "2026-12-15T21:04:00Z"));
        assert!(valid_format("date-time", "2026-12-15T21:04:00.123+01:00"));
        assert!(!valid_format("date-time", "2026-02-30T21:04:00Z"));
        assert!(valid_format("date", "2024-02-29"));
        assert!(!valid_format("date", "2025-02-29"));
        assert!(valid_format("uuid", "01938f4e-7c1a-7b3e-9f00-2a5c8d1e6b44"));
        assert!(!valid_format("email", "a b@c.fr"));
        assert!(valid_format("uri", "https://seha.dev/x?y"));
        assert!(!valid_format("uri", "ftp://x"));
    }

    #[test]
    fn query() {
        let s = compile(
            r#"{"type":"object","additionalProperties":false,"properties":{
            "limit":{"type":"integer","maximum":100},"ids":{"type":"array","maxItems":3,"items":{"type":"integer"}},
            "on":{"type":"boolean"}}}"#,
        )
        .unwrap();
        check_query(&s).unwrap();
        let q = |pairs: &[(&str, &str)]| {
            let mut m: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for (k, v) in pairs {
                m.entry(k.to_string()).or_default().push(v.to_string());
            }
            coerce_query(Some(&s), &m)
        };
        match q(&[("limit", "5"), ("ids", "1"), ("ids", "2"), ("on", "true")]) {
            Query::Ok(v) => assert_eq!(json::encode(&v), r#"{"ids":[1,2],"limit":5,"on":true}"#),
            other => panic!("{other:?}"),
        }
        assert_eq!(q(&[("limit", "1"), ("limit", "2")]), Query::Repeated);
        assert!(matches!(q(&[("limit", "x")]), Query::Invalid(_)));
    }
}
