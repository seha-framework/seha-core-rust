//! contract/emitted/openapi.json and client.d.ts, byte for byte the files the
//! other cores write for the same contract.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::contract::{Access, Contract, Route, Seg};
use crate::json;
use crate::value::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

const STATUS_TEXT: [(u16, &str); 14] = [
    (200, "OK"),
    (201, "Created"),
    (202, "Accepted"),
    (400, "Bad Request"),
    (401, "Unauthorized"),
    (403, "Forbidden"),
    (404, "Not Found"),
    (409, "Conflict"),
    (413, "Content Too Large"),
    (415, "Unsupported Media Type"),
    (422, "Unprocessable Content"),
    (429, "Too Many Requests"),
    (500, "Internal Server Error"),
    (503, "Service Unavailable"),
];

fn status_text(s: u16) -> &'static str {
    STATUS_TEXT
        .iter()
        .find(|(c, _)| *c == s)
        .map_or("", |(_, t)| t)
}

/// Builds a JSON object from pairs.
macro_rules! obj {
    ($($k:expr => $v:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut m = BTreeMap::new();
        $(m.insert(String::from($k), Value::from($v));)*
        Value::Object(m)
    }};
}

impl From<Vec<Value>> for Value {
    fn from(a: Vec<Value>) -> Value {
        Value::Array(a)
    }
}

/// A derived schema keeps its name with "." for ":": "model:post.create" -> "model.post.create".
pub fn schema_name(file: &str) -> String {
    if let Some(rest) = file.strip_prefix("model:") {
        return format!("model.{rest}");
    }
    let b = file.rsplit('/').next().unwrap_or(file);
    b.strip_suffix(".json").unwrap_or(b).to_string()
}

fn reference(file: &str) -> Value {
    obj! { "$ref" => format!("#/components/schemas/{}", schema_name(file)) }
}

fn clean(raw: &Value) -> Value {
    match raw {
        Value::Object(o) => Value::Object(
            o.iter()
                .filter(|(k, _)| *k != "$schema" && *k != "$id")
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn error_statuses(r: &Route) -> Vec<u16> {
    let mut s = vec![400];
    if r.access != Access::Public {
        s.push(401);
    }
    if r.access == Access::Scope || r.input.is_some() {
        s.push(403);
    }
    if !r.params.is_empty() {
        s.push(404);
    }
    if r.input.is_some() {
        s.extend([413, 415]);
    }
    if r.idempotent {
        s.push(409);
    }
    s.extend([422, 429, 500, 503]);
    s.sort_unstable();
    s
}

fn param_schema(format: &str) -> Value {
    match format {
        "uuid" => obj! { "type" => "string", "format" => "uuid", "maxLength" => 36i64 },
        "int" => {
            obj! { "type" => "string", "pattern" => "^(0|[1-9][0-9]{0,15})$", "maxLength" => 16i64 }
        }
        _ => {
            obj! { "type" => "string", "pattern" => "^[a-z0-9][a-z0-9-]{0,127}$", "maxLength" => 128i64 }
        }
    }
}

fn raw_of<'a>(c: &'a Contract, file: &str) -> &'a Value {
    for r in c.routes.values() {
        if r.output_file == file {
            return &r.output.raw;
        }
        if r.input_file == file {
            if let Some(s) = &r.input {
                return &s.raw;
            }
        }
        if r.query_file == file {
            if let Some(s) = &r.query {
                return &s.raw;
            }
        }
    }
    unreachable!("schema files come from the contract")
}

/// The OpenAPI 3.1 document of the contract.
pub fn openapi(c: &Contract, title: &str, version: &str) -> Result<String, Error> {
    let mut schemas: BTreeMap<String, Value> = BTreeMap::new();
    let mut add = |file: &str| -> Result<(), Error> {
        let name = schema_name(file);
        let v = clean(raw_of(c, file));
        if let Some(prev) = schemas.get(&name) {
            if *prev != v {
                return Err(Error(format!(
                    "two schemas share the component name \"{name}\""
                )));
            }
        }
        schemas.insert(name, v);
        Ok(())
    };
    let mut paths: BTreeMap<String, Value> = BTreeMap::new();
    for r in c.routes.values().filter(|r| !r.is_page()) {
        let tag = r.id.split('.').next().unwrap_or(&r.id);
        let mut op = BTreeMap::new();
        op.insert("operationId".to_string(), Value::from(r.id.as_str()));
        op.insert("x-seha-access".to_string(), Value::from(r.access.as_str()));
        op.insert("tags".to_string(), Value::Array(vec![Value::from(tag)]));
        let security = match r.access {
            Access::Public => {
                op.insert(
                    "x-seha-public-reason".to_string(),
                    Value::from(r.public_reason.as_str()),
                );
                vec![]
            }
            Access::Session => vec![obj! { "bearer" => Vec::<Value>::new() }],
            Access::Scope => {
                vec![
                    obj! { "bearer" => r.scopes.iter().map(|s| Value::from(s.as_str())).collect::<Vec<_>>() },
                ]
            }
        };
        op.insert("security".to_string(), Value::Array(security));
        if let Some(rate) = r.rate {
            op.insert("x-seha-rate".to_string(), Value::from(rate.to_string()));
        }
        if !r.unit.is_empty() {
            op.insert("x-seha-unit".to_string(), Value::from(r.unit.as_str()));
        }
        let mut params: Vec<Value> = r
            .segs
            .iter()
            .filter_map(|s| match s {
                Seg::Param(name) => Some(obj! {
                    "name" => name.as_str(), "in" => "path", "required" => true,
                    "schema" => param_schema(&r.params[name]),
                }),
                Seg::Lit(_) => None,
            })
            .collect();
        if !r.query_file.is_empty() {
            add(&r.query_file)?;
            let q = raw_of(c, &r.query_file);
            let req: BTreeSet<&str> = q
                .get("required")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            if let Some(props) = q.get("properties").and_then(Value::as_object) {
                for (k, p) in props {
                    params.push(obj! {
                        "name" => k.as_str(), "in" => "query", "required" => req.contains(k.as_str()),
                        "schema" => clean(p),
                    });
                }
            }
        }
        if r.idempotent {
            params.push(obj! {
                "name" => "Idempotency-Key", "in" => "header", "required" => true,
                "schema" => obj! { "type" => "string", "minLength" => 16i64, "maxLength" => 128i64 },
            });
        }
        if !params.is_empty() {
            op.insert("parameters".to_string(), Value::Array(params));
        }
        if !r.input_file.is_empty() && r.input.is_some() {
            add(&r.input_file)?;
            op.insert(
                "requestBody".to_string(),
                obj! { "required" => true, "content" => obj! { "application/json" => obj! { "schema" => reference(&r.input_file) } } },
            );
        }
        add(&r.output_file)?;
        let mut responses = BTreeMap::new();
        responses.insert(
            r.status.to_string(),
            obj! {
                "description" => status_text(r.status),
                "content" => obj! { "application/json" => obj! { "schema" => obj! {
                    "type" => "object", "additionalProperties" => false,
                    "required" => vec![Value::from("ok"), Value::from("data"), Value::from("meta")],
                    "properties" => obj! {
                        "ok" => obj! { "const" => true },
                        "data" => reference(&r.output_file),
                        "meta" => obj! { "$ref" => "#/components/schemas/seha.meta" },
                    },
                } } },
            },
        );
        for st in error_statuses(r) {
            responses.insert(
                st.to_string(),
                obj! { "$ref" => format!("#/components/responses/E{st}") },
            );
        }
        op.insert("responses".to_string(), Value::Object(responses));
        let entry = paths
            .entry(r.path.clone())
            .or_insert_with(|| Value::Object(BTreeMap::new()));
        if let Value::Object(m) = entry {
            m.insert(r.method.to_ascii_lowercase(), Value::Object(op));
        }
    }
    let meta_ref = || obj! { "$ref" => "#/components/schemas/seha.meta" };
    schemas.insert(
        "seha.meta".to_string(),
        obj! {
            "type" => "object", "required" => vec![Value::from("trace")],
            "properties" => obj! {
                "trace" => obj! { "type" => "string", "maxLength" => 32i64 },
                "page" => obj! {
                    "type" => "object", "required" => vec![Value::from("limit")], "additionalProperties" => false,
                    "properties" => obj! {
                        "limit" => obj! { "type" => "integer", "minimum" => 1i64, "maximum" => 100i64 },
                        "next" => obj! { "type" => "string", "maxLength" => 512i64 },
                    },
                },
            },
        },
    );
    schemas.insert(
        "seha.error".to_string(),
        obj! {
            "type" => "object", "additionalProperties" => false,
            "required" => vec![Value::from("ok"), Value::from("error"), Value::from("meta")],
            "properties" => obj! {
                "ok" => obj! { "const" => false },
                "error" => obj! {
                    "type" => "object",
                    "required" => vec![Value::from("code"), Value::from("kind"), Value::from("message")],
                    "properties" => obj! {
                        "code" => obj! { "type" => "string", "pattern" => "^SEHA-[A-Z]+-[0-9]{4}$" },
                        "kind" => obj! { "type" => "string" },
                        "message" => obj! { "type" => "string" },
                        "fields" => obj! { "type" => "array", "items" => obj! {
                            "type" => "object", "required" => vec![Value::from("path"), Value::from("rule")],
                            "properties" => obj! { "path" => obj! { "type" => "string" }, "rule" => obj! { "type" => "string" } },
                        } },
                    },
                },
                "meta" => meta_ref(),
            },
        },
    );
    let mut errors = BTreeMap::new();
    for (st, text) in STATUS_TEXT.iter().filter(|(s, _)| *s >= 400) {
        errors.insert(
            format!("E{st}"),
            obj! { "description" => *text, "content" => obj! { "application/json" => obj! {
            "schema" => obj! { "$ref" => "#/components/schemas/seha.error" } } } },
        );
    }
    let doc = obj! {
        "openapi" => "3.1.0",
        "info" => obj! { "title" => title, "version" => version },
        "paths" => Value::Object(paths),
        "components" => obj! {
            "schemas" => Value::Object(schemas),
            "responses" => Value::Object(errors),
            "securitySchemes" => obj! { "bearer" => obj! {
                "type" => "http", "scheme" => "bearer", "bearerFormat" => "PASETO v4.public" } },
        },
    };
    Ok(json::canonical(&doc))
}

pub fn type_name(file: &str) -> String {
    schema_name(file)
        .split(['.', '_', '-'])
        .filter(|p| !p.is_empty())
        .map(|p| {
            let mut c = p.chars();
            let first = c
                .next()
                .map(|f| f.to_uppercase().collect::<String>())
                .unwrap_or_default();
            first + c.as_str()
        })
        .collect()
}

fn ts_ident(k: &str) -> bool {
    let mut c = k.chars();
    c.next()
        .is_some_and(|f| f.is_ascii_alphabetic() || f == '_' || f == '$')
        && c.all(|x| x.is_ascii_alphanumeric() || x == '_' || x == '$')
}

fn literal(v: &Value) -> String {
    json::encode(v)
}

fn ts_key(k: &str) -> String {
    if ts_ident(k) {
        k.to_string()
    } else {
        literal(&Value::from(k))
    }
}

fn ts_type(n: &Value, indent: &str) -> String {
    if let Some(c) = n.get("const") {
        return literal(c);
    }
    if let Some(e) = n
        .get("enum")
        .and_then(Value::as_array)
        .filter(|e| !e.is_empty())
    {
        return e.iter().map(literal).collect::<Vec<_>>().join(" | ");
    }
    let ts: Vec<&str> = match n.get("type") {
        Some(Value::Str(t)) => vec![t],
        Some(Value::Array(a)) => a.iter().filter_map(Value::as_str).collect(),
        _ => vec![],
    };
    if ts.is_empty() {
        return "unknown".to_string();
    }
    ts.iter()
        .map(|t| match *t {
            "string" | "boolean" | "null" => t.to_string(),
            "integer" | "number" => "number".to_string(),
            "array" => {
                let item = match n.get("items") {
                    Some(i @ Value::Object(_)) => ts_type(i, indent),
                    _ => "unknown".to_string(),
                };
                if item.contains(['|', '{']) {
                    format!("({item})[]")
                } else {
                    format!("{item}[]")
                }
            }
            "object" => ts_object(n, indent),
            _ => "unknown".to_string(),
        })
        .collect::<Vec<_>>()
        .join(" | ")
}

fn ts_object(n: &Value, indent: &str) -> String {
    let Some(props) = n
        .get("properties")
        .and_then(Value::as_object)
        .filter(|p| !p.is_empty())
    else {
        return "Record<string, never>".to_string();
    };
    let req: BTreeSet<&str> = n
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let inner = format!("{indent}  ");
    let empty = Value::Object(BTreeMap::new());
    let mut b = String::from("{\n");
    for (k, p) in props {
        let p = if matches!(p, Value::Object(_)) {
            p
        } else {
            &empty
        };
        if let Some(d) = p
            .get("description")
            .and_then(Value::as_str)
            .filter(|d| !d.is_empty())
        {
            b += &format!("{inner}/** {} */\n", d.replace("*/", "* /"));
        }
        let opt = if req.contains(k.as_str()) { "" } else { "?" };
        b += &format!("{inner}{}{opt}: {};\n", ts_key(k), ts_type(p, &inner));
    }
    b + indent + "}"
}

/// The TypeScript route types of the contract.
pub fn typescript(c: &Contract) -> Result<String, Error> {
    let mut types: BTreeMap<String, String> = BTreeMap::new();
    let mut add = |file: &str| -> Result<String, Error> {
        let name = type_name(file);
        let body = ts_type(raw_of(c, file), "");
        if let Some(prev) = types.get(&name) {
            if *prev != body {
                return Err(Error(format!("two schemas share the type name \"{name}\"")));
            }
        }
        types.insert(name.clone(), body);
        Ok(name)
    };
    let mut lines = String::new();
    for r in c.routes.values().filter(|r| !r.is_page()) {
        let params = if r.params.is_empty() {
            "{}".to_string()
        } else {
            let p: Vec<String> = r
                .segs
                .iter()
                .filter_map(|s| match s {
                    Seg::Param(n) => Some(format!("{}: string", ts_key(n))),
                    Seg::Lit(_) => None,
                })
                .collect();
            format!("{{ {} }}", p.join("; "))
        };
        let query = if r.query_file.is_empty() {
            "never".to_string()
        } else {
            add(&r.query_file)?
        };
        let input = if r.input.is_some() {
            add(&r.input_file)?
        } else {
            "never".to_string()
        };
        let output = add(&r.output_file)?;
        lines += &format!(
            "  {}: {{ method: {}; path: {}; access: {}; params: {params}; query: {query}; input: {input}; output: {output}; status: {} }};\n",
            json::quote(&r.id),
            json::quote(&r.method),
            json::quote(&r.path),
            json::quote(r.access.as_str()),
            r.status
        );
    }
    let mut b =
        String::from("// Generated by `lode contract:emit --ts` from contract/. Do not edit.\n\n");
    for (n, body) in &types {
        b += &format!("export type {n} = {body};\n\n");
    }
    Ok(b + "export interface Routes {\n" + &lines + "}\n\nexport type RouteId = keyof Routes;\n")
}
