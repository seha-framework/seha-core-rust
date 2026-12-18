//! The set of routes of contract/routes.toml; refuses any route that breaks
//! the contract rules.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::config::Rate;
use crate::i18n::{t, tf};
use crate::model;
use crate::schema::{self, Schema};
use crate::toml;
use crate::value::Value;

const KEYS: [&str; 17] = [
    "id",
    "method",
    "path",
    "access",
    "public_reason",
    "scopes",
    "params",
    "query",
    "input",
    "output",
    "status",
    "rate",
    "idempotent",
    "handler",
    "unit",
    "view",
    "redirect",
];
pub const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

fn re(s: &str) -> Regex {
    Regex::new(s).expect("static regex")
}

static UUID: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"));
static INT: LazyLock<Regex> = LazyLock::new(|| re(r"^(0|[1-9][0-9]{0,15})$"));
static SLUG: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9][a-z0-9-]{0,127}$"));
static ID: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"));
static SCOPE: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9_]*:[a-z][a-z0-9_]*$"));
static LITERAL: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9][a-z0-9._-]*$"));
static PARAM: LazyLock<Regex> = LazyLock::new(|| re(r"^\{([a-z][a-z0-9_]*)\}$"));
static SCHEMA_PATH: LazyLock<Regex> = LazyLock::new(|| re(r"^schemas/[A-Za-z0-9_.-]+\.json$"));
static VERSION: LazyLock<Regex> = LazyLock::new(|| re(r"^v[0-9]+$"));
static VIEW: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9_-]+(/[a-z0-9_-]+)*$"));
static PLACEHOLDER: LazyLock<Regex> = LazyLock::new(|| re(r"\{([a-z][a-z0-9_]*)\}"));
static REDIRECT: LazyLock<Regex> = LazyLock::new(|| re(r"^/[A-Za-z0-9._~/-]*$"));

/// Checks a path parameter against its declared format.
pub fn param_matches(format: &str, s: &str) -> bool {
    match format {
        "uuid" => UUID.is_match(s),
        "int" => INT.is_match(s),
        "slug" => SLUG.is_match(s),
        _ => false,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Public,
    Session,
    Scope,
}

impl Access {
    pub fn as_str(self) -> &'static str {
        match self {
            Access::Public => "public",
            Access::Session => "session",
            Access::Scope => "scope",
        }
    }
}

/// One path segment: a literal, or a named parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Seg {
    Lit(String),
    Param(String),
}

#[derive(Debug, Clone)]
pub struct Route {
    pub id: String,
    pub method: String,
    pub path: String,
    pub access: Access,
    pub public_reason: String,
    pub scopes: Vec<String>,
    pub params: BTreeMap<String, String>,
    pub segs: Vec<Seg>,
    pub query: Option<Schema>,
    pub query_file: String,
    pub input: Option<Schema>,
    pub input_file: String,
    pub output: Schema,
    pub output_file: String,
    pub status: u16,
    pub rate: Option<Rate>,
    pub idempotent: bool,
    pub handler: String,
    pub unit: String,
    /// app/views/<view>.matcho; empty for API routes.
    pub view: String,
    /// Where a page form goes after success.
    pub redirect: String,
}

impl Route {
    /// Whether the route is an HTML page.
    pub fn is_page(&self) -> bool {
        !self.view.is_empty()
    }

    /// The {name} placeholders of the redirect path.
    pub fn redirect_names(&self) -> Vec<String> {
        PLACEHOLDER
            .captures_iter(&self.redirect)
            .map(|c| c[1].to_string())
            .collect()
    }
}

type Table = BTreeMap<String, Value>;

fn fail<T>(format: &str, args: &[&dyn fmt::Display]) -> Result<T, Error> {
    Err(Error(tf(format, args)))
}

fn string<'a>(rr: &'a Table, k: &str) -> Result<&'a str, Error> {
    match rr.get(k) {
        None => Ok(""),
        Some(Value::Str(s)) => Ok(s),
        Some(_) => fail("%s: string expected", &[&k]),
    }
}

fn parse_path(
    path: &str,
    params: &BTreeMap<String, String>,
    page: bool,
) -> Result<Vec<Seg>, Error> {
    if path == "/" && page {
        return Ok(Vec::new());
    }
    if path.contains("//") || !path.starts_with('/') || path.ends_with('/') {
        return fail("invalid path \"%s\"", &[&path]);
    }
    let parts: Vec<&str> = path[1..].split('/').collect();
    if page {
        if VERSION.is_match(parts[0]) {
            return fail("page path %q: /vN/ is reserved for the API", &[&path]);
        }
    } else if parts.len() < 2 || !VERSION.is_match(parts[0]) {
        return fail("path \"%s\": /vN/ version prefix is required", &[&path]);
    }
    let mut used = BTreeSet::new();
    let mut segs = Vec::new();
    for p in parts {
        if let Some(c) = PARAM.captures(p) {
            let name = c[1].to_string();
            if used.contains(&name) {
                return fail("parameter {%s} repeated", &[&name]);
            }
            if !params
                .get(&name)
                .is_some_and(|f| ["uuid", "int", "slug"].contains(&f.as_str()))
            {
                return fail(
                    "parameter {%s}: declare its format in params (uuid, int, slug)",
                    &[&name],
                );
            }
            used.insert(name.clone());
            segs.push(Seg::Param(name));
            continue;
        }
        if !LITERAL.is_match(p) {
            return fail("invalid segment \"%s\"", &[&p]);
        }
        segs.push(Seg::Lit(p.to_string()));
    }
    for name in params.keys() {
        if !used.contains(name) {
            return fail("params.%s declared but missing from the path", &[name]);
        }
    }
    Ok(segs)
}

pub const ACTIONS: [&str; 5] = ["index", "show", "create", "update", "delete"];
const RESOURCE_KEYS: [&str; 11] = [
    "with",
    "seam",
    "name",
    "model",
    "path",
    "access",
    "public_reason",
    "public_write_reason",
    "scopes",
    "rate",
    "actions",
];
static RESOURCE: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9_]*$"));

/// "+a+b" for the sorted names; None when a name repeats or the value is not a list of names.
fn suffix(v: Option<&Value>) -> Option<String> {
    let Some(v) = v else {
        return Some(String::new());
    };
    let mut names: Vec<String> = v
        .as_array()?
        .iter()
        .map(|x| x.as_str().map(str::to_string))
        .collect::<Option<_>>()?;
    names.sort();
    if names.windows(2).any(|w| w[0] == w[1]) {
        return None;
    }
    Some(names.iter().map(|n| format!("+{n}")).collect())
}

/// The routes of one [[resource]]: index, show, create, update, delete of a model.
fn expand(rs: &Table, models: &model::Set) -> Result<Vec<Value>, Error> {
    if let Some(k) = rs.keys().find(|k| !RESOURCE_KEYS.contains(&k.as_str())) {
        return fail("unknown key %s", &[k]);
    }
    let get = |k: &str| rs.get(k).and_then(Value::as_str).unwrap_or_default();
    let (name, model_name, path) = (get("name"), get("model"), get("path"));
    if !RESOURCE.is_match(name) {
        return fail("invalid resource name", &[]);
    }
    let Some(m) = models.0.get(model_name) else {
        return fail("unknown model %q", &[&model_name]);
    };
    let first = path
        .strip_prefix('/')
        .unwrap_or("")
        .split('/')
        .next()
        .unwrap_or("");
    let page = !(path.starts_with('/') && VERSION.is_match(first));
    let bad = if page {
        !path.starts_with('/')
            || path[1..].split('/').any(|s| {
                s.is_empty()
                    || !s.bytes().all(|c| {
                        c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-'
                    })
            })
    } else {
        path.contains(['{', '}']) || path.ends_with('/')
    };
    if bad {
        return fail(
            "path: /vN/... or a page path without parameters expected",
            &[],
        );
    }
    let actions: Vec<String> = rs
        .get("actions")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|x| x.as_str().unwrap_or("?").to_string())
                .collect()
        })
        .unwrap_or_default();
    if actions.is_empty() {
        return fail("actions is required", &[]);
    }
    let mut want = BTreeSet::new();
    for a in &actions {
        if !ACTIONS.contains(&a.as_str()) || !want.insert(a.clone()) {
            return fail("unknown or repeated action %q", &[a]);
        }
    }
    let scopes = rs
        .get("scopes")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for a in scopes.keys() {
        if !want.contains(a) {
            return fail("scopes.%s: no such action", &[a]);
        }
    }
    let rels = suffix(rs.get("with"));
    let seams = suffix(rs.get("seam"));
    let (Some(rels), Some(seams)) = (rels, seams) else {
        return fail("with and seam: repeated name", &[]);
    };
    if !rels.is_empty() && !want.contains("index") && !want.contains("show") {
        return fail("with needs the index or show action", &[]);
    }
    if !seams.is_empty() && !want.contains("index") {
        return fail("seam needs the index action", &[]);
    }
    let id_param = Value::object([(
        "id",
        Value::from(if m.key == "serial" { "int" } else { "uuid" }),
    )]);
    let access = get("access");
    let mut out = Vec::new();
    for a in ACTIONS {
        if !want.contains(a) {
            continue;
        }
        let mut r: Table = BTreeMap::new();
        let mut set = |k: &str, v: Value| {
            r.insert(k.to_string(), v);
        };
        set("id", format!("{name}.{a}").into());
        set("access", access.into());
        if !get("public_reason").is_empty() {
            set("public_reason", get("public_reason").into());
        }
        if let Some(rate) = rs.get("rate") {
            set("rate", rate.clone());
        }
        let refm = |k: &str| Value::from(model::reference(model_name, k));
        match a {
            "index" => {
                set("method", "GET".into());
                set("path", path.into());
                set(
                    "query",
                    Value::from(model::reference(model_name, "query") + &seams),
                );
                set(
                    "output",
                    Value::from(model::reference(model_name, "list") + &rels),
                );
            }
            "show" => {
                set("method", "GET".into());
                set("path", format!("{path}/{{id}}").into());
                set("params", id_param.clone());
                set(
                    "output",
                    Value::from(model::reference(model_name, "") + &rels),
                );
            }
            "create" => {
                set("method", "POST".into());
                set("path", path.into());
                set("input", refm("create"));
                set("output", refm(""));
            }
            "update" => {
                set("method", "PATCH".into());
                set("path", format!("{path}/{{id}}").into());
                set("params", id_param.clone());
                set("input", refm("update"));
                set("output", refm(""));
            }
            _ => {
                set("method", "DELETE".into());
                set("path", format!("{path}/{{id}}").into());
                set("params", id_param.clone());
                set("output", refm("deleted"));
            }
        }
        if page {
            set("view", format!("{name}/{a}").into());
            match a {
                "create" => set("redirect", format!("{path}/{{id}}").into()),
                "update" => {
                    set("method", "POST".into());
                    set("redirect", format!("{path}/{{id}}").into());
                }
                "delete" => {
                    set("method", "POST".into());
                    set("path", format!("{path}/{{id}}/delete").into());
                    set("input", refm("delete"));
                    set("redirect", path.into());
                }
                _ => {}
            }
        }
        let sc = scopes
            .get(a)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        if !sc.is_empty() {
            r.insert("access".into(), "scope".into());
            r.insert("scopes".into(), Value::Array(sc));
            r.remove("public_reason");
        } else if access == "public" && a != "index" && a != "show" {
            let write = get("public_write_reason");
            if write.trim().chars().count() < 10 {
                return fail(
                    "action %s: a public resource writes only with `public_write_reason`",
                    &[&a],
                );
            }
            r.insert("public_reason".into(), write.into());
        }
        out.push(Value::Object(r));
    }
    Ok(out)
}

fn load_schema(dir: &Path, rel: &str, models: &model::Set) -> Result<Schema, Error> {
    if let Some((name, kind)) = model::parse_ref(rel) {
        let v = models.schema(&name, &kind).map_err(|e| Error(e.0))?;
        return Schema::compile(model::canonical(&v).as_bytes()).map_err(|e| Error(e.to_string()));
    }
    if !SCHEMA_PATH.is_match(rel) || rel.contains("..") {
        return fail("\"%s\": schemas/<name>.json expected", &[&rel]);
    }
    let base = std::fs::canonicalize(dir.join("schemas"));
    let path = std::fs::canonicalize(dir.join(rel));
    let (Ok(base), Ok(path)) = (base, path) else {
        return fail("%s: not found", &[&rel]);
    };
    if !base.is_dir() || !path.is_file() || !path.starts_with(&base) || path == base {
        return fail("%s: not found", &[&rel]);
    }
    if std::fs::metadata(&path).map_or(true, |m| m.len() > 1 << 20) {
        return fail("%s: larger than 1 MiB", &[&rel]);
    }
    let raw = std::fs::read(&path).map_err(|e| Error(format!("{rel}: {e}")))?;
    let s = Schema::compile(&raw).map_err(|e| Error(format!("{rel}: {e}")))?;
    if s.types != ["object"] {
        return fail("%s: the root must be of type object", &[&rel]);
    }
    Ok(s)
}

fn build(rr: &Table, dir: &Path, models: &model::Set) -> Result<Route, Error> {
    for k in rr.keys() {
        if !KEYS.contains(&k.as_str()) {
            return fail("unknown key %s", &[k]);
        }
    }
    let (id, method, access) = (
        string(rr, "id")?,
        string(rr, "method")?,
        string(rr, "access")?,
    );
    let scopes: Vec<String> = match rr.get("scopes") {
        None => Vec::new(),
        Some(Value::Array(a)) if a.iter().all(|x| x.as_str().is_some()) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(_) => return fail("scopes: list of strings expected", &[]),
    };
    let params: BTreeMap<String, String> = match rr.get("params") {
        None => BTreeMap::new(),
        Some(Value::Object(o)) if o.values().all(|x| x.as_str().is_some()) => o
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap_or_default().to_string()))
            .collect(),
        Some(_) => return fail("params: table of strings expected", &[]),
    };
    if !ID.is_match(id) {
        return fail("invalid id (resource.action)", &[]);
    }
    if !METHODS.contains(&method) {
        return fail("method \"%s\" is not accepted", &[&method]);
    }
    let public_reason = string(rr, "public_reason")?;
    let access = match access {
        "" => return fail("`access` is required, there is no default", &[]),
        "public" => {
            if public_reason.trim().chars().count() < 10 {
                return fail("public route without `public_reason`", &[]);
            }
            if !scopes.is_empty() {
                return fail("scopes are forbidden on a public route", &[]);
            }
            Access::Public
        }
        "session" => {
            if !scopes.is_empty() {
                return fail("scopes are reserved to access = \"scope\"", &[]);
            }
            Access::Session
        }
        "scope" => {
            if scopes.is_empty() {
                return fail("access = \"scope\" without `scopes`", &[]);
            }
            for s in &scopes {
                if !SCOPE.is_match(s) {
                    return fail("invalid scope \"%s\" (resource:action)", &[s]);
                }
            }
            Access::Scope
        }
        other => return fail("unknown access \"%s\" (public, session, scope)", &[&other]),
    };
    let path = string(rr, "path")?;
    let view = string(rr, "view")?;
    let redirect = string(rr, "redirect")?;
    let segs = parse_path(path, &params, !view.is_empty())?;
    let output_file = string(rr, "output")?;
    if output_file.is_empty() {
        return fail("schema is required", &[]);
    }
    let output = load_schema(dir, output_file, models)?;
    let input_file = string(rr, "input")?;
    let input = if ["POST", "PUT", "PATCH"].contains(&method) {
        if input_file.is_empty() {
            return fail("schema is required", &[]);
        }
        Some(load_schema(dir, input_file, models)?)
    } else if !input_file.is_empty() {
        return fail("input is forbidden for %s", &[&method]);
    } else {
        None
    };
    let query_file = string(rr, "query")?;
    let query = if query_file.is_empty() {
        None
    } else {
        let q = load_schema(dir, query_file, models)?;
        schema::check_query(&q).map_err(|e| Error(e.0))?;
        Some(q)
    };
    let status = match rr.get("status") {
        None | Some(Value::Int(0)) => {
            if method == "POST" {
                201
            } else {
                200
            }
        }
        Some(Value::Int(n @ 200..=202)) => *n as u16,
        Some(Value::Int(n)) => return fail("status %d is not accepted (200, 201, 202)", &[n]),
        Some(_) => return fail("status: integer expected", &[]),
    };
    let rate = match string(rr, "rate")? {
        "" => None,
        r => Some(Rate::parse(r).map_err(Error)?),
    };
    let idempotent = match rr.get("idempotent") {
        None => false,
        Some(Value::Bool(b)) => *b,
        Some(_) => return fail("idempotent is reserved to POST and PATCH", &[]),
    };
    if idempotent && method != "POST" && method != "PATCH" {
        return fail("idempotent is reserved to POST and PATCH", &[]);
    }
    let raw_status = rr.get("status").and_then(Value::as_int).unwrap_or(0);
    let status = check_page(
        view,
        redirect,
        method,
        raw_status,
        idempotent,
        &params,
        input.as_ref(),
        &output,
    )?
    .unwrap_or(status);
    let handler = match string(rr, "handler")? {
        "" => id,
        h => h,
    };
    if !ID.is_match(handler) {
        return fail("invalid handler", &[]);
    }
    Ok(Route {
        id: id.to_string(),
        method: method.to_string(),
        path: path.to_string(),
        access,
        public_reason: public_reason.to_string(),
        scopes,
        params,
        segs,
        query,
        query_file: query_file.to_string(),
        input,
        input_file: input_file.to_string(),
        output,
        output_file: output_file.to_string(),
        status,
        rate,
        idempotent,
        handler: handler.to_string(),
        unit: string(rr, "unit")?.to_string(),
        view: view.to_string(),
        redirect: redirect.to_string(),
    })
}

/// The page rules; returns the status of a POST page.
#[allow(clippy::too_many_arguments)]
fn check_page(
    view: &str,
    redirect: &str,
    method: &str,
    status: i64,
    idempotent: bool,
    params: &BTreeMap<String, String>,
    input: Option<&Schema>,
    output: &Schema,
) -> Result<Option<u16>, Error> {
    if view.is_empty() {
        if !redirect.is_empty() {
            return fail("redirect is reserved for page routes (view)", &[]);
        }
        return Ok(None);
    }
    if !VIEW.is_match(view) {
        return fail("invalid view name %q", &[&view]);
    }
    if method != "GET" && method != "POST" {
        return fail("a page accepts GET or POST, not %s", &[&method]);
    }
    if status != 0 || idempotent {
        return fail("status and idempotent are not used by page routes", &[]);
    }
    if method == "GET" {
        if !redirect.is_empty() {
            return fail("redirect is only used by POST pages", &[]);
        }
        return Ok(None);
    }
    if redirect.is_empty() {
        return fail("a POST page requires redirect", &[]);
    }
    if let Some(input) = input {
        schema::check_query(input).map_err(|e| Error(tf("input: %w", &[&e])))?;
    }
    let rest = PLACEHOLDER.replace_all(redirect, "x");
    if !REDIRECT.is_match(&rest) || rest.starts_with("//") {
        return fail("redirect %q: local path expected", &[&redirect]);
    }
    for c in PLACEHOLDER.captures_iter(redirect) {
        let name = &c[1];
        if params.contains_key(name) {
            continue;
        }
        let ok = output
            .properties
            .get(name)
            .is_some_and(|p| p.is_scalar() && (p.has("string") || p.has("integer")));
        if !ok {
            return fail(
                "redirect: {%s} is neither a parameter nor a string or integer output field",
                &[&name],
            );
        }
    }
    Ok(Some(303))
}

/// Result of looking up a request path.
pub enum Found<'a> {
    Route(&'a Route, BTreeMap<String, String>),
    /// The path exists with other methods (sorted).
    OtherMethods(Vec<String>),
    None,
}

#[derive(Debug, Clone, Default)]
pub struct Contract {
    /// Routes by id, sorted.
    pub routes: BTreeMap<String, Route>,
    /// Models of contract/models/, by name.
    pub models: model::Set,
    /// The [[resource]] tables, in file order.
    pub resources: Vec<Resource>,
}

/// One [[resource]] table once expanded into routes.
#[derive(Debug, Clone)]
pub struct Resource {
    pub name: String,
    pub model: String,
    /// In the order of ACTIONS.
    pub actions: Vec<String>,
    /// HTML pages rather than API routes.
    pub page: bool,
    /// Relations loaded by index and show, sorted.
    pub with: Vec<String>,
    /// Named filters applied by index, sorted.
    pub seams: Vec<String>,
}

fn decode_segment(p: &str) -> Option<String> {
    let b = p.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let h = p.get(i + 1..i + 3)?;
            out.push(
                u8::from_str_radix(h, 16)
                    .ok()
                    .filter(|_| h.bytes().all(|c| c.is_ascii_hexdigit()))?,
            );
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    let s = String::from_utf8(out).ok()?;
    (!s.is_empty() && !s.contains(['/', '\0'])).then_some(s)
}

impl Contract {
    pub fn load(root: &Path) -> Result<Contract, Error> {
        let dir = root.join("contract");
        let doc = toml::load(&dir.join("routes.toml")).map_err(|e| Error(e.0))?;
        let doc = doc.as_object().cloned().unwrap_or_default();
        for k in doc.keys() {
            if k != "route" && k != "resource" {
                return fail("contract: unknown key %s", &[k]);
            }
        }
        let mut list = match doc.get("route") {
            None => Vec::new(),
            Some(Value::Array(a)) => a.clone(),
            Some(_) => return fail("contract: unknown key %s", &[&"route"]),
        };
        let mut c = Contract {
            models: model::Set::load(root).map_err(|e| Error(e.0))?,
            ..Contract::default()
        };
        let mut errs = Vec::new();
        let resources = match doc.get("resource") {
            None => Vec::new(),
            Some(Value::Array(a)) => a.clone(),
            Some(_) => return fail("contract: unknown key %s", &[&"resource"]),
        };
        for (n, rs) in resources.iter().enumerate() {
            let label = rs
                .get("name")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map_or_else(|| format!("#{}", n + 1), str::to_string);
            match rs
                .as_object()
                .ok_or_else(|| Error(t("table expected")))
                .and_then(|rs| expand(rs, &c.models))
            {
                Ok(routes) => {
                    list.extend(routes);
                    let s = |k: &str| rs.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                    let declared: Vec<String> = rs
                        .get("actions")
                        .and_then(Value::as_array)
                        .map(|a| {
                            a.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_string)
                                .collect()
                        })
                        .unwrap_or_default();
                    let path = s("path");
                    let names = |k: &str| {
                        let mut v: Vec<String> = rs
                            .get(k)
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .map(str::to_string)
                                    .collect()
                            })
                            .unwrap_or_default();
                        v.sort();
                        v
                    };
                    c.resources.push(Resource {
                        with: names("with"),
                        seams: names("seam"),
                        name: s("name"),
                        model: s("model"),
                        actions: ACTIONS
                            .iter()
                            .filter(|a| declared.iter().any(|d| d == *a))
                            .map(|a| a.to_string())
                            .collect(),
                        page: !path.split('/').nth(1).is_some_and(|v| {
                            v.len() > 1
                                && v.starts_with('v')
                                && v[1..].bytes().all(|b| b.is_ascii_digit())
                        }),
                    });
                }
                Err(e) => errs.push(tf("resource %s: %w", &[&label, &e])),
            }
        }
        let mut shapes: BTreeMap<String, String> = BTreeMap::new();
        for (n, rr) in list.iter().enumerate() {
            let Value::Object(rr) = rr else {
                errs.push(tf(
                    "route %s: %s",
                    &[&format!("#{}", n + 1), &t("table expected")],
                ));
                continue;
            };
            let label = rr
                .get("id")
                .and_then(Value::as_str)
                .map_or_else(|| format!("#{}", n + 1), str::to_string);
            let r = match build(rr, &dir, &c.models) {
                Ok(r) => r,
                Err(e) => {
                    errs.push(tf("route %s: %s", &[&label, &e]));
                    continue;
                }
            };
            if c.routes.contains_key(&r.id) {
                errs.push(tf("route %s: duplicate id", &[&r.id]));
                continue;
            }
            let shape = format!(
                "{} {}",
                r.method,
                r.segs
                    .iter()
                    .map(|s| match s {
                        Seg::Lit(l) => l.as_str(),
                        Seg::Param(_) => "{}",
                    })
                    .collect::<Vec<_>>()
                    .join("/")
            );
            if let Some(other) = shapes.get(&shape) {
                errs.push(tf("route %s: same method and path as %s", &[&r.id, other]));
                continue;
            }
            shapes.insert(shape, r.id.clone());
            c.routes.insert(r.id.clone(), r);
        }
        if !errs.is_empty() {
            return Err(Error(t("contract:\n  ") + &errs.join("\n  ")));
        }
        Ok(c)
    }

    /// Finds the route for a method and a still percent-encoded path; the
    /// route with the most literal segments wins.
    pub fn find(&self, method: &str, escaped_path: &str) -> Found<'_> {
        let Some(rest) = escaped_path.strip_prefix('/') else {
            return Found::None;
        };
        let mut parts = Vec::new();
        for p in rest.split('/').filter(|_| !rest.is_empty()) {
            match decode_segment(p) {
                Some(s) => parts.push(s),
                None => return Found::None,
            }
        }
        let mut best: Option<(&Route, BTreeMap<String, String>, usize)> = None;
        let mut allowed = BTreeSet::new();
        for r in self.routes.values() {
            if parts.len() != r.segs.len() {
                continue;
            }
            let mut params = BTreeMap::new();
            let mut score = 0;
            let ok = r.segs.iter().zip(&parts).all(|(seg, part)| match seg {
                Seg::Lit(l) => {
                    score += 1;
                    l == part
                }
                Seg::Param(name) => {
                    params.insert(name.clone(), part.clone());
                    param_matches(&r.params[name], part)
                }
            });
            if !ok {
                continue;
            }
            allowed.insert(r.method.clone());
            if r.method == method && best.as_ref().is_none_or(|b| score > b.2) {
                best = Some((r, params, score));
            }
        }
        match best {
            Some((r, p, _)) => Found::Route(r, p),
            None if !allowed.is_empty() => Found::OtherMethods(allowed.into_iter().collect()),
            None => Found::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn project(routes: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "seha-contract-{}-{}",
            std::process::id(),
            routes.len()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("contract/schemas")).unwrap();
        std::fs::write(dir.join("contract/routes.toml"), routes).unwrap();
        let obj = r#"{"type":"object","additionalProperties":false,"properties":{"id":{"type":"integer"}}}"#;
        std::fs::write(dir.join("contract/schemas/x.json"), obj).unwrap();
        dir
    }

    const OK: &str = r#"
[[route]]
id = "posts.show"
method = "GET"
path = "/v1/posts/{id}"
params = { id = "int" }
access = "public"
public_reason = "Posts are readable by anyone."
output = "schemas/x.json"

[[route]]
id = "posts.latest"
method = "GET"
path = "/v1/posts/latest"
access = "session"
output = "schemas/x.json"

[[route]]
id = "posts.update"
method = "PATCH"
path = "/v1/posts/{id}"
params = { id = "int" }
access = "scope"
scopes = ["posts:write"]
input = "schemas/x.json"
output = "schemas/x.json"
idempotent = true
"#;

    #[test]
    fn load_and_find() {
        let dir = project(OK);
        let c = Contract::load(&dir).unwrap();
        assert_eq!(c.routes.len(), 3);
        assert_eq!(c.routes["posts.update"].status, 200);
        match c.find("GET", "/v1/posts/latest") {
            Found::Route(r, _) => assert_eq!(r.id, "posts.latest"),
            _ => panic!("literal route expected"),
        }
        match c.find("GET", "/v1/posts/42") {
            Found::Route(r, p) => {
                assert_eq!((r.id.as_str(), p["id"].as_str()), ("posts.show", "42"))
            }
            _ => panic!("param route expected"),
        }
        match c.find("DELETE", "/v1/posts/42") {
            Found::OtherMethods(m) => assert_eq!(m, ["GET", "PATCH"]),
            _ => panic!("405 expected"),
        }
        assert!(matches!(c.find("GET", "/v1/posts/abc"), Found::None));
        assert!(matches!(c.find("GET", "/v1/posts/%2F"), Found::None));
        assert!(matches!(c.find("GET", "/v1/posts/%zz"), Found::None));
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn pages() {
        let ok = "[[route]]\nid = \"home.show\"\nmethod = \"GET\"\npath = \"/\"\naccess = \"public\"\npublic_reason = \"The home page is public.\"\noutput = \"schemas/x.json\"\nview = \"home\"\n\n[[route]]\nid = \"home.send\"\nmethod = \"POST\"\npath = \"/send\"\naccess = \"public\"\npublic_reason = \"The home form is public.\"\ninput = \"schemas/x.json\"\noutput = \"schemas/x.json\"\nview = \"home\"\nredirect = \"/done/{id}\"\n";
        let dir = project(ok);
        let c = Contract::load(&dir).unwrap();
        assert!(c.routes["home.show"].is_page() && c.routes["home.show"].segs.is_empty());
        assert_eq!(c.routes["home.send"].status, 303);
        assert_eq!(c.routes["home.send"].redirect_names(), ["id"]);
        std::fs::remove_dir_all(dir).unwrap();
        for (redirect, want) in [
            ("", "requires redirect"),
            ("//x", "local path"),
            ("/{nope}", "neither"),
        ] {
            let src = ok.replace(
                "redirect = \"/done/{id}\"",
                &format!("redirect = \"{redirect}\""),
            );
            let dir = project(&src);
            let e = Contract::load(&dir).expect_err(&src).0;
            assert!(e.contains(want), "{redirect}: {e}");
            std::fs::remove_dir_all(dir).unwrap();
        }
        let src = ok.replace("path = \"/send\"", "path = \"/v1/send\"");
        let dir = project(&src);
        assert!(
            Contract::load(&dir)
                .unwrap_err()
                .0
                .contains("reserved for the API")
        );
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn refusals() {
        for (route, want) in [
            (
                "access = \"public\"\npublic_reason = \"short\"",
                "public_reason",
            ),
            ("", "access"),
            ("access = \"session\"\nscopes = [\"a:b\"]", "reserved"),
            ("access = \"scope\"\nscopes = [\"bad\"]", "invalid scope"),
            ("access = \"session\"\nextra = 1", "unknown key"),
            ("access = \"session\"\nstatus = 204", "204"),
            ("access = \"session\"\nidempotent = true", "idempotent"),
            (
                "access = \"session\"\ninput = \"schemas/x.json\"",
                "forbidden",
            ),
        ] {
            let src = format!(
                "[[route]]\nid = \"a.b\"\nmethod = \"GET\"\npath = \"/v1/a\"\noutput = \"schemas/x.json\"\n{route}\n"
            );
            let dir = project(&src);
            let e = Contract::load(&dir).expect_err(&src).0;
            assert!(e.contains(want), "{route}: {e}");
            std::fs::remove_dir_all(dir).unwrap();
        }
        for (route, want) in [
            ("view = \"Bad\"", "invalid view name"),
            ("view = \"p\"\nstatus = 200", "status and idempotent"),
            ("view = \"p\"\nredirect = \"/x\"", "only used by POST"),
            ("redirect = \"/x\"", "reserved for page routes"),
        ] {
            let src = format!(
                "[[route]]\nid = \"a.b\"\nmethod = \"GET\"\npath = \"{}\"\naccess = \"session\"\noutput = \"schemas/x.json\"\n{route}\n",
                if route.starts_with("view") {
                    "/a"
                } else {
                    "/v1/a"
                }
            );
            let dir = project(&src);
            let e = Contract::load(&dir).expect_err(&src).0;
            assert!(e.contains(want), "{route}: {e}");
            std::fs::remove_dir_all(dir).unwrap();
        }
        for (path, want) in [
            ("/a", "version"),
            ("/v1/A", "segment"),
            ("/v1/{id}", "params"),
            ("/v1/a/", "invalid path"),
        ] {
            let src = format!(
                "[[route]]\nid = \"a.b\"\nmethod = \"GET\"\npath = \"{path}\"\naccess = \"session\"\noutput = \"schemas/x.json\"\n"
            );
            let dir = project(&src);
            let e = Contract::load(&dir).expect_err(&src).0;
            assert!(e.contains(want), "{path}: {e}");
            std::fs::remove_dir_all(dir).unwrap();
        }
    }
}
