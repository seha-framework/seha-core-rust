//! Code generated from the contract in a Rust project: a route with its schemas
//! and handler, a model with its first stratum, a resource with its controller
//! and views. Any failure undoes every change.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::contract::Contract;
use crate::i18n::{t, tf};
use crate::json::quote as q;
use crate::model::{self, Model, Set};
use crate::value::Value;

mod gallery;
pub use gallery::gallery;

pub const ACTIONS: [&str; 5] = ["index", "show", "create", "update", "delete"];

/// Files written or rewritten, so that a failure can put everything back.
struct Journal {
    root: PathBuf,
    created: Vec<String>,
    restored: BTreeMap<String, Vec<u8>>,
}

impl Journal {
    fn new(root: &Path) -> Journal {
        Journal {
            root: root.to_path_buf(),
            created: vec![],
            restored: BTreeMap::new(),
        }
    }

    fn create(&mut self, rel: &str, data: &str) -> Result<(), String> {
        let p = self.root.join(rel);
        if std::fs::symlink_metadata(&p).is_ok() {
            return Err(tf("%s exists already", &[&rel]));
        }
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|e| format!("{rel}: {e}"))?;
        self.created.push(rel.to_string());
        f.write_all(data.as_bytes())
            .map_err(|e| format!("{rel}: {e}"))
    }

    fn read(&self, rel: &str) -> Result<String, String> {
        std::fs::read_to_string(self.root.join(rel)).map_err(|e| format!("{rel}: {e}"))
    }

    fn rewrite(&mut self, rel: &str, data: &str) -> Result<(), String> {
        let p = self.root.join(rel);
        if !self.restored.contains_key(rel) {
            let old = std::fs::read(&p).map_err(|e| format!("{rel}: {e}"))?;
            self.restored.insert(rel.to_string(), old);
        }
        std::fs::write(&p, data).map_err(|e| format!("{rel}: {e}"))
    }

    fn undo(&self) {
        for rel in self.created.iter().rev() {
            let _ = std::fs::remove_file(self.root.join(rel));
        }
        for (rel, old) in &self.restored {
            let _ = std::fs::write(self.root.join(rel), old);
        }
    }

    /// Runs f; on error, every change made through the journal is undone.
    fn run<T>(root: &Path, f: impl FnOnce(&mut Journal) -> Result<T, String>) -> Result<T, String> {
        let mut j = Journal::new(root);
        let r = f(&mut j);
        if r.is_err() {
            j.undo();
        }
        r
    }

    fn append_contract(&mut self, block: &str) -> Result<(), String> {
        let rel = "contract/routes.toml";
        let mut old = self.read(rel)?;
        if !old.ends_with('\n') {
            old.push('\n');
        }
        self.rewrite(rel, &(old + block))
    }
}

fn load_contract(root: &Path) -> Result<Contract, String> {
    Contract::load(root).map_err(|e| tf("contract must load before cutting: %w", &[&e]))
}

fn schema_file(id: &str) -> String {
    format!(
        "{{\n  \"$schema\": \"https://json-schema.org/draft/2020-12/schema\",\n  \"$id\": {},\n  \"type\": \"object\",\n  \"additionalProperties\": false,\n  \"required\": [],\n  \"properties\": {{}}\n}}\n",
        q(id)
    )
}

fn ident(rid: &str) -> String {
    rid.replace('.', "_")
}

fn is_route_id(s: &str) -> bool {
    let mut parts = s.split('.');
    let ok = |p: &str| {
        let mut c = p.chars();
        c.next().is_some_and(|x| x.is_ascii_lowercase())
            && c.all(|x| x.is_ascii_lowercase() || x.is_ascii_digit() || x == '_')
    };
    parts.clone().count() >= 2 && parts.all(ok)
}

/// Adds `mod <name>;` before the first `use` line and a call after `anchor`.
fn wire(source: &str, module: &str, anchor: &str, line: &str) -> Option<String> {
    let at = source.find(anchor)? + anchor.len();
    let mut s = source.to_string();
    s.insert_str(at, line);
    let use_at = s.find("\nuse ").map(|i| i + 1).unwrap_or(0);
    s.insert_str(use_at, &format!("mod {module};\n"));
    Some(s)
}

fn handler(j: &mut Journal, rid: &str, input_file: &str) -> Result<String, String> {
    let input = if input_file.is_empty() {
        "none".to_string()
    } else {
        input_file.to_string()
    };
    handler_with(
        j,
        rid,
        &format!(
            "//! Route {rid}. The input ({input}) was validated against the contract before this call.\n\nuse seha_core::Value;\nuse seha_core::gateway::{{Call, Fail}};\n\npub fn handle(_c: &mut Call) -> Result<Value, Fail> {{\n    Ok(Value::Object(Default::default()))\n}}\n"
        ),
    )
}

/// Writes app/handlers/<rid>.rs with body and registers its handle function.
fn handler_with(j: &mut Journal, rid: &str, body: &str) -> Result<String, String> {
    let name = ident(rid);
    let rel = format!("app/handlers/{name}.rs");
    j.create(&rel, body)?;
    let mod_rel = "app/handlers/mod.rs";
    let src = j.read(mod_rel)?;
    let next = wire(
        &src,
        &name,
        "pub fn register(k: &mut Kernel) {\n",
        &format!("    k.handle({}, {name}::handle);\n", q(rid)),
    )
    .ok_or_else(|| {
        tf(
            "%s: register(k: &mut Kernel) not found; add the handler by hand",
            &[&mod_rel],
        )
    })?;
    j.rewrite(mod_rel, &next)?;
    Ok(rel)
}

/// Options of `lode cut route`.
#[derive(Default)]
pub struct RouteSpec {
    pub id: String,
    pub method: String,
    pub path: String,
    pub access: String,
    pub scopes: Vec<String>,
    pub reason: String,
    pub rate: String,
    pub status: u16,
}

/// Appends the route to contract/routes.toml, creates its schemas and handler.
pub fn route(root: &Path, r: &RouteSpec) -> Result<Vec<String>, String> {
    if !is_route_id(&r.id) {
        return Err(t("id must look like resource.action"));
    }
    let method = r.method.to_uppercase();
    let c = load_contract(root)?;
    if c.routes.contains_key(&r.id) {
        return Err(tf("route %s exists already", &[&r.id]));
    }
    Journal::run(root, |j| {
        let mut b = format!(
            "\n[[route]]\nid            = {}\nmethod        = {}\npath          = {}\naccess        = {}\n",
            q(&r.id),
            q(&method),
            q(&r.path),
            q(&r.access)
        );
        if r.access == "public" {
            b += &format!("public_reason = {}\n", q(&r.reason));
        }
        if !r.scopes.is_empty() {
            let s: Vec<String> = r.scopes.iter().map(|x| q(x)).collect();
            b += &format!("scopes        = [{}]\n", s.join(", "));
        }
        let params: Vec<&str> = r
            .path
            .split('/')
            .filter_map(|s| s.strip_prefix('{').and_then(|s| s.strip_suffix('}')))
            .collect();
        if !params.is_empty() {
            let p: Vec<String> = params.iter().map(|p| format!("{p} = \"uuid\"")).collect();
            b += &format!("params        = {{ {} }}\n", p.join(", "));
        }
        let mut files = vec!["contract/routes.toml".to_string()];
        let mut input_file = String::new();
        if matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
            input_file = format!("schemas/{}.in.json", r.id);
            b += &format!("input         = {}\n", q(&input_file));
            let rel = format!("contract/{input_file}");
            j.create(&rel, &schema_file(&format!("{}.in", r.id)))?;
            files.push(rel);
        }
        let out = format!("schemas/{}.out.json", r.id);
        b += &format!("output        = {}\n", q(&out));
        let rel = format!("contract/{out}");
        j.create(&rel, &schema_file(&format!("{}.out", r.id)))?;
        files.push(rel);
        if r.status != 0 {
            b += &format!("status        = {}\n", r.status);
        }
        if !r.rate.is_empty() {
            b += &format!("rate          = {}\n", q(&r.rate));
        }
        j.append_contract(&b)?;
        load_contract(root)?;
        files.push(handler(j, &r.id, &input_file)?);
        files.push("app/handlers/mod.rs".to_string());
        Ok(files)
    })
}

/// Creates the handler of a route that has none yet.
pub fn handler_of(root: &Path, rid: &str) -> Result<Vec<String>, String> {
    let c = load_contract(root)?;
    let r = c
        .routes
        .get(rid)
        .ok_or_else(|| tf("no route %s in the contract", &[&rid]))?;
    let (id, input) = (r.handler.clone(), r.input_file.clone());
    Journal::run(root, |j| {
        Ok(vec![
            handler(j, &id, &input)?,
            "app/handlers/mod.rs".to_string(),
        ])
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Source {
    Empty,
    Row,
    Form,
}

fn form_fields(m: &Model, source: Source) -> String {
    let mut out = String::new();
    for f in m.fields.iter().filter(|f| !f.readonly) {
        let typ = if f.secret {
            "password"
        } else if f.kind == "int" {
            "number"
        } else {
            "text"
        };
        let val = match source {
            _ if f.secret => String::new(),
            Source::Form => format!(" value=\"{{ form.values.{} }}\"", f.name),
            Source::Row => format!(" value=\"{{ {} }}\"", f.name),
            Source::Empty => String::new(),
        };
        out += &format!(
            "  <p><label>{n} <input type=\"{typ}\" name=\"{n}\"{val}></label></p>\n",
            n = f.name
        );
        if source == Source::Form {
            out += &format!(
                "  <if form.errors.{n}><p>{{ form.messages.{n} }}</p></if>\n",
                n = f.name
            );
        }
    }
    out
}

/// The view a page resource action starts with.
pub fn page_view(name: &str, path: &str, m: &Model, action: &str, want: &[String]) -> String {
    let has = |a: &str| want.iter().any(|w| w == a);
    let mut b = format!("<use layout=\"main\">\n<fill zone=\"title\">{name}</fill>\n");
    match action {
        "index" => {
            b += &format!(
                "<h1>{name}</h1>\n<each item in items>\n<p><a href=\"{path}/{{ item.id }}\">{{ item.id }}</a></p>\n<empty>\n<p>-</p>\n</each>\n"
            );
            if has("create") {
                b += &format!(
                    "<form method=\"post\">\n{}  <button>Create</button>\n</form>\n",
                    form_fields(m, Source::Empty)
                );
            }
        }
        "show" => {
            b += "<h1>{ id }</h1>\n<dl>\n";
            for f in m.fields.iter().filter(|f| !f.secret) {
                b += &format!("  <dt>{n}</dt><dd>{{ {n} }}</dd>\n", n = f.name);
            }
            b += "</dl>\n";
            if has("update") {
                b += &format!(
                    "<form method=\"post\">\n{}  <button>Save</button>\n</form>\n",
                    form_fields(m, Source::Row)
                );
            }
            if has("delete") {
                b += &format!(
                    "<form method=\"post\">\n  <button formaction=\"{path}/{{ id }}/delete\">Delete</button>\n</form>\n"
                );
            }
            if has("index") {
                b += &format!("<p><a href=\"{path}\">{name}</a></p>\n");
            }
        }
        "create" | "update" => {
            b += &format!(
                "<h1>{name}</h1>\n<form method=\"post\">\n{}  <button>Send</button>\n</form>\n",
                form_fields(m, Source::Form)
            );
        }
        _ => b += &format!("<h1>{name}</h1>\n<p>Not deleted.</p>\n"),
    }
    b
}

/// Registers `<name>::controller()` in the all() function of
/// app/controllers/mod.rs, keeping whatever all() already returns.
fn add_controller(src: &str, name: &str) -> Option<String> {
    const HEAD: &str = "pub fn all() -> BTreeMap<String, Controller> {\n";
    const TAIL: &str = "    all\n}\n";
    let start = src.find(HEAD)? + HEAD.len();
    let end = start + src[start..].find("\n}\n")? + 1;
    let body = &src[start..end];
    let mut out = String::new();
    if let Some(head) = body.strip_suffix("    all\n") {
        out.push_str(head);
    } else if body.trim() == "BTreeMap::new()" {
        out.push_str("    let mut all = BTreeMap::new();\n");
    } else {
        let inner: String = body.lines().map(|l| format!("    {l}\n")).collect();
        out.push_str(&format!(
            "    let mut all: BTreeMap<String, Controller> = {{\n{inner}    }};\n"
        ));
    }
    out.push_str(&format!(
        "    all.insert({}.to_string(), {name}::controller());\n",
        q(name)
    ));
    let mut s = format!("{}{out}{TAIL}{}", &src[..start], &src[end + 2..]);
    let use_at = s.find("\nuse ").map(|i| i + 1).unwrap_or(0);
    s.insert_str(use_at, &format!("mod {name};\n"));
    Some(s)
}

/// Options of `lode cut controller`.
#[derive(Default)]
pub struct ControllerSpec {
    pub name: String,
    pub model: String,
    pub page: bool,
    pub path: String,
    pub access: String,
    pub reason: String,
    pub write_reason: String,
    pub actions: Vec<String>,
    /// Scopes required per action; an action listed here gets access = "scope".
    pub scopes: BTreeMap<String, Vec<String>>,
    /// Writes the view of an action in place of the default one.
    pub view: Option<ViewFn>,
}

/// (spec, model, action, actions) → the view of the action.
pub type ViewFn = fn(&ControllerSpec, &Model, &str, &[String]) -> String;

fn matcho_project(root: &Path) -> bool {
    let Ok(Value::Object(doc)) = crate::toml::load(&root.join("seha.toml")) else {
        return false;
    };
    matches!(doc.get("ui"), Some(Value::Object(ui)) if ui.get("kind").and_then(Value::as_str) == Some("matcho"))
}

/// Adds a [[resource]] to the contract, writes its controller and, for pages
/// of a matcho project, one view per action.
pub fn controller(root: &Path, s: &ControllerSpec) -> Result<Vec<String>, String> {
    Journal::run(root, |j| controller_in(j, root, s))
}

fn controller_in(j: &mut Journal, root: &Path, s: &ControllerSpec) -> Result<Vec<String>, String> {
    let c = load_contract(root)?;
    let model = if !s.model.is_empty() {
        s.model.clone()
    } else {
        s.name.strip_suffix('s').unwrap_or(&s.name).to_string()
    };
    if !c.models.0.contains_key(&model) {
        return Err(tf(
            "unknown model %q (lode cut model %s ...)",
            &[&model, &model],
        ));
    }
    let path = if !s.path.is_empty() {
        s.path.clone()
    } else if s.page {
        format!("/{}", s.name)
    } else {
        format!("/v1/{}", s.name)
    };
    let actions: Vec<String> = if s.actions.is_empty() {
        ACTIONS.iter().map(|a| a.to_string()).collect()
    } else {
        s.actions.clone()
    };
    let access = if s.access.is_empty() {
        "session"
    } else {
        &s.access
    };
    {
        let mut b = format!(
            "\n[[resource]]\nname    = {}\nmodel   = {}\npath    = {}\naccess  = {}\n",
            q(&s.name),
            q(&model),
            q(&path),
            q(access)
        );
        if !s.reason.is_empty() {
            b += &format!("public_reason = {}\n", q(&s.reason));
        }
        if !s.write_reason.is_empty() {
            b += &format!("public_write_reason = {}\n", q(&s.write_reason));
        }
        let a: Vec<String> = actions.iter().map(|x| q(x)).collect();
        b += &format!("actions = [{}]\n", a.join(", "));
        let scoped: Vec<String> = actions
            .iter()
            .filter_map(|a| {
                let sc = s.scopes.get(a)?;
                let l: Vec<String> = sc.iter().map(|x| q(x)).collect();
                Some(format!("{a} = [{}]", l.join(", ")))
            })
            .collect();
        if !scoped.is_empty() {
            b += &format!("scopes  = {{ {} }}\n", scoped.join(", "));
        }
        j.append_contract(&b)?;
        let c = load_contract(root)?;
        let mut files = vec!["contract/routes.toml".to_string()];
        let rel = format!("app/controllers/{}.rs", s.name);
        j.create(
            &rel,
            &format!(
                "//! Actions of the {name} resource. Set an action (index, show, create, update,\n//! delete) to a function that takes the call and returns data; an action left as\n//! None gets the default behaviour: the operation of the same name on the\n//! repository of model {model}.\n\nuse seha_core::mvc::Controller;\n\npub fn controller() -> Controller {{\n    Controller::default()\n}}\n",
                name = s.name
            ),
        )?;
        files.push(rel);
        let mod_rel = "app/controllers/mod.rs";
        let src = j.read(mod_rel)?;
        let next = add_controller(&src, &s.name).ok_or_else(|| {
            tf(
                "%s: all() not found; add the controller by hand",
                &[&mod_rel],
            )
        })?;
        j.rewrite(mod_rel, &next)?;
        files.push(mod_rel.to_string());
        if s.page && matcho_project(root) {
            for a in ACTIONS.iter().filter(|a| actions.iter().any(|x| x == *a)) {
                let rel = format!("app/views/{}/{a}.matcho", s.name);
                let m = &c.models.0[&model];
                let body = match s.view {
                    Some(v) => v(s, m, a, &actions),
                    None => page_view(&s.name, &path, m, a, &actions),
                };
                j.create(&rel, &body)?;
                files.push(rel);
            }
        }
        Ok(files)
    }
}

/// A field from "name:type[:option...]".
#[derive(Default)]
pub struct FieldSpec {
    name: String,
    kind: String,
    length: i64,
    max_length: i64,
    range: Option<(i64, i64)>,
    values: Vec<String>,
    model: String,
    flags: Vec<&'static str>,
}

const FLAGS: [&str; 6] = [
    "required", "unique", "secret", "readonly", "index", "public",
];

pub fn parse_field(spec: &str) -> Result<FieldSpec, String> {
    let parts: Vec<&str> = spec.split(':').collect();
    if parts.len() < 2 {
        return Err(tf("field %q: name:type expected", &[&spec]));
    }
    let mut f = FieldSpec {
        name: parts[0].to_string(),
        kind: parts[1].to_string(),
        ..Default::default()
    };
    for o in &parts[2..] {
        if let Some(flag) = FLAGS.iter().find(|x| *x == o) {
            f.flags.push(flag);
        } else if f.kind == "int" && o.contains("..") {
            let (lo, hi) = o.split_once("..").unwrap_or_default();
            match (lo.parse(), hi.parse()) {
                (Ok(a), Ok(b)) => f.range = Some((a, b)),
                _ => return Err(tf("field %q: bounds min..max expected", &[&spec])),
            }
        } else if f.kind == "enum" {
            f.values = o.split('|').map(str::to_string).collect();
        } else if f.kind == "ref" {
            f.model = o.to_string();
        } else {
            let n: i64 = o
                .parse()
                .map_err(|_| tf("field %q: unknown option %q", &[&spec, o]))?;
            if f.kind == "text" {
                f.max_length = n;
            } else {
                f.length = n;
            }
        }
    }
    Ok(f)
}

pub fn model_toml(name: &str, fields: &[FieldSpec]) -> String {
    let mut b = format!(
        "# Model {name}: declared once, read by every core.\nmodel      = {}\ntable      = {}\nkey        = \"uuid\"\ntimestamps = true\n",
        q(name),
        q(&format!("{name}s"))
    );
    for f in fields {
        b += &format!(
            "\n[[field]]\nname = {}\ntype = {}\n",
            q(&f.name),
            q(&f.kind)
        );
        if f.length != 0 {
            b += &format!("length = {}\n", f.length);
        }
        if f.max_length != 0 {
            b += &format!("max_length = {}\n", f.max_length);
        }
        if let Some((lo, hi)) = f.range {
            b += &format!("min = {lo}\nmax = {hi}\n");
        }
        if !f.values.is_empty() {
            let v: Vec<String> = f.values.iter().map(|x| q(x)).collect();
            b += &format!("values = [{}]\n", v.join(", "));
        }
        if !f.model.is_empty() {
            b += &format!("model = {}\n", q(&f.model));
        }
        for o in FLAGS {
            if f.flags.contains(&o) {
                b += &format!("{o} = true\n");
            }
        }
    }
    b
}

impl FieldSpec {
    fn of(f: &model::Field) -> FieldSpec {
        let flags = [
            f.required, f.unique, f.secret, f.readonly, f.index, f.public,
        ];
        FieldSpec {
            name: f.name.clone(),
            kind: f.kind.clone(),
            length: f.length,
            max_length: f.max_length,
            range: f.min.zip(f.max),
            values: f.values.clone(),
            model: f.model.clone(),
            flags: FLAGS
                .iter()
                .zip(flags)
                .filter(|(_, on)| *on)
                .map(|(n, _)| *n)
                .collect(),
        }
    }
}

/// Adds columns to contract/account.toml and writes their stratum. Nothing
/// is written if a field is refused.
pub fn account(root: &Path, specs: &[String], now: &str) -> Result<Vec<String>, String> {
    let current = model::load_account(root).map_err(|e| e.to_string())?;
    let added = specs
        .iter()
        .map(|s| parse_field(s))
        .collect::<Result<Vec<_>, _>>()?;
    let mut all: Vec<FieldSpec> = current.iter().map(FieldSpec::of).collect();
    all.extend(added);
    let full = model_toml("account", &all);
    let mut body =
        "# Columns added to the account; public = true lets a relation show them.\n".to_string();
    if let Some(at) = full.find("\n[[field]]") {
        body += &full[at..];
    }
    let parsed = model::parse_account(body.as_bytes()).map_err(|e| e.to_string())?;
    let sid = format!("{now}_account_columns");
    let files = vec![
        "contract/account.toml".to_string(),
        format!("data/strata/{sid}/strata.toml"),
    ];
    let stratum = model::account_stratum_toml(&parsed[current.len()..], &sid);
    Journal::run(root, |j| {
        if current.is_empty() {
            j.create(&files[0], &body)?;
        } else {
            j.rewrite(&files[0], &body)?;
        }
        j.create(&files[1], &stratum)?;
        Ok(files.clone())
    })
}

/// Writes contract/models/<name>.toml and its first stratum. `now` is a UTC
/// timestamp "YYYYMMDD_HHMMSS". Nothing is written if the model is refused.
pub fn model(root: &Path, name: &str, specs: &[String], now: &str) -> Result<Vec<String>, String> {
    let fields = specs
        .iter()
        .map(|s| parse_field(s))
        .collect::<Result<Vec<_>, _>>()?;
    let body = model_toml(name, &fields);
    let m = model::parse(body.as_bytes()).map_err(|e| e.to_string())?;
    let mut set = Set::load(root).map_err(|e| e.to_string())?;
    if set.0.contains_key(name) {
        return Err(tf("model %s exists already", &[&name]));
    }
    let table = m.table.clone();
    set.0.insert(name.to_string(), m);
    set.check().map_err(|e| e.to_string())?;
    let sid = format!("{now}_create_{table}");
    let files = vec![
        format!("contract/models/{name}.toml"),
        format!("data/strata/{sid}/strata.toml"),
    ];
    Journal::run(root, |j| {
        j.create(&files[0], &body)?;
        j.create(&files[1], &set.stratum_toml(name, &sid))?;
        let mut files = files.clone();
        if crate::typed::is_rust_project(root) {
            let rel = format!("app/models/{name}.rs");
            let digest = crate::typed::digest(root, name)?;
            let src = crate::typed::source(&set, name, &digest).unwrap_or_default();
            j.create(&rel, &src)?;
            files.push(rel);
            let mod_rel = "app/models/mod.rs";
            if root.join(mod_rel).exists() {
                let current = j.read(mod_rel)?;
                j.rewrite(mod_rel, &crate::typed::mod_source(Some(&current), name))?;
            } else {
                j.create(mod_rel, &crate::typed::mod_source(None, name))?;
            }
            files.push(mod_rel.to_string());
        }
        Ok(files)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conformance() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/cut")
    }

    fn temp() -> PathBuf {
        let mut b = [0u8; 8];
        crate::gateway::support::random(&mut b);
        let d = std::env::temp_dir().join(format!("seha-cut-{}", u64::from_le_bytes(b)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn model_matches_the_conformance_case() {
        let raw = std::fs::read(conformance().join("case.json")).unwrap();
        let Value::Object(case) = crate::json::decode(&raw).unwrap() else {
            panic!("case.json")
        };
        let specs: Vec<String> = case["fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect();
        let name = case["model"].as_str().unwrap();
        let root = temp();
        let files = model(&root, name, &specs, "20261217_010203").unwrap();
        let want =
            |f: &str| std::fs::read_to_string(conformance().join("expected").join(f)).unwrap();
        assert_eq!(
            std::fs::read_to_string(root.join(&files[0])).unwrap(),
            want("article.toml")
        );
        assert_eq!(
            std::fs::read_to_string(root.join(&files[1])).unwrap(),
            want("strata.toml")
        );
        let again = model(&root, name, &specs, "20261217_010204").unwrap_err();
        assert!(again.contains("exists already"), "{again}");
        let bad = model(&root, "x", &["a:ref:nope".into()], "20261217_010205").unwrap_err();
        assert!(bad.contains("nope"), "{bad}");
        assert!(!root.join("contract/models/x.toml").exists());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn views_match_the_conformance_case() {
        let raw = std::fs::read(conformance().join("contract/models/post.toml")).unwrap();
        let m = model::parse(&raw).unwrap();
        let all: Vec<String> = ACTIONS.iter().map(|a| a.to_string()).collect();
        for a in ACTIONS {
            let want = std::fs::read_to_string(conformance().join(format!("expected/{a}.matcho")))
                .unwrap();
            assert_eq!(page_view("posts", "/posts", &m, a, &all), want, "{a}");
        }
    }

    #[test]
    fn wiring_and_route_ids() {
        let src = "//! Handlers.\n\nuse x;\n\npub fn register(k: &mut Kernel) {\n    k.handle(\"a.b\", a);\n}\n";
        let out = wire(
            src,
            "notes_create",
            "pub fn register(k: &mut Kernel) {\n",
            "    k.handle(\"notes.create\", notes_create::handle);\n",
        )
        .unwrap();
        assert_eq!(
            out,
            "//! Handlers.\n\nmod notes_create;\nuse x;\n\npub fn register(k: &mut Kernel) {\n    k.handle(\"notes.create\", notes_create::handle);\n    k.handle(\"a.b\", a);\n}\n"
        );
        let tmpl = "//! C.\n\nuse std::collections::BTreeMap;\n\npub fn all() -> BTreeMap<String, Controller> {\n    BTreeMap::new()\n}\n";
        let one = add_controller(tmpl, "posts").unwrap();
        assert_eq!(
            one,
            "//! C.\n\nmod posts;\nuse std::collections::BTreeMap;\n\npub fn all() -> BTreeMap<String, Controller> {\n    let mut all = BTreeMap::new();\n    all.insert(\"posts\".to_string(), posts::controller());\n    all\n}\n"
        );
        let two = add_controller(&one, "tags").unwrap();
        assert!(two.contains("posts::controller());\n    all.insert(\"tags\".to_string(), tags::controller());\n    all\n}\n"), "{two}");
        let custom = "use x;\npub fn all() -> BTreeMap<String, Controller> {\n    BTreeMap::from([(\"notes\".to_string(), Controller::default())])\n}\n";
        let three = add_controller(custom, "posts").unwrap();
        assert_eq!(
            three,
            "mod posts;\nuse x;\npub fn all() -> BTreeMap<String, Controller> {\n    let mut all: BTreeMap<String, Controller> = {\n        BTreeMap::from([(\"notes\".to_string(), Controller::default())])\n    };\n    all.insert(\"posts\".to_string(), posts::controller());\n    all\n}\n"
        );
        assert!(add_controller("fn other() {}\n", "posts").is_none());
        assert!(is_route_id("notes.create") && is_route_id("a.b_c.d"));
        assert!(!is_route_id("notes") && !is_route_id("Notes.x") && !is_route_id("a..b"));
    }
}
