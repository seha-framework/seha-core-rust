//! Typed code generated from contract/models/: app/models/<model>.rs.

use std::path::Path;

use sha2::{Digest, Sha256};

use crate::model::Set;
use crate::value::Value;

/// snake_case to the exported name: author_id -> AuthorID.
pub fn type_name(s: &str) -> String {
    s.split('_')
        .map(|p| match p {
            "id" | "url" | "uuid" | "ip" => p.to_uppercase(),
            _ => {
                let mut c = p.chars();
                c.next()
                    .map(|f| f.to_uppercase().collect::<String>() + c.as_str())
                    .unwrap_or_default()
            }
        })
        .collect()
}

/// SHA-256 of the model file.
pub fn digest(root: &Path, name: &str) -> Result<String, String> {
    let raw = std::fs::read(root.join("contract/models").join(format!("{name}.toml")))
        .map_err(|e| format!("contract/models/{name}.toml: {e}"))?;
    Ok(crate::auth::codec::hex(&Sha256::digest(&raw)))
}

/// A column of the typed code.
#[derive(Debug, Clone, PartialEq)]
pub struct FieldShape {
    pub name: String,
    /// string, int, bool or time
    pub kind: &'static str,
    pub optional: bool,
    /// secret: never serialised
    pub hidden: bool,
}

/// A relation, absent until loaded; fields only for the account view.
#[derive(Debug, Clone, PartialEq)]
pub struct RelShape {
    pub name: String,
    pub type_name: String,
    pub many: bool,
    pub fields: Vec<FieldShape>,
}

/// A seam parameter; list for the "in" operator.
#[derive(Debug, Clone, PartialEq)]
pub struct ParamShape {
    pub name: String,
    pub kind: &'static str,
    pub list: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct SeamShape {
    pub name: String,
    pub params: Vec<ParamShape>,
}

/// What the typed code of a model holds, the same in every core: the key,
/// the declared fields, then the timestamps; relations and seams sorted.
#[derive(Debug, Clone, PartialEq)]
pub struct Shape {
    pub type_name: String,
    pub table: String,
    pub fields: Vec<FieldShape>,
    pub relations: Vec<RelShape>,
    pub seams: Vec<SeamShape>,
}

fn fields_value(fields: &[FieldShape]) -> Value {
    Value::Array(
        fields
            .iter()
            .map(|f| {
                Value::object([
                    ("name", Value::from(f.name.as_str())),
                    ("kind", Value::from(f.kind)),
                    ("optional", Value::Bool(f.optional)),
                    ("hidden", Value::Bool(f.hidden)),
                ])
            })
            .collect(),
    )
}

fn kind(set: &Set, f: &crate::model::Field) -> &'static str {
    match f.kind.as_str() {
        "int" => "int",
        "bool" => "bool",
        "timestamp" => "time",
        "ref" if set.0.get(&f.model).is_some_and(|r| r.key == "serial") => "int",
        _ => "string",
    }
}

impl Shape {
    pub fn to_value(&self) -> Value {
        let rels = self
            .relations
            .iter()
            .map(|r| {
                Value::object([
                    ("name", Value::from(r.name.as_str())),
                    ("type", Value::from(r.type_name.as_str())),
                    ("many", Value::Bool(r.many)),
                    ("fields", fields_value(&r.fields)),
                ])
            })
            .collect();
        let seams = self
            .seams
            .iter()
            .map(|s| {
                let params = s
                    .params
                    .iter()
                    .map(|p| {
                        Value::object([
                            ("name", Value::from(p.name.as_str())),
                            ("kind", Value::from(p.kind)),
                            ("list", Value::Bool(p.list)),
                        ])
                    })
                    .collect();
                Value::object([
                    ("name", Value::from(s.name.as_str())),
                    ("params", Value::Array(params)),
                ])
            })
            .collect();
        Value::object([
            ("type", Value::from(self.type_name.as_str())),
            ("table", Value::from(self.table.as_str())),
            ("fields", fields_value(&self.fields)),
            ("relations", Value::Array(rels)),
            ("seams", Value::Array(seams)),
        ])
    }
}

pub fn shape(set: &Set, name: &str) -> Option<Shape> {
    let m = set.0.get(name)?;
    let field = |name: &str, kind, optional, hidden| FieldShape {
        name: name.to_string(),
        kind,
        optional,
        hidden,
    };
    let key = if m.key == "serial" { "int" } else { "string" };
    let mut fields = vec![field("id", key, false, false)];
    for f in &m.fields {
        fields.push(field(
            &f.name,
            kind(set, f),
            !f.required && f.default.is_none(),
            f.secret,
        ));
    }
    if m.timestamps {
        fields.push(field("created_at", "time", false, false));
        fields.push(field("updated_at", "time", false, false));
    }
    let ty = type_name(name);
    let bel = crate::vein::belongs(m);
    let mut names: Vec<String> = bel.keys().cloned().collect();
    names.extend(m.has.iter().map(|h| h.name.clone()));
    names.sort();
    let mut relations = Vec::new();
    for n in names {
        let rel = |t: String, many, fields| RelShape {
            name: n.clone(),
            type_name: t,
            many,
            fields,
        };
        match bel.get(&n) {
            None => {
                let h = crate::vein::has_named(m, &n)?;
                relations.push(rel(type_name(&h.model), true, Vec::new()));
            }
            Some(f) if f.model == "account" => {
                let Some(v) = crate::vein::account_view(m) else {
                    continue;
                };
                let mut rf = vec![field("id", "string", false, false)];
                for a in &v.fields {
                    rf.push(field(
                        &a.name,
                        kind(set, a),
                        !a.required && a.default.is_none(),
                        false,
                    ));
                }
                relations.push(rel(format!("{ty}{}", type_name(&n)), false, rf));
            }
            Some(f) => {
                if set.0.get(&f.model).is_some_and(|t| t.unit == m.unit) {
                    relations.push(rel(type_name(&f.model), false, Vec::new()));
                }
            }
        }
    }
    let mut seam_names: Vec<String> = m.seams.iter().map(|s| s.name.clone()).collect();
    seam_names.sort();
    let mut seams = Vec::new();
    for s in seam_names {
        let Ok(params) = crate::vein::seam_params(set, m, std::slice::from_ref(&s)) else {
            continue;
        };
        let params = params
            .into_iter()
            .map(|(p, c)| {
                let k = match crate::vein::column(m, &c.field).flatten() {
                    _ if c.op == "null" => "bool",
                    Some(f) => kind(set, f),
                    None if c.field == "id" && m.key == "serial" => "int",
                    None if c.field == "id" => "string",
                    None => "time",
                };
                ParamShape {
                    name: p,
                    kind: k,
                    list: c.op == "in",
                }
            })
            .collect();
        seams.push(SeamShape { name: s, params });
    }
    Some(Shape {
        type_name: ty,
        table: m.table.clone(),
        fields,
        relations,
        seams,
    })
}

/// Whether the type and every type it holds may derive Debug: none holds a secret.
fn debuggable(set: &Set, name: &str, seen: &mut Vec<String>) -> bool {
    if seen.iter().any(|s| s == name) {
        return true;
    }
    seen.push(name.to_string());
    let Some(m) = set.0.get(name) else {
        return true;
    };
    if m.fields.iter().any(|f| f.secret) {
        return false;
    }
    let mut targets: Vec<String> = crate::vein::belongs(m)
        .values()
        .filter(|f| f.model != "account")
        .map(|f| f.model.clone())
        .collect();
    targets.extend(m.has.iter().map(|h| h.model.clone()));
    targets.iter().all(|t| debuggable(set, t, seen))
}

const KEYWORDS: [&str; 39] = [
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub",
    "ref", "return", "self", "static", "struct", "super", "trait", "true", "type", "unsafe", "use",
    "where", "while", "abstract", "gen",
];

fn arg(name: &str) -> String {
    if KEYWORDS.contains(&name) {
        format!("{name}_")
    } else {
        name.to_string()
    }
}

/// The Rust code of a model. Times are RFC 3339 text in UTC, as the core
/// reads and writes them.
pub fn source(set: &Set, name: &str, digest: &str) -> Option<String> {
    let sh = shape(set, name)?;
    let hidden: Vec<String> = sh
        .fields
        .iter()
        .filter(|f| f.hidden)
        .map(|f| format!("{:?}", f.name))
        .collect();
    let mut b = format!(
        "// Code generated by lode from contract/models/{name}.toml. DO NOT EDIT.\n// digest: {digest}\n\n//! Row of table {t}.\n\n/// The table of {ty}.\npub const TABLE: &str = {t:?};\n/// Fields never serialised.\npub const HIDDEN: &[&str] = &[{h}];\n\n",
        t = sh.table,
        ty = sh.type_name,
        h = hidden.join(", ")
    );
    // A secret must not show up in debug output.
    if debuggable(set, name, &mut Vec::new()) {
        b += "#[derive(Debug, Clone, PartialEq)]\n";
    } else {
        b += "#[derive(Clone, PartialEq)]\n";
    }
    b += &format!("pub struct {} {{\n", sh.type_name);
    for f in &sh.fields {
        let t = match f.kind {
            "int" => "i64",
            "bool" => "bool",
            _ => "String",
        };
        let t = if f.optional {
            format!("Option<{t}>")
        } else {
            t.to_string()
        };
        b += &format!("    pub {}: {t},\n", f.name);
    }
    let module = |t: &str| {
        set.0
            .keys()
            .find(|n| type_name(n) == t)
            .cloned()
            .unwrap_or_default()
    };
    for r in &sh.relations {
        let t = if r.fields.is_empty() {
            format!("super::{}::{}", module(&r.type_name), r.type_name)
        } else {
            r.type_name.clone()
        };
        let t = match (r.many, r.fields.is_empty()) {
            (true, _) => format!("Vec<{t}>"),
            (false, true) => format!("Box<{t}>"),
            (false, false) => t,
        };
        b += &format!("    pub {}: Option<{t}>,\n", r.name);
    }
    b += "}\n";
    let rust = |k: &str| match k {
        "int" => "i64",
        "bool" => "bool",
        _ => "String",
    };
    for r in sh.relations.iter().filter(|r| !r.fields.is_empty()) {
        b += &format!(
            "\n/// The account as relation {} shows it.\n#[derive(Debug, Clone, PartialEq)]\npub struct {} {{\n",
            r.name, r.type_name
        );
        for f in &r.fields {
            let t = rust(f.kind);
            let t = if f.optional {
                format!("Option<{t}>")
            } else {
                t.to_string()
            };
            b += &format!("    pub {}: {t},\n", f.name);
        }
        b += "}\n";
    }
    for s in &sh.seams {
        let mut args = Vec::new();
        let mut vals = Vec::new();
        for p in &s.params {
            let t = rust(p.kind);
            let v = match p.kind {
                "int" => "seha_core::Value::Int",
                "bool" => "seha_core::Value::Bool",
                _ => "seha_core::Value::Str",
            };
            let a = arg(&p.name);
            if p.list {
                args.push(format!("{a}: Vec<{t}>"));
                vals.push(format!(
                    "({:?}.to_string(), seha_core::Value::Array({a}.into_iter().map({v}).collect()))",
                    p.name
                ));
            } else {
                args.push(format!("{a}: {t}"));
                vals.push(format!("({:?}.to_string(), {v}({a}))", p.name));
            }
        }
        b += &format!(
            "\n/// The arguments of seam {n}.\npub fn seam_{n}({}) -> std::collections::BTreeMap<String, seha_core::Value> {{\n    std::collections::BTreeMap::from([{}])\n}}\n",
            args.join(", "),
            vals.join(", "),
            n = s.name
        );
    }
    Some(b)
}

/// The digest line of a generated file, or "".
pub fn source_digest(src: &str) -> &str {
    src.lines()
        .take(3)
        .find_map(|l| l.strip_prefix("// digest: "))
        .unwrap_or("")
}

pub fn is_rust_project(root: &Path) -> bool {
    let Ok(Value::Object(doc)) = crate::toml::load(&root.join("seha.toml")) else {
        return false;
    };
    doc.get("project")
        .and_then(|p| p.get("lang"))
        .and_then(Value::as_str)
        == Some("rust")
}

/// The generated files missing or older than their model file.
pub fn stale(root: &Path, set: &Set) -> Vec<String> {
    set.0
        .keys()
        .filter_map(|name| {
            let rel = format!("app/models/{name}.rs");
            let fresh = match (std::fs::read_to_string(root.join(&rel)), digest(root, name)) {
                (Ok(src), Ok(d)) => source_digest(&src) == d,
                _ => false,
            };
            (!fresh).then_some(rel)
        })
        .collect()
}

const MOD_HEAD: &str =
    "//! Typed code generated from contract/models/ by lode.\n#![allow(dead_code)]\n\n";

/// app/models/mod.rs with `pub mod <name>;` added when missing.
pub fn mod_source(current: Option<&str>, name: &str) -> String {
    let mut s = current.unwrap_or(MOD_HEAD).to_string();
    let line = format!("pub mod {name};\n");
    if !s.lines().any(|l| l.trim() == line.trim()) {
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s += &line;
    }
    s
}

/// Rewrites app/models/<name>.rs from the current model file and lists it in
/// app/models/mod.rs.
pub fn write(root: &Path, set: &Set, name: &str) -> Result<String, String> {
    let src = source(set, name, &digest(root, name)?)
        .ok_or_else(|| crate::i18n::tf("unknown model %q", &[&name]))?;
    let dir = root.join("app/models");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let rel = format!("app/models/{name}.rs");
    std::fs::write(root.join(&rel), src).map_err(|e| e.to_string())?;
    let current = std::fs::read_to_string(dir.join("mod.rs")).ok();
    std::fs::write(dir.join("mod.rs"), mod_source(current.as_deref(), name))
        .map_err(|e| e.to_string())?;
    Ok(rel)
}
