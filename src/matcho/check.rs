//! Checks the names a view uses against the schemas of its routes.

use std::collections::BTreeMap;

use super::parse::{Node, TagPart, Template};
use super::{Error, Set, invalid};
use crate::json;
use crate::schema::Schema;
use crate::value::Value;

/// One route that renders a view: GET pages give their output schema, form
/// pages their input schema.
#[derive(Debug, Clone, Copy, Default)]
pub struct Use<'a> {
    pub output: Option<&'a Schema>,
    pub input: Option<&'a Schema>,
}

const RESERVED: [&str; 3] = ["user", "form", "loop"];

fn synth(types: &[&str], properties: BTreeMap<String, Schema>, items: Option<Schema>) -> Schema {
    Schema {
        types: types.iter().map(|t| t.to_string()).collect(),
        properties,
        required: Vec::new(),
        items: items.map(Box::new),
        min_items: None,
        max_items: None,
        min_length: None,
        max_length: None,
        pattern: None,
        format: String::new(),
        enumeration: None,
        minimum: None,
        maximum: None,
        secret: false,
        description: String::new(),
        raw: Value::Null,
    }
}

fn scalar(t: &str) -> Schema {
    synth(&[t], BTreeMap::new(), None)
}

fn object(props: Vec<(&str, Schema)>) -> Schema {
    synth(
        &["object"],
        props.into_iter().map(|(k, v)| (k.to_string(), v)).collect(),
        None,
    )
}

impl Set {
    /// Checks the names of a view against the schemas of the routes that use
    /// it: unknown fields, objects written as text and loops over non-arrays
    /// are refused.
    pub fn check(&self, view: &str, uses: &[Use]) -> Result<(), Error> {
        let t = match self.t.get(view) {
            Some(t) if t.kind == super::Kind::Page => t,
            _ => return Err(invalid("unknown view %q", &[&view])),
        };
        let mut root: BTreeMap<String, Schema> = BTreeMap::new();
        let mut raw: BTreeMap<String, String> = BTreeMap::new();
        let mut inputs: BTreeMap<String, Schema> = BTreeMap::new();
        let mut has_input = false;
        for u in uses {
            if let Some(input) = u.input {
                has_input = true;
                for k in input.properties.keys() {
                    inputs.insert(k.clone(), scalar("string"));
                }
            }
            let Some(output) = u.output else { continue };
            for (k, p) in &output.properties {
                if RESERVED.contains(&k.as_str()) {
                    return Err(invalid(
                        "view %s: the output field %q hides a reserved name",
                        &[&view, k],
                    ));
                }
                let b = json::encode(&p.raw);
                if raw.get(k).is_some_and(|prev| *prev != b) {
                    return Err(invalid(
                        "view %s: field %q has different schemas in the routes that use it",
                        &[&view, k],
                    ));
                }
                raw.insert(k.clone(), b);
                root.insert(k.clone(), p.clone());
            }
        }
        root.insert(
            "user".to_string(),
            synth(
                &["object", "null"],
                [
                    ("id".to_string(), scalar("string")),
                    (
                        "scopes".to_string(),
                        synth(&["array"], BTreeMap::new(), Some(scalar("string"))),
                    ),
                ]
                .into(),
                None,
            ),
        );
        let mut bound = t.fields.clone();
        if !t.layout.is_empty() {
            bound.extend(
                self.template(&format!("layouts/{}", t.layout))
                    .fields
                    .clone(),
            );
        }
        for p in self.t.values() {
            if p.kind == super::Kind::Part {
                bound.extend(p.fields.clone());
            }
        }
        for f in &bound {
            inputs.entry(f.clone()).or_insert_with(|| scalar("string"));
        }
        if has_input || !bound.is_empty() {
            root.insert(
                "form".to_string(),
                object(vec![
                    ("values", synth(&["object"], inputs.clone(), None)),
                    ("errors", synth(&["object"], inputs.clone(), None)),
                    ("messages", synth(&["object"], inputs, None)),
                ]),
            );
        }
        let mut c = Checker {
            set: self,
            scopes: vec![root],
        };
        c.nodes(t, &t.body)?;
        for f in t.fills.values() {
            c.nodes(t, f)?;
        }
        if !t.layout.is_empty() {
            let l = self.template(&format!("layouts/{}", t.layout));
            c.nodes(l, &l.body)?;
        }
        Ok(())
    }
}

struct Checker<'a> {
    set: &'a Set,
    scopes: Vec<BTreeMap<String, Schema>>,
}

impl Checker<'_> {
    fn resolve(&self, t: &Template, path: &[String], line: usize) -> Result<&Schema, Error> {
        let Some(mut cur) = self.scopes.iter().rev().find_map(|s| s.get(&path[0])) else {
            return Err(invalid(
                "%s:%d: unknown name %q",
                &[&t.file(), &line, &path[0]],
            ));
        };
        for (i, seg) in path[1..].iter().enumerate() {
            if seg.parse::<i64>().is_ok() && cur.has("array") {
                if let Some(items) = &cur.items {
                    cur = items;
                    continue;
                }
            }
            let next = cur.properties.get(seg).filter(|_| cur.has("object"));
            let Some(next) = next else {
                return Err(invalid(
                    "%s:%d: %q has no field %q",
                    &[&t.file(), &line, &path[..i + 1].join("."), seg],
                ));
            };
            cur = next;
        }
        Ok(cur)
    }

    fn scalar(&self, t: &Template, path: &[String], line: usize) -> Result<(), Error> {
        let s = self.resolve(t, path, line)?;
        if s.has("object") || s.has("array") {
            return Err(invalid(
                "%s:%d: { %s } is an object or an array",
                &[&t.file(), &line, &path.join(".")],
            ));
        }
        Ok(())
    }

    fn nodes(&mut self, t: &Template, nodes: &[Node]) -> Result<(), Error> {
        for n in nodes {
            match n {
                Node::Value { path, line } => self.scalar(t, path, *line)?,
                Node::Tag(x) => {
                    for p in &x.parts {
                        if let TagPart::Attr(a) = p {
                            for pc in &a.pieces {
                                if let Some(path) = &pc.path {
                                    self.scalar(t, path, a.line)?;
                                }
                            }
                        }
                    }
                }
                Node::If(x) => {
                    for b in &x.branches {
                        self.resolve(t, &b.cond.path, b.cond.line)?;
                        self.nodes(t, &b.body)?;
                    }
                    self.nodes(t, &x.els)?;
                }
                Node::Each(x) => {
                    let s = self.resolve(t, &x.path, x.line)?;
                    let items = match &s.items {
                        Some(items) if s.has("array") => (**items).clone(),
                        _ => {
                            return Err(invalid(
                                "%s:%d: <each> on %s, which is not an array",
                                &[&t.file(), &x.line, &x.path.join(".")],
                            ));
                        }
                    };
                    if x.name == "loop" || self.scopes.iter().any(|sc| sc.contains_key(&x.name)) {
                        return Err(invalid(
                            "%s:%d: loop name %q hides a visible name",
                            &[&t.file(), &x.line, &x.name],
                        ));
                    }
                    let mut scope = BTreeMap::new();
                    scope.insert(x.name.clone(), items);
                    scope.insert(
                        "loop".to_string(),
                        object(vec![
                            ("number", scalar("integer")),
                            ("first", scalar("boolean")),
                            ("last", scalar("boolean")),
                        ]),
                    );
                    self.scopes.push(scope);
                    let r = self.nodes(t, &x.body);
                    self.scopes.pop();
                    r?;
                    self.nodes(t, &x.empty)?;
                }
                Node::Zone { def, .. } => self.nodes(t, def)?,
                Node::Part { name, .. } => {
                    let set = self.set;
                    let p = set.template(&super::parse::part_key(name));
                    self.nodes(p, &p.body)?;
                }
                Node::Text(_) => {}
            }
        }
        Ok(())
    }
}
