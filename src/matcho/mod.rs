//! The SEHA view engine: .matcho files under app/views, rendered from data
//! the controller returns, with mandatory escaping.

mod check;
mod fields;
mod parse;
mod project;

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

use crate::i18n::tf;
use crate::value::Value;
use parse::{Cond, Kind, Lit, Node, TagPart, Template};

pub use check::Use;
pub use project::{ERROR_PAGE_CODES, load_project};

/// Bound on one view file.
pub const MAX_FILE_SIZE: u64 = 256 << 10;

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    /// Render was asked for a name that is not a page.
    UnknownView,
    Invalid(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::UnknownView => f.write_str("unknown view"),
            Error::Invalid(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for Error {}

fn invalid(format: &str, args: &[&dyn fmt::Display]) -> Error {
    Error::Invalid(tf(format, args))
}

/// The compiled views of a project.
#[derive(Debug)]
pub struct Set {
    t: BTreeMap<String, Template>,
}

fn walk_files(dir: &Path, rel: &str, files: &mut BTreeMap<String, Vec<u8>>) -> Result<(), Error> {
    let io = |e: std::io::Error| Error::Invalid(e.to_string());
    let mut entries: Vec<_> = std::fs::read_dir(dir)
        .map_err(io)?
        .collect::<Result<_, _>>()
        .map_err(io)?;
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        let name = e.file_name().to_string_lossy().into_owned();
        let rel = if rel.is_empty() {
            name
        } else {
            format!("{rel}/{name}")
        };
        let ft = e.file_type().map_err(io)?;
        if ft.is_symlink() {
            return Err(invalid("%s: symbolic links are not allowed", &[&rel]));
        }
        if ft.is_dir() {
            walk_files(&e.path(), &rel, files)?;
            continue;
        }
        let Some(view) = rel.strip_suffix(".matcho") else {
            continue;
        };
        if e.metadata().map_err(io)?.len() > MAX_FILE_SIZE {
            return Err(invalid("%s: file larger than 256 KiB", &[&rel]));
        }
        files.insert(view.to_string(), std::fs::read(e.path()).map_err(io)?);
    }
    Ok(())
}

use crate::json::format_float;

fn scalar_text(v: &Value) -> Option<String> {
    match v {
        Value::Null => Some(String::new()),
        Value::Str(s) => Some(s.clone()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Int(n) => Some(n.to_string()),
        Value::Float(f) => Some(format_float(*f)),
        Value::Array(_) | Value::Object(_) => None,
    }
}

fn to_float(v: &Value) -> Option<f64> {
    match v {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        _ => None,
    }
}

fn truthy(v: Option<&Value>) -> bool {
    match v {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Str(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(o)) => !o.is_empty(),
        Some(x) => to_float(x).is_none_or(|f| f != 0.0),
    }
}

fn escape(out: &mut String, s: &str) {
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
}

fn safe_url(u: &str) -> bool {
    if u.starts_with('/') {
        return !u.starts_with("//") && !u.starts_with("/\\");
    }
    let l = u.to_lowercase();
    l.starts_with("http:") || l.starts_with("https:") || l.starts_with("mailto:")
}

fn walk<'a>(
    nodes: &'a [Node],
    f: &mut dyn FnMut(&'a Node) -> Result<(), Error>,
) -> Result<(), Error> {
    for n in nodes {
        f(n)?;
        match n {
            Node::If(x) => {
                for b in &x.branches {
                    walk(&b.body, f)?;
                }
                walk(&x.els, f)?;
            }
            Node::Each(x) => {
                walk(&x.body, f)?;
                walk(&x.empty, f)?;
            }
            Node::Zone { def, .. } => walk(def, f)?,
            _ => {}
        }
    }
    Ok(())
}

impl Set {
    /// Compiles every .matcho file under dir (app/views).
    pub fn load(dir: &Path) -> Result<Set, Error> {
        Set::load_models(dir, None)
    }

    /// Compiles every .matcho file under dir, with the models that bound
    /// forms refer to.
    pub fn load_models(dir: &Path, models: Option<&crate::model::Set>) -> Result<Set, Error> {
        let meta = std::fs::symlink_metadata(dir).map_err(|e| Error::Invalid(e.to_string()))?;
        if meta.file_type().is_symlink() {
            return Err(invalid("%s: symbolic links are not allowed", &[&"."]));
        }
        let mut raw = BTreeMap::new();
        walk_files(dir, "", &mut raw)?;
        let mut files = BTreeMap::new();
        for (name, bytes) in raw {
            match String::from_utf8(bytes) {
                Ok(s) => {
                    files.insert(name, s);
                }
                Err(_) => {
                    return Err(invalid(
                        "%s: not valid UTF-8 or starts with a BOM",
                        &[&format!("{name}.matcho")],
                    ));
                }
            }
        }
        Set::compile_models(&files, models)
    }

    /// Builds a set from view sources keyed by name (without .matcho).
    pub fn compile(files: &BTreeMap<String, String>) -> Result<Set, Error> {
        Set::compile_models(files, None)
    }

    /// Builds a set from view sources keyed by name, with the models that
    /// bound forms (<form model="...">) refer to.
    pub fn compile_models(
        files: &BTreeMap<String, String>,
        models: Option<&crate::model::Set>,
    ) -> Result<Set, Error> {
        let mut s = Set { t: BTreeMap::new() };
        for (name, src) in files {
            let file = format!("{name}.matcho");
            if !parse::VIEW_NAME.is_match(name) {
                return Err(invalid("%s: invalid view name", &[&file]));
            }
            if src.starts_with('\u{feff}') {
                return Err(invalid(
                    "%s: not valid UTF-8 or starts with a BOM",
                    &[&file],
                ));
            }
            let src = src.replace("\r\n", "\n").replace('\r', "\n");
            let (src, fields) = fields::expand(name, &src, models)?;
            let mut t = parse::parse(name, &src)?;
            t.fields = fields;
            s.t.insert(name.clone(), t);
        }
        for t in s.t.values() {
            if !t.layout.is_empty() && !s.t.contains_key(&format!("layouts/{}", t.layout)) {
                return Err(invalid(
                    "%s:%d: unknown layout %q",
                    &[&t.file(), &t.use_line, &t.layout],
                ));
            }
            s.part_refs(t, &t.body)?;
            for f in t.fills.values() {
                s.part_refs(t, f)?;
            }
        }
        for name in s.t.keys() {
            if name.starts_with("parts/") || parse::is_fragment(name) {
                s.cycle(name, &mut Vec::new())?;
            }
        }
        Ok(s)
    }

    /// Whether a page of that name exists.
    pub fn has(&self, view: &str) -> bool {
        self.t.get(view).is_some_and(|t| t.kind == Kind::Page)
    }

    fn part_refs(&self, t: &Template, nodes: &[Node]) -> Result<(), Error> {
        walk(nodes, &mut |n| {
            if let Node::Part { name, line } = n {
                if !self.t.contains_key(&parse::part_key(name)) {
                    return Err(invalid("%s:%d: unknown part %q", &[&t.file(), line, name]));
                }
            }
            Ok(())
        })
    }

    fn cycle(&self, name: &str, seen: &mut Vec<String>) -> Result<(), Error> {
        if seen.iter().any(|s| s == name) {
            return Err(invalid(
                "%s: part includes itself",
                &[&format!("{name}.matcho")],
            ));
        }
        seen.push(name.to_string());
        let r = walk(&self.t[name].body, &mut |n| match n {
            Node::Part { name, .. } => self.cycle(&parse::part_key(name), seen),
            _ => Ok(()),
        });
        seen.pop();
        r
    }

    fn template(&self, name: &str) -> &Template {
        &self.t[name]
    }

    /// Renders a page. data holds the top-level names; csrf is the token
    /// written into each post form.
    pub fn render(
        &self,
        view: &str,
        data: &BTreeMap<String, Value>,
        csrf: &str,
    ) -> Result<String, Error> {
        let t = match self.t.get(view) {
            Some(t) if t.kind == Kind::Page => t,
            _ => return Err(Error::UnknownView),
        };
        let mut r = Renderer {
            set: self,
            csrf,
            root: data,
            locals: Vec::new(),
            main: String::new(),
            fills: BTreeMap::new(),
        };
        let mut out = String::new();
        if t.layout.is_empty() {
            r.nodes(t, &t.body, &mut out)?;
            return Ok(out);
        }
        let mut main = String::new();
        r.nodes(t, &t.body, &mut main)?;
        let mut fills = BTreeMap::new();
        for (name, body) in &t.fills {
            let mut b = String::new();
            r.nodes(t, body, &mut b)?;
            fills.insert(name.clone(), b);
        }
        r.main = main;
        r.fills = fills;
        let l = self.template(&format!("layouts/{}", t.layout));
        r.nodes(l, &l.body, &mut out)?;
        Ok(out)
    }

    /// Whether a page, its layout or its parts hold a post form, which
    /// needs a CSRF token.
    pub fn forms(&self, view: &str) -> bool {
        let Some(t) = self.t.get(view) else {
            return false;
        };
        fn visit(s: &Set, nodes: &[Node], found: &mut bool) {
            let _ = walk(nodes, &mut |n| {
                match n {
                    Node::Tag(x) => *found = *found || x.csrf,
                    Node::Part { name, .. } => {
                        visit(s, &s.template(&parse::part_key(name)).body, found)
                    }
                    _ => {}
                }
                Ok(())
            });
        }
        let mut found = false;
        visit(self, &t.body, &mut found);
        for f in t.fills.values() {
            visit(self, f, &mut found);
        }
        if !t.layout.is_empty() {
            visit(
                self,
                &self.template(&format!("layouts/{}", t.layout)).body,
                &mut found,
            );
        }
        found
    }
}

struct Renderer<'a> {
    set: &'a Set,
    csrf: &'a str,
    root: &'a BTreeMap<String, Value>,
    locals: Vec<(String, Value)>,
    main: String,
    fills: BTreeMap<String, String>,
}

impl Renderer<'_> {
    fn lookup(&self, path: &[String]) -> Option<&Value> {
        let mut cur = match self.locals.iter().rev().find(|(n, _)| *n == path[0]) {
            Some((_, v)) => v,
            None => self.root.get(&path[0])?,
        };
        for seg in &path[1..] {
            cur = match cur {
                Value::Object(o) => o.get(seg)?,
                Value::Array(a) => a.get(seg.parse::<usize>().ok()?)?,
                _ => return None,
            };
        }
        Some(cur)
    }

    fn scalar(&self, t: &Template, path: &[String], line: usize) -> Result<String, Error> {
        let Some(v) = self.lookup(path) else {
            return Ok(String::new());
        };
        scalar_text(v).ok_or_else(|| {
            invalid(
                "%s:%d: { %s } is an object or an array",
                &[&t.file(), &line, &path.join(".")],
            )
        })
    }

    fn test(&self, c: &Cond) -> bool {
        let v = self.lookup(&c.path);
        if c.op.is_empty() {
            return truthy(v) != c.not;
        }
        let eq = match &c.lit {
            Lit::Null => matches!(v, None | Some(Value::Null)),
            Lit::Str(l) => matches!(v, Some(Value::Str(s)) if s == l),
            Lit::Bool(l) => matches!(v, Some(Value::Bool(b)) if b == l),
            Lit::Int(l) => v.and_then(to_float).is_some_and(|f| f == *l as f64),
        };
        eq == (c.op == "==")
    }

    fn nodes(&mut self, t: &Template, nodes: &[Node], w: &mut String) -> Result<(), Error> {
        for n in nodes {
            match n {
                Node::Text(s) => w.push_str(s),
                Node::Value { path, line } => {
                    let s = self.scalar(t, path, *line)?;
                    escape(w, &s);
                }
                Node::Tag(x) => {
                    for p in &x.parts {
                        match p {
                            TagPart::Lit(s) => w.push_str(s),
                            TagPart::Attr(a) => {
                                let mut v = String::new();
                                for pc in &a.pieces {
                                    match &pc.path {
                                        None => v.push_str(&pc.lit),
                                        Some(path) => v.push_str(&self.scalar(t, path, a.line)?),
                                    }
                                }
                                if a.url && !safe_url(&v) {
                                    v = "about:invalid".to_string();
                                }
                                escape(w, &v);
                            }
                        }
                    }
                    if x.csrf {
                        w.push_str(r#"<input type="hidden" name="_csrf" value=""#);
                        escape(w, self.csrf);
                        w.push_str(r#"">"#);
                    }
                }
                Node::If(x) => match x.branches.iter().find(|b| self.test(&b.cond)) {
                    Some(b) => self.nodes(t, &b.body, w)?,
                    None => self.nodes(t, &x.els, w)?,
                },
                Node::Each(x) => {
                    let items = match self.lookup(&x.path) {
                        None | Some(Value::Null) => Vec::new(),
                        Some(Value::Array(a)) => a.clone(),
                        Some(_) => {
                            return Err(invalid(
                                "%s:%d: <each> on %s, which is not an array",
                                &[&t.file(), &x.line, &x.path.join(".")],
                            ));
                        }
                    };
                    if items.is_empty() {
                        self.nodes(t, &x.empty, w)?;
                        continue;
                    }
                    let last = items.len() - 1;
                    for (i, it) in items.into_iter().enumerate() {
                        let mut lp = BTreeMap::new();
                        lp.insert("number".to_string(), Value::Int(i as i64 + 1));
                        lp.insert("first".to_string(), Value::Bool(i == 0));
                        lp.insert("last".to_string(), Value::Bool(i == last));
                        self.locals.push(("loop".to_string(), Value::Object(lp)));
                        self.locals.push((x.name.clone(), it));
                        let r = self.nodes(t, &x.body, w);
                        self.locals.truncate(self.locals.len() - 2);
                        r?;
                    }
                }
                Node::Zone { name, def } => {
                    if name.is_empty() {
                        w.push_str(&self.main);
                    } else if let Some(f) = self.fills.get(name) {
                        w.push_str(f);
                    } else {
                        self.nodes(t, def, w)?;
                    }
                }
                Node::Part { name, .. } => {
                    let set = self.set;
                    let p = set.template(&parse::part_key(name));
                    self.nodes(p, &p.body, w)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers() {
        for (f, want) in [
            (1.5, "1.5"),
            (1e21, "1e+21"),
            (1e20, "100000000000000000000"),
            (1e-7, "1e-7"),
            (1.5e-10, "1.5e-10"),
            (0.000001, "0.000001"),
            (-0.0, "-0"),
            (1.0, "1"),
            (-2.5e300, "-2.5e+300"),
        ] {
            assert_eq!(format_float(f), want, "{f}");
        }
    }

    #[test]
    fn forms_and_has() {
        let mut files = BTreeMap::new();
        files.insert(
            "page".to_string(),
            "<use layout=\"main\">\n<p>x</p>\n".to_string(),
        );
        files.insert(
            "layouts/main".to_string(),
            "<main><zone></main>\n<part name=\"f\">\n".to_string(),
        );
        files.insert(
            "parts/f".to_string(),
            "<form method=\"post\" action=\"/x\"></form>\n".to_string(),
        );
        files.insert("other".to_string(), "<p>y</p>\n".to_string());
        let s = Set::compile(&files).unwrap();
        assert!(s.has("page") && !s.has("parts/f") && !s.has("nope"));
        assert!(s.forms("page"));
        assert!(!s.forms("other"));
        let html = s.render("page", &BTreeMap::new(), "a\"b").unwrap();
        assert_eq!(
            html,
            "<main><p>x</p>\n</main>\n<form method=\"post\" action=\"/x\"><input type=\"hidden\" name=\"_csrf\" value=\"a&quot;b\"></form>\n"
        );
        assert_eq!(
            s.render("layouts/main", &BTreeMap::new(), ""),
            Err(Error::UnknownView)
        );
    }
}
