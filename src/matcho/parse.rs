//! Reads one .matcho file into a tree of nodes.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::LazyLock;

use regex::Regex;

use super::Error;
use crate::i18n::tf;

const MAX_DEPTH: usize = 32;

fn re(s: &str) -> Regex {
    Regex::new(s).expect("static regex")
}

static IDENT: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z_][A-Za-z0-9_]*$"));
static SEG: LazyLock<Regex> = LazyLock::new(|| re(r"^([A-Za-z_][A-Za-z0-9_]*|[0-9]+)$"));
pub(super) static VIEW_NAME: LazyLock<Regex> =
    LazyLock::new(|| re(r"^[a-z0-9_-]+(/[a-z0-9_-]+)*$"));
static ZONE: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z][a-z0-9_-]*$"));
static INT: LazyLock<Regex> = LazyLock::new(|| re(r"^-?(0|[1-9][0-9]{0,15})$"));
static NAME_ATTR: LazyLock<Regex> = LazyLock::new(|| re(r#"^(layout|zone|name)="([^"]*)"$"#));

const URL_ATTRS: [&str; 6] = ["href", "src", "action", "formaction", "poster", "cite"];

const CONTROLS: [&str; 13] = [
    "if", "elif", "else", "each", "empty", "use", "fill", "zone", "part", "/if", "/each", "/fill",
    "/zone",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    Page,
    Layout,
    Part,
}

/// A literal or a value inside a quoted attribute.
#[derive(Debug)]
pub(super) struct Piece {
    pub lit: String,
    pub path: Option<Vec<String>>,
}

#[derive(Debug)]
pub(super) struct Attr {
    pub pieces: Vec<Piece>,
    pub url: bool,
    pub line: usize,
}

#[derive(Debug)]
pub(super) enum TagPart {
    Lit(String),
    Attr(Attr),
}

/// An HTML start tag with values in its attributes, or a post form.
#[derive(Debug, Default)]
pub(super) struct Tag {
    pub parts: Vec<TagPart>,
    pub csrf: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Lit {
    Null,
    Bool(bool),
    Str(String),
    Int(i64),
}

#[derive(Debug, Clone)]
pub(super) struct Cond {
    pub not: bool,
    pub path: Vec<String>,
    /// "", "==" or "!=".
    pub op: &'static str,
    pub lit: Lit,
    pub line: usize,
}

#[derive(Debug)]
pub(super) struct Branch {
    pub cond: Cond,
    pub body: Vec<Node>,
}

#[derive(Debug)]
pub(super) struct IfNode {
    pub branches: Vec<Branch>,
    pub els: Vec<Node>,
}

#[derive(Debug)]
pub(super) struct Each {
    pub name: String,
    pub path: Vec<String>,
    pub body: Vec<Node>,
    pub empty: Vec<Node>,
    pub line: usize,
}

#[derive(Debug)]
pub(super) enum Node {
    Text(String),
    Value {
        path: Vec<String>,
        line: usize,
    },
    Tag(Tag),
    If(IfNode),
    Each(Each),
    /// The page content when the name is empty, or a named zone.
    Zone {
        name: String,
        def: Vec<Node>,
    },
    Part {
        name: String,
        line: usize,
    },
}

#[derive(Debug)]
pub(super) struct Template {
    pub name: String,
    pub kind: Kind,
    pub layout: String,
    pub use_line: usize,
    pub body: Vec<Node>,
    pub fills: BTreeMap<String, Vec<Node>>,
    zones: usize,
    /// Fields bound by <field> tags; the check accepts them under form.
    pub fields: Vec<String>,
}

/// A per-resource part: the last segment of its name starts with "_".
pub(super) fn is_fragment(name: &str) -> bool {
    name.rsplit_once('/')
        .is_some_and(|(_, last)| last.starts_with('_'))
}

/// The template a <part name="..."> refers to.
pub(super) fn part_key(name: &str) -> String {
    if is_fragment(name) {
        name.to_string()
    } else {
        format!("parts/{name}")
    }
}

impl Template {
    pub fn file(&self) -> String {
        format!("{}.matcho", self.name)
    }
}

enum Tok {
    Text,
    Lit(&'static str),
    Value(Vec<String>),
    Tag(Tag),
    Ctl(Ctl),
}

struct Ctl {
    name: String,
    arg: String,
    each: (String, String),
    cond: Option<Cond>,
}

struct Token {
    start: usize,
    end: usize,
    tok: Tok,
}

struct Parser<'a> {
    name: &'a str,
    src: &'a str,
    toks: Vec<Token>,
    text_start: usize,
    /// Ranges removed from text by the line rules.
    del: Vec<(usize, usize)>,
    /// Spans of control tags, in order.
    ctl_spans: Vec<(usize, usize)>,
}

pub(super) fn parse_path(s: &str) -> Option<Vec<String>> {
    let parts: Vec<&str> = s.split('.').collect();
    if !IDENT.is_match(parts[0]) || !parts[1..].iter().all(|x| SEG.is_match(x)) {
        return None;
    }
    Some(parts.into_iter().map(str::to_string).collect())
}

fn find_byte(s: &[u8], from: usize, b: u8) -> Option<usize> {
    s[from..].iter().position(|&c| c == b)
}

fn is_letter(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

fn is_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\x0c')
}

/// Go's strings.EqualFold against "post".
fn is_post(s: &str) -> bool {
    let mut it = s.chars().map(|c| match c {
        'ſ' => 's',
        c => c.to_ascii_lowercase(),
    });
    it.by_ref().take(5).eq("post".chars())
}

pub(super) fn parse(name: &str, src: &str) -> Result<Template, Error> {
    let kind = if name.starts_with("layouts/") {
        Kind::Layout
    } else if name.starts_with("parts/") || is_fragment(name) {
        Kind::Part
    } else {
        Kind::Page
    };
    let mut p = Parser {
        name,
        src,
        toks: Vec::new(),
        text_start: 0,
        del: Vec::new(),
        ctl_spans: Vec::new(),
    };
    p.scan()?;
    p.line_rules();
    p.build(kind)
}

/// Whether s[i] == '<' starts a matcho tag name.
fn control_at(s: &[u8], i: usize) -> bool {
    let mut j = i + 1;
    if j < s.len() && s[j] == b'/' {
        j += 1;
    }
    while j < s.len() && s[j].is_ascii_lowercase() {
        j += 1;
    }
    let name = std::str::from_utf8(&s[i + 1..j]).unwrap_or("");
    CONTROLS.contains(&name)
        && j < s.len()
        && (s[j] == b' ' || s[j] == b'>')
        && !(name == "use" && !s[j..].starts_with(b" layout="))
}

fn parse_cond(s: &str) -> Option<Cond> {
    let mut c = Cond {
        not: false,
        path: Vec::new(),
        op: "",
        lit: Lit::Null,
        line: 0,
    };
    let mut s = s;
    if let Some(rest) = s.strip_prefix("not ") {
        c.not = true;
        s = rest.trim();
    }
    let mut left = s;
    for op in ["==", "!="] {
        if let Some((l, r)) = s.split_once(op) {
            if c.not {
                return None;
            }
            left = l.trim();
            c.op = op;
            c.lit = parse_literal(r.trim())?;
            break;
        }
    }
    c.path = parse_path(left)?;
    Some(c)
}

fn parse_literal(s: &str) -> Option<Lit> {
    match s {
        "true" => Some(Lit::Bool(true)),
        "false" => Some(Lit::Bool(false)),
        "null" => Some(Lit::Null),
        _ if s.len() >= 2
            && s.starts_with('"')
            && s.ends_with('"')
            && !s[1..s.len() - 1].contains(['"', '\\']) =>
        {
            Some(Lit::Str(s[1..s.len() - 1].to_string()))
        }
        _ if INT.is_match(s) => s.parse().ok().map(Lit::Int),
        _ => None,
    }
}

impl Parser<'_> {
    fn line(&self, off: usize) -> usize {
        self.src.as_bytes()[..off]
            .iter()
            .filter(|&&b| b == b'\n')
            .count()
            + 1
    }

    fn errf(&self, off: usize, format: &str, args: &[&dyn fmt::Display]) -> Error {
        let file = format!("{}.matcho", self.name);
        let line = self.line(off);
        let mut all: Vec<&dyn fmt::Display> = vec![&file, &line];
        all.extend_from_slice(args);
        Error::Invalid(tf(&format!("%s:%d: {format}"), &all))
    }

    fn flush(&mut self, end: usize) {
        if end > self.text_start {
            self.toks.push(Token {
                start: self.text_start,
                end,
                tok: Tok::Text,
            });
        }
    }

    fn scan(&mut self) -> Result<(), Error> {
        let src = self.src;
        let b = src.as_bytes();
        let n = b.len();
        let mut i = 0;
        while i < n {
            let c = b[i];
            if c == b'\\' && i + 1 < n && b[i + 1] == b'{' {
                self.flush(i);
                self.toks.push(Token {
                    start: i,
                    end: i + 2,
                    tok: Tok::Lit("{"),
                });
                i += 2;
                self.text_start = i;
            } else if c == b'{' {
                let j = find_byte(b, i, b'}');
                let nl = find_byte(b, i, b'\n');
                let Some(j) = j.filter(|j| nl.is_none_or(|nl| nl >= *j)) else {
                    return Err(self.errf(
                        i,
                        r#"unexpected "{" (write \{ for a literal brace)"#,
                        &[],
                    ));
                };
                let inner = src[i + 1..i + j].trim();
                let Some(path) = parse_path(inner) else {
                    return Err(self.errf(i, "invalid path %q", &[&inner]));
                };
                self.flush(i);
                self.toks.push(Token {
                    start: i,
                    end: i + j + 1,
                    tok: Tok::Value(path),
                });
                i += j + 1;
                self.text_start = i;
            } else if c == b'<' && b[i..].starts_with(b"<!--") {
                let Some(end) = src[i + 4..].find("-->") else {
                    return Err(self.errf(i, "unterminated HTML comment", &[]));
                };
                if let Some(k) = find_byte(&b[..i + 4 + end], i, b'{') {
                    return Err(self.errf(i + k, r#""{" is not allowed in an HTML comment"#, &[]));
                }
                i += 4 + end + 3;
            } else if c == b'<' && (b[i..].starts_with(b"<{") || b[i..].starts_with(b"</{")) {
                return Err(self.errf(i, "a value is not allowed in a tag or attribute name", &[]));
            } else if c == b'<' {
                let after = self.control(i)?;
                if after > 0 {
                    i = after;
                    self.text_start = i;
                    continue;
                }
                if i + 1 < n && (b[i + 1] == b'!' || b[i + 1] == b'/') {
                    let Some(end) = find_byte(b, i, b'>') else {
                        return Err(self.errf(i, "unterminated tag", &[]));
                    };
                    if let Some(k) = find_byte(&b[..i + end], i, b'{') {
                        return Err(self.errf(
                            i + k,
                            "a value is not allowed in a tag or attribute name",
                            &[],
                        ));
                    }
                    i += end + 1;
                    continue;
                }
                if i + 1 < n && is_letter(b[i + 1]) {
                    let (end, tag) = self.start_tag(i)?;
                    if let Some(tag) = tag {
                        self.flush(i);
                        self.toks.push(Token {
                            start: i,
                            end,
                            tok: Tok::Tag(tag),
                        });
                        self.text_start = end;
                    }
                    i = end;
                    continue;
                }
                i += 1;
            } else {
                i += 1;
            }
        }
        self.flush(n);
        Ok(())
    }

    /// Reads a matcho tag at i; returns the offset after it, or 0 when the
    /// text at i is not a matcho tag.
    fn control(&mut self, i: usize) -> Result<usize, Error> {
        let src = self.src;
        let b = src.as_bytes();
        let mut j = i + 1;
        if j < b.len() && b[j] == b'/' {
            j += 1;
        }
        while j < b.len() && b[j].is_ascii_lowercase() {
            j += 1;
        }
        let name = &src[i + 1..j];
        if !CONTROLS.contains(&name) || j >= b.len() || (b[j] != b' ' && b[j] != b'>') {
            return Ok(0);
        }
        if name == "use" && !src[j..].starts_with(" layout=") {
            return Ok(0);
        }
        let mut k = j;
        let mut quoted = false;
        while k < b.len() && (quoted || b[k] != b'>') {
            if b[k] == b'"' {
                quoted = !quoted;
            }
            if b[k] == b'\n' {
                return Err(self.errf(i, "tags may not span lines", &[]));
            }
            k += 1;
        }
        if k >= b.len() {
            return Err(self.errf(i, "unterminated tag", &[]));
        }
        let inner = src[j..k].trim();
        let mut ctl = Ctl {
            name: name.to_string(),
            arg: String::new(),
            each: (String::new(), String::new()),
            cond: None,
        };
        let bad = |p: &Self| p.errf(i, "invalid <%s> tag", &[&name]);
        match name {
            "if" | "elif" => {
                let Some(mut c) = parse_cond(inner) else {
                    return Err(self.errf(i, "invalid condition %q", &[&inner]));
                };
                c.line = self.line(i);
                ctl.cond = Some(c);
            }
            "each" => {
                let f: Vec<&str> = inner.split_whitespace().collect();
                if f.len() != 3
                    || f[1] != "in"
                    || !IDENT.is_match(f[0])
                    || parse_path(f[2]).is_none()
                {
                    return Err(bad(self));
                }
                ctl.each = (f[0].to_string(), f[2].to_string());
            }
            "use" | "fill" | "part" => {
                let want = match name {
                    "use" => "layout",
                    "fill" => "zone",
                    _ => "name",
                };
                let Some(m) = NAME_ATTR.captures(inner) else {
                    return Err(bad(self));
                };
                if &m[1] != want {
                    return Err(bad(self));
                }
                let ok = if name == "fill" {
                    ZONE.is_match(&m[2])
                } else {
                    VIEW_NAME.is_match(&m[2])
                };
                if !ok {
                    return Err(bad(self));
                }
                ctl.arg = m[2].to_string();
            }
            "zone" => {
                if !inner.is_empty() {
                    let Some(m) = NAME_ATTR.captures(inner) else {
                        return Err(bad(self));
                    };
                    if &m[1] != "name" || !ZONE.is_match(&m[2]) {
                        return Err(bad(self));
                    }
                    ctl.arg = m[2].to_string();
                }
            }
            _ => {
                if !inner.is_empty() {
                    return Err(bad(self));
                }
            }
        }
        self.flush(i);
        self.toks.push(Token {
            start: i,
            end: k + 1,
            tok: Tok::Ctl(ctl),
        });
        self.ctl_spans.push((i, k + 1));
        Ok(k + 1)
    }

    /// Reads an HTML start tag at i. Returns a tag only when it holds values
    /// or is a post form; otherwise the tag stays plain text.
    fn start_tag(&self, i: usize) -> Result<(usize, Option<Tag>), Error> {
        let src = self.src;
        let b = src.as_bytes();
        let n = b.len();
        let mut j = i + 1;
        while j < n && (b[j].is_ascii_alphanumeric() || b[j] == b'-' || b[j] == b':') {
            j += 1;
        }
        let name = src[i + 1..j].to_lowercase();
        if j < n && b[j] == b'{' {
            return Err(self.errf(j, "a value is not allowed in a tag or attribute name", &[]));
        }
        if name == "style" {
            return Err(self.errf(i, "<style> is not allowed, use a file in public/", &[]));
        }
        let mut tag = Tag::default();
        let mut dynamic = false;
        let mut lit_start = i;
        let mut self_closing = false;
        loop {
            while j < n && is_space(b[j]) {
                j += 1;
            }
            if j >= n {
                return Err(self.errf(i, "unterminated tag", &[]));
            }
            if b[j] == b'>' {
                j += 1;
                break;
            }
            if b[j..].starts_with(b"/>") {
                j += 2;
                self_closing = true;
                break;
            }
            let attr_start = j;
            while j < n
                && !is_space(b[j])
                && b[j] != b'='
                && b[j] != b'>'
                && !b[j..].starts_with(b"/>")
            {
                if b[j] == b'{' {
                    return Err(self.errf(
                        j,
                        "a value is not allowed in a tag or attribute name",
                        &[],
                    ));
                }
                if matches!(b[j], b'"' | b'\'' | b'<') {
                    return Err(self.errf(j, "malformed tag", &[]));
                }
                j += 1;
            }
            let an = src[attr_start..j].to_lowercase();
            if an.is_empty() {
                return Err(self.errf(j, "malformed tag", &[]));
            }
            if an.starts_with("on") {
                return Err(self.errf(attr_start, "on* attributes are not allowed (%s)", &[&an]));
            }
            while j < n && is_space(b[j]) {
                j += 1;
            }
            if j >= n || b[j] != b'=' {
                continue;
            }
            j += 1;
            while j < n && is_space(b[j]) {
                j += 1;
            }
            if j >= n {
                return Err(self.errf(i, "unterminated tag", &[]));
            }
            let raw;
            let q = b[j];
            if q == b'"' || q == b'\'' {
                let Some(end) = find_byte(b, j + 1, q) else {
                    return Err(self.errf(i, "unterminated tag", &[]));
                };
                let (vs, ve) = (j + 1, j + 1 + end);
                raw = &src[vs..ve];
                j = ve + 1;
                let pieces = self.attr_pieces(vs, raw)?;
                let has_value = pieces.iter().any(|p| p.path.is_some());
                if has_value {
                    if an == "style" {
                        return Err(self.errf(
                            vs,
                            "a value is not allowed in the style attribute",
                            &[],
                        ));
                    }
                    if name == "form" && (an == "action" || an == "method") {
                        return Err(self.errf(
                            vs,
                            "the form method and action must be written without values",
                            &[],
                        ));
                    }
                    dynamic = true;
                    tag.parts.push(TagPart::Lit(src[lit_start..vs].to_string()));
                    let url = URL_ATTRS.contains(&an.as_str()) && pieces[0].path.is_some();
                    tag.parts.push(TagPart::Attr(Attr {
                        pieces,
                        url,
                        line: self.line(vs),
                    }));
                    lit_start = ve;
                } else if pieces.len() == 1 && pieces[0].lit != raw {
                    // an escaped brace: keep the unescaped text
                    dynamic = true;
                    tag.parts.push(TagPart::Lit(src[lit_start..vs].to_string()));
                    tag.parts.push(TagPart::Lit(pieces[0].lit.clone()));
                    lit_start = ve;
                }
            } else {
                let vs = j;
                while j < n && !is_space(b[j]) && b[j] != b'>' {
                    j += 1;
                }
                raw = &src[vs..j];
                if raw.contains('{') {
                    return Err(self.errf(
                        vs,
                        "a value is not allowed in an unquoted attribute",
                        &[],
                    ));
                }
            }
            if name == "form" && an == "method" && is_post(raw) {
                tag.csrf = true;
            }
            if name == "form"
                && an == "action"
                && (!raw.starts_with('/') || raw.starts_with("//") || raw.starts_with("/\\"))
            {
                return Err(self.errf(i, "form action must be a local path starting with /", &[]));
            }
        }
        if name == "script" && !self_closing {
            let end = b[j..]
                .windows(8)
                .position(|w| w.eq_ignore_ascii_case(b"</script"));
            if end.is_none_or(|e| !src[j..j + e].trim().is_empty()) {
                return Err(self.errf(i, "inline <script> is not allowed, use <script src>", &[]));
            }
        }
        if !dynamic && !tag.csrf {
            return Ok((j, None));
        }
        tag.parts.push(TagPart::Lit(src[lit_start..j].to_string()));
        Ok((j, Some(tag)))
    }

    fn attr_pieces(&self, off: usize, raw: &str) -> Result<Vec<Piece>, Error> {
        let rb = raw.as_bytes();
        for k in 0..rb.len() {
            if rb[k] == b'<' && control_at(rb, k) {
                return Err(self.errf(
                    off + k,
                    "matcho tags are not allowed inside an HTML tag",
                    &[],
                ));
            }
        }
        let mut out = Vec::new();
        let mut lit = String::new();
        let mut k = 0;
        let mut from = 0;
        while k < rb.len() {
            if rb[k] == b'\\' && k + 1 < rb.len() && rb[k + 1] == b'{' {
                lit.push_str(&raw[from..k]);
                lit.push('{');
                k += 2;
                from = k;
            } else if rb[k] == b'{' {
                lit.push_str(&raw[from..k]);
                let Some(end) = find_byte(rb, k, b'}') else {
                    return Err(self.errf(
                        off + k,
                        r#"unexpected "{" (write \{ for a literal brace)"#,
                        &[],
                    ));
                };
                let inner = raw[k + 1..k + end].trim();
                let Some(path) = parse_path(inner) else {
                    return Err(self.errf(off + k, "invalid path %q", &[&inner]));
                };
                if !lit.is_empty() {
                    out.push(Piece {
                        lit: std::mem::take(&mut lit),
                        path: None,
                    });
                }
                out.push(Piece {
                    lit: String::new(),
                    path: Some(path),
                });
                k += end + 1;
                from = k;
            } else {
                k += 1;
            }
        }
        lit.push_str(&raw[from..]);
        if !lit.is_empty() || out.is_empty() {
            out.push(Piece { lit, path: None });
        }
        Ok(out)
    }

    /// Removes lines that hold only matcho tags, and the rest of the line
    /// around a <fill> block.
    fn line_rules(&mut self) {
        let src = self.src;
        let blank = |s: &str| s.trim_start_matches([' ', '\t']).is_empty();
        let mut ls = 0;
        let mut span = 0;
        loop {
            let le = src[ls..].find('\n').map_or(src.len(), |e| e + ls);
            let mut has = false;
            let mut only = true;
            let mut pos = ls;
            while span < self.ctl_spans.len() && self.ctl_spans[span].0 < le {
                let s = self.ctl_spans[span];
                if !blank(&src[pos..s.0]) {
                    only = false;
                }
                has = true;
                pos = s.1;
                span += 1;
            }
            if !blank(&src[pos..le]) {
                only = false;
            }
            if has && only {
                let end = if le < src.len() { le + 1 } else { le };
                self.del.push((ls, end));
            }
            if le >= src.len() {
                break;
            }
            ls = le + 1;
        }
        for t in &self.toks {
            let Tok::Ctl(c) = &t.tok else { continue };
            if c.name == "fill" {
                let b = src[..t.start].rfind('\n').map_or(0, |x| x + 1);
                if src[b..t.start].trim_matches([' ', '\t']).is_empty() {
                    self.del.push((b, t.start));
                }
            } else if c.name == "/fill" {
                let end = src[t.end..].find('\n').map_or(src.len(), |e| t.end + e + 1);
                if src[t.end..end].trim_matches([' ', '\t', '\n']).is_empty() {
                    self.del.push((t.end, end));
                }
            }
        }
    }

    fn text(&self, start: usize, end: usize) -> String {
        let mut out = String::new();
        let mut pos = start;
        while pos < end {
            let mut next = end;
            let mut skip = None;
            for &(a, b) in &self.del {
                if a <= pos && pos < b {
                    skip = Some(b);
                    break;
                }
                if a > pos && a < next {
                    next = a;
                }
            }
            if let Some(s) = skip {
                pos = s;
                continue;
            }
            out.push_str(&self.src[pos..next]);
            pos = next;
        }
        out
    }

    fn build(mut self, kind: Kind) -> Result<Template, Error> {
        let mut t = Template {
            name: self.name.to_string(),
            kind,
            layout: String::new(),
            use_line: 0,
            body: Vec::new(),
            fills: BTreeMap::new(),
            zones: 0,
            fields: Vec::new(),
        };
        let toks = std::mem::take(&mut self.toks);
        let mut stack: Vec<Frame> = vec![Frame::new(Open::Root, 0)];
        let mut seen_content = false;
        let mut filled: BTreeSet<String> = BTreeSet::new();
        for tk in toks {
            let ctl = match tk.tok {
                Tok::Text => {
                    let s = self.text(tk.start, tk.end);
                    if !s.trim().is_empty() {
                        seen_content = true;
                    }
                    if !s.is_empty() {
                        top(&mut stack).cur.push(Node::Text(s));
                    }
                    continue;
                }
                Tok::Lit(s) => {
                    seen_content = true;
                    top(&mut stack).cur.push(Node::Text(s.to_string()));
                    continue;
                }
                Tok::Value(path) => {
                    seen_content = true;
                    let line = self.line(tk.start);
                    top(&mut stack).cur.push(Node::Value { path, line });
                    continue;
                }
                Tok::Tag(tag) => {
                    seen_content = true;
                    top(&mut stack).cur.push(Node::Tag(tag));
                    continue;
                }
                Tok::Ctl(c) => c,
            };
            let bare = ctl.name.trim_start_matches('/').to_string();
            let start = tk.start;
            let unexpected = |p: &Self| p.errf(start, "<%s> without its opening tag", &[&bare]);
            let depth = stack.len();
            let push = |p: &Self, stack: &mut Vec<Frame>, f: Frame| {
                if stack.len() > MAX_DEPTH {
                    return Err(p.errf(f.off, "nesting deeper than 32 levels", &[]));
                }
                stack.push(f);
                Ok(())
            };
            match ctl.name.as_str() {
                "use" => {
                    if t.kind != Kind::Page {
                        return Err(self.errf(tk.start, "<use> is only allowed in a page", &[]));
                    }
                    if seen_content || !t.layout.is_empty() || depth > 1 {
                        return Err(self.errf(
                            tk.start,
                            "<use> must be the first line of a page",
                            &[],
                        ));
                    }
                    t.layout = ctl.arg;
                    t.use_line = self.line(tk.start);
                }
                "if" => {
                    let cond = ctl.cond.expect("parsed condition");
                    push(
                        &self,
                        &mut stack,
                        Frame::new(Open::If(cond, Vec::new(), None), tk.start),
                    )?;
                }
                "elif" => {
                    let f = top(&mut stack);
                    let Open::If(cond, done, None) = &mut f.open else {
                        return Err(unexpected(&self));
                    };
                    let body = std::mem::take(&mut f.cur);
                    let next = ctl.cond.expect("parsed condition");
                    done.push(Branch {
                        cond: std::mem::replace(cond, next),
                        body,
                    });
                }
                "else" => {
                    let f = top(&mut stack);
                    let Open::If(cond, done, els @ None) = &mut f.open else {
                        return Err(unexpected(&self));
                    };
                    done.push(Branch {
                        cond: cond.clone(),
                        body: std::mem::take(&mut f.cur),
                    });
                    *els = Some(());
                }
                "/if" => {
                    if !matches!(top(&mut stack).open, Open::If(..)) {
                        return Err(unexpected(&self));
                    }
                    let f = stack.pop().expect("open frame");
                    let Open::If(cond, mut branches, els) = f.open else {
                        unreachable!()
                    };
                    let node = if els.is_some() {
                        IfNode {
                            branches,
                            els: f.cur,
                        }
                    } else {
                        branches.push(Branch { cond, body: f.cur });
                        IfNode {
                            branches,
                            els: Vec::new(),
                        }
                    };
                    top(&mut stack).cur.push(Node::If(node));
                }
                "each" => {
                    let e = Each {
                        name: ctl.each.0,
                        path: parse_path(&ctl.each.1).expect("checked path"),
                        body: Vec::new(),
                        empty: Vec::new(),
                        line: self.line(tk.start),
                    };
                    push(
                        &self,
                        &mut stack,
                        Frame::new(Open::Each(e, false), tk.start),
                    )?;
                }
                "empty" => {
                    let f = top(&mut stack);
                    let Open::Each(e, has_empty @ false) = &mut f.open else {
                        return Err(unexpected(&self));
                    };
                    e.body = std::mem::take(&mut f.cur);
                    *has_empty = true;
                }
                "/each" => {
                    if !matches!(top(&mut stack).open, Open::Each(..)) {
                        return Err(unexpected(&self));
                    }
                    let f = stack.pop().expect("open frame");
                    let Open::Each(mut e, has_empty) = f.open else {
                        unreachable!()
                    };
                    if has_empty {
                        e.empty = f.cur;
                    } else {
                        e.body = f.cur;
                    }
                    top(&mut stack).cur.push(Node::Each(e));
                }
                "fill" => {
                    if t.kind != Kind::Page || depth > 1 {
                        return Err(self.errf(
                            tk.start,
                            "<fill> is only allowed at the top level of a page with a layout",
                            &[],
                        ));
                    }
                    if !filled.insert(ctl.arg.clone()) {
                        return Err(self.errf(tk.start, "zone %q filled twice", &[&ctl.arg]));
                    }
                    t.fills.insert(ctl.arg.clone(), Vec::new());
                    push(&self, &mut stack, Frame::new(Open::Fill(ctl.arg), tk.start))?;
                }
                "/fill" => {
                    if !matches!(top(&mut stack).open, Open::Fill(_)) {
                        return Err(unexpected(&self));
                    }
                    let f = stack.pop().expect("open frame");
                    let Open::Fill(name) = f.open else {
                        unreachable!()
                    };
                    t.fills.insert(name, f.cur);
                }
                "zone" => {
                    if t.kind != Kind::Layout {
                        return Err(self.errf(tk.start, "<zone> is only allowed in a layout", &[]));
                    }
                    if ctl.arg.is_empty() {
                        t.zones += 1;
                        top(&mut stack).cur.push(Node::Zone {
                            name: String::new(),
                            def: Vec::new(),
                        });
                        continue;
                    }
                    push(&self, &mut stack, Frame::new(Open::Zone(ctl.arg), tk.start))?;
                }
                "/zone" => {
                    if !matches!(top(&mut stack).open, Open::Zone(_)) {
                        return Err(unexpected(&self));
                    }
                    let f = stack.pop().expect("open frame");
                    let Open::Zone(name) = f.open else {
                        unreachable!()
                    };
                    top(&mut stack).cur.push(Node::Zone { name, def: f.cur });
                }
                _ => {
                    seen_content = true;
                    let line = self.line(tk.start);
                    top(&mut stack).cur.push(Node::Part {
                        name: ctl.arg,
                        line,
                    });
                }
            }
        }
        if stack.len() > 1 {
            let f = top(&mut stack);
            let ctl = match f.open {
                Open::If(..) => "if",
                Open::Each(..) => "each",
                Open::Fill(_) => "fill",
                Open::Zone(_) => "zone",
                Open::Root => "",
            };
            return Err(self.errf(f.off, "<%s> is not closed", &[&ctl]));
        }
        t.body = stack.pop().expect("root frame").cur;
        if !t.fills.is_empty() && t.layout.is_empty() {
            return Err(Error::Invalid(tf(
                "%s: <fill> needs <use layout> at the top of the page",
                &[&t.file()],
            )));
        }
        if t.kind == Kind::Layout && t.zones != 1 {
            return Err(Error::Invalid(tf(
                "%s: a layout needs exactly one <zone>",
                &[&t.file()],
            )));
        }
        Ok(t)
    }
}

enum Open {
    Root,
    /// The current condition, the finished branches, and whether <else> was seen.
    If(Cond, Vec<Branch>, Option<()>),
    /// The loop, and whether <empty> was seen.
    Each(Each, bool),
    Fill(String),
    Zone(String),
}

struct Frame {
    open: Open,
    cur: Vec<Node>,
    off: usize,
}

impl Frame {
    fn new(open: Open, off: usize) -> Frame {
        Frame {
            open,
            cur: Vec::new(),
            off,
        }
    }
}

fn top(stack: &mut [Frame]) -> &mut Frame {
    stack.last_mut().expect("root frame")
}
