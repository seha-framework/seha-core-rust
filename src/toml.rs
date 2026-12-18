//! Strict TOML reader for SEHA files.
//!
//! Tables, arrays of tables, dotted keys, basic and literal strings (single
//! and multi-line), integers, floats, booleans, arrays and inline tables.
//! Dates are not accepted. Any other construct, or a key defined twice, is an
//! error.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;

use crate::value::Value;

#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub fn parse(raw: &[u8]) -> Result<Value, Error> {
    let src = std::str::from_utf8(raw).map_err(|_| Error("TOML: invalid UTF-8".into()))?;
    let s = src.replace("\r\n", "\n");
    let mut p = Parser {
        s: &s,
        i: 0,
        root: BTreeMap::new(),
        defined: HashSet::new(),
    };
    p.document()?;
    Ok(Value::Object(p.root))
}

pub fn load(path: &Path) -> Result<Value, Error> {
    let raw = std::fs::read(path).map_err(|_| Error(format!("cannot read {}", path.display())))?;
    parse(&raw).map_err(|e| Error(format!("{}: {}", path.display(), e.0)))
}

type Table = BTreeMap<String, Value>;

struct Parser<'a> {
    s: &'a str,
    i: usize,
    root: Table,
    defined: HashSet<String>,
}

fn is_key_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_' || c == b'-'
}

/// Walks to the table addressed by path, through the last element of arrays
/// of tables. Creates nothing.
fn table_at<'t>(root: &'t mut Table, path: &[String]) -> Option<&'t mut Table> {
    let mut t = root;
    for k in path {
        t = match t.get_mut(k)? {
            Value::Object(o) => o,
            Value::Array(a) => match a.last_mut()? {
                Value::Object(o) => o,
                _ => return None,
            },
            _ => return None,
        };
    }
    Some(t)
}

impl Parser<'_> {
    fn b(&self) -> &[u8] {
        self.s.as_bytes()
    }

    fn fail<T>(&self, msg: impl Into<String>) -> Result<T, Error> {
        let line = self.s[..self.i.min(self.s.len())].matches('\n').count() + 1;
        Err(Error(format!("TOML line {line}: {}", msg.into())))
    }

    fn peek(&self, t: &str) -> bool {
        self.s[self.i..].starts_with(t)
    }

    fn cur(&self) -> Option<u8> {
        self.b().get(self.i).copied()
    }

    fn ws(&mut self) {
        while matches!(self.cur(), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }

    fn comment(&mut self) -> Result<(), Error> {
        let end = self.s[self.i..]
            .find('\n')
            .map_or(self.s.len(), |e| self.i + e);
        if self.s[self.i..end]
            .chars()
            .any(|c| (c < ' ' && c != '\t') || c == '\x7f')
        {
            return self.fail("control character in comment");
        }
        self.i = end;
        Ok(())
    }

    fn end_of_line(&mut self) -> Result<(), Error> {
        self.ws();
        if self.cur() == Some(b'#') {
            self.comment()?;
        }
        if let Some(c) = self.cur() {
            if c != b'\n' {
                let ch = self.s[self.i..].chars().next().unwrap_or('?');
                return self.fail(format!("unexpected character {ch:?}"));
            }
            self.i += 1;
        }
        Ok(())
    }

    fn blank(&mut self) -> Result<(), Error> {
        while let Some(c) = self.cur() {
            match c {
                b' ' | b'\t' | b'\n' => self.i += 1,
                b'#' => self.comment()?,
                _ => break,
            }
        }
        Ok(())
    }

    fn document(&mut self) -> Result<(), Error> {
        let mut current: Vec<String> = Vec::new();
        let mut prefix = String::new();
        loop {
            self.blank()?;
            if self.i >= self.s.len() {
                return Ok(());
            }
            if self.cur() == Some(b'[') {
                let array = self.peek("[[");
                self.i += if array { 2 } else { 1 };
                self.ws();
                let path = self.key_path()?;
                self.ws();
                let close = if array { "]]" } else { "]" };
                if !self.peek(close) {
                    return self.fail("unterminated table header");
                }
                self.i += close.len();
                self.end_of_line()?;
                self.open_table(&path, array)?;
                prefix = path.join("\0");
                if array {
                    let n = match table_at(&mut self.root, &path[..path.len() - 1])
                        .and_then(|t| t.get(&path[path.len() - 1]))
                    {
                        Some(Value::Array(a)) => a.len(),
                        _ => 0,
                    };
                    prefix.push_str(&format!("\0#{n}"));
                }
                current = path;
                continue;
            }
            let path = self.key_path()?;
            self.ws();
            if self.cur() != Some(b'=') {
                return self.fail("\"=\" expected");
            }
            self.i += 1;
            self.ws();
            let value = self.value()?;
            self.assign(&current, &path, value, &prefix)?;
            self.end_of_line()?;
        }
    }

    fn open_table(&mut self, path: &[String], array: bool) -> Result<(), Error> {
        let ident = path.join("\0");
        let (last, parents) = path.split_last().expect("non-empty path");
        let mut t = &mut self.root;
        for k in parents {
            let v = t
                .entry(k.clone())
                .or_insert_with(|| Value::Object(BTreeMap::new()));
            t = match v {
                Value::Array(a) if matches!(a.last(), Some(Value::Object(_))) => match a.last_mut()
                {
                    Some(Value::Object(o)) => o,
                    _ => unreachable!(),
                },
                Value::Object(o) => o,
                _ => {
                    let msg = format!("key {k} is not a table");
                    return self.fail(msg);
                }
            };
        }
        if array {
            let bad = match t.get(last) {
                Some(Value::Array(_)) => self.defined.contains(&format!("T{ident}")),
                Some(_) => true,
                None => false,
            };
            if bad {
                return self.fail(format!("{last} is not an array of tables"));
            }
            self.defined.insert(format!("A{ident}"));
            match t
                .entry(last.clone())
                .or_insert_with(|| Value::Array(Vec::new()))
            {
                Value::Array(a) => a.push(Value::Object(BTreeMap::new())),
                _ => unreachable!(),
            }
            return Ok(());
        }
        if ["T", "A", "K"]
            .iter()
            .any(|p| self.defined.contains(&format!("{p}{ident}")))
        {
            return self.fail(format!("table {last} defined twice"));
        }
        self.defined.insert(format!("T{ident}"));
        match t
            .entry(last.clone())
            .or_insert_with(|| Value::Object(BTreeMap::new()))
        {
            Value::Object(_) => Ok(()),
            _ => self.fail(format!("key {last} is not a table")),
        }
    }

    fn assign(
        &mut self,
        table: &[String],
        path: &[String],
        value: Value,
        prefix: &str,
    ) -> Result<(), Error> {
        let mut idents = Vec::new();
        for n in 0..path.len() - 1 {
            idents.push(format!("K{prefix}\0{}.", path[..=n].join("\0")));
        }
        let Some(mut t) = table_at(&mut self.root, table) else {
            return Err(Error("TOML: internal table error".into()));
        };
        let mut fail: Option<String> = None;
        for (n, k) in path[..path.len() - 1].iter().enumerate() {
            let ok = match t.get(k) {
                None => true,
                Some(Value::Object(_)) => self.defined.contains(&idents[n]),
                Some(_) => false,
            };
            if !ok {
                fail = Some(format!("key {k} defined twice"));
                break;
            }
            self.defined.insert(idents[n].clone());
            t = match t
                .entry(k.clone())
                .or_insert_with(|| Value::Object(BTreeMap::new()))
            {
                Value::Object(o) => o,
                _ => unreachable!(),
            };
        }
        if fail.is_none() {
            let last = &path[path.len() - 1];
            if t.contains_key(last) {
                fail = Some(format!("key {last} defined twice"));
            } else {
                t.insert(last.clone(), value);
            }
        }
        match fail {
            Some(m) => self.fail(m),
            None => Ok(()),
        }
    }

    fn key_path(&mut self) -> Result<Vec<String>, Error> {
        let mut path = vec![self.key()?];
        loop {
            self.ws();
            if self.cur() != Some(b'.') {
                return Ok(path);
            }
            self.i += 1;
            self.ws();
            path.push(self.key()?);
        }
    }

    fn key(&mut self) -> Result<String, Error> {
        match self.cur() {
            Some(b'"') => self.basic_string(),
            Some(b'\'') => self.literal_string(),
            _ => {
                let start = self.i;
                while self.cur().is_some_and(is_key_char) {
                    self.i += 1;
                }
                if self.i == start {
                    return self.fail("key expected");
                }
                Ok(self.s[start..self.i].to_string())
            }
        }
    }

    fn value(&mut self) -> Result<Value, Error> {
        if self.peek("\"\"\"") {
            return self.multi_basic().map(Value::Str);
        }
        if self.peek("'''") {
            return self.multi_literal().map(Value::Str);
        }
        match self.cur() {
            Some(b'"') => return self.basic_string().map(Value::Str),
            Some(b'\'') => return self.literal_string().map(Value::Str),
            Some(b'[') => return self.array_value(),
            Some(b'{') => return self.inline_table(),
            _ => {}
        }
        for (word, v) in [("true", true), ("false", false)] {
            if self.peek(word)
                && !self
                    .b()
                    .get(self.i + word.len())
                    .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                self.i += word.len();
                return Ok(Value::Bool(v));
            }
        }
        if let Some(v) = self.number()? {
            return Ok(v);
        }
        self.fail("value expected (dates and special numbers are not accepted)")
    }

    /// Integer or float with optional underscores between digits.
    fn number(&mut self) -> Result<Option<Value>, Error> {
        let b = self.b();
        let mut j = self.i;
        let digits = |j: &mut usize| -> bool {
            if !b.get(*j).is_some_and(u8::is_ascii_digit) {
                return false;
            }
            *j += 1;
            loop {
                match b.get(*j) {
                    Some(c) if c.is_ascii_digit() => *j += 1,
                    Some(b'_') if b.get(*j + 1).is_some_and(u8::is_ascii_digit) => *j += 2,
                    _ => return true,
                }
            }
        };
        if matches!(b.get(j), Some(b'+' | b'-')) {
            j += 1;
        }
        let int_start = j;
        if b.get(j) == Some(&b'0') {
            j += 1;
        } else if !digits(&mut j) {
            return Ok(None);
        }
        let mut float = false;
        if b.get(j) == Some(&b'.') {
            let mut k = j + 1;
            if digits(&mut k) {
                j = k;
                float = true;
            } else {
                return Ok(None);
            }
        }
        if matches!(b.get(j), Some(b'e' | b'E')) {
            let mut k = j + 1;
            if matches!(b.get(k), Some(b'+' | b'-')) {
                k += 1;
            }
            if digits(&mut k) {
                j = k;
                float = true;
            } else {
                return Ok(None);
            }
        }
        if b.get(j)
            .is_some_and(|c| c.is_ascii_alphanumeric() || matches!(c, b':' | b'_' | b'.' | b'-'))
        {
            return Ok(None);
        }
        let _ = int_start;
        let text: String = self.s[self.i..j].chars().filter(|c| *c != '_').collect();
        self.i = j;
        if float {
            return match text.parse::<f64>() {
                Ok(f) if f.is_finite() => Ok(Some(Value::Float(f))),
                _ => self.fail("value expected (dates and special numbers are not accepted)"),
            };
        }
        match text.parse::<i64>() {
            Ok(n) => Ok(Some(Value::Int(n))),
            Err(_) => self.fail("integer out of range"),
        }
    }

    fn escape(&mut self) -> Result<char, Error> {
        let c = self.b().get(self.i + 1).copied();
        self.i += 2;
        let simple = match c {
            Some(b'b') => Some('\u{8}'),
            Some(b't') => Some('\t'),
            Some(b'n') => Some('\n'),
            Some(b'f') => Some('\u{c}'),
            Some(b'r') => Some('\r'),
            Some(b'"') => Some('"'),
            Some(b'\\') => Some('\\'),
            _ => None,
        };
        if let Some(ch) = simple {
            return Ok(ch);
        }
        let size = match c {
            Some(b'u') => 4,
            Some(b'U') => 8,
            _ => return self.fail("invalid escape"),
        };
        let h = match self.s.get(self.i..self.i + size) {
            Some(h) if h.bytes().all(|b| b.is_ascii_hexdigit()) => h,
            _ => return self.fail("invalid unicode escape"),
        };
        self.i += size;
        match u32::from_str_radix(h, 16).ok().and_then(char::from_u32) {
            Some(ch) => Ok(ch),
            None => self.fail("invalid code point"),
        }
    }

    fn basic_string(&mut self) -> Result<String, Error> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let Some(c) = self.s[self.i..].chars().next() else {
                return self.fail("unterminated string");
            };
            match c {
                '\n' => return self.fail("unterminated string"),
                '"' => {
                    self.i += 1;
                    return Ok(out);
                }
                '\\' => out.push(self.escape()?),
                c if (c < ' ' && c != '\t') || c == '\x7f' => {
                    return self.fail("control character in string");
                }
                c => {
                    out.push(c);
                    self.i += c.len_utf8();
                }
            }
        }
    }

    fn literal_string(&mut self) -> Result<String, Error> {
        let rest = &self.s[self.i + 1..];
        let end = rest.find('\'');
        let nl = rest.find('\n');
        match (end, nl) {
            (Some(e), nl) if nl.is_none_or(|n| n > e) => {
                let out = rest[..e].to_string();
                self.i += e + 2;
                Ok(out)
            }
            _ => self.fail("unterminated string"),
        }
    }

    fn multi_basic(&mut self) -> Result<String, Error> {
        self.i += 3;
        if self.cur() == Some(b'\n') {
            self.i += 1;
        }
        let mut out = String::new();
        loop {
            if self.i >= self.s.len() {
                return self.fail("unterminated string");
            }
            if self.peek("\"\"\"") {
                self.i += 3;
                while self.cur() == Some(b'"') {
                    out.push('"');
                    self.i += 1;
                }
                return Ok(out);
            }
            let c = self.s[self.i..].chars().next().expect("in bounds");
            if c == '\\' {
                let mut j = self.i + 1;
                while matches!(self.b().get(j), Some(b' ' | b'\t')) {
                    j += 1;
                }
                if self.b().get(j) == Some(&b'\n') {
                    while matches!(self.b().get(j), Some(b' ' | b'\t' | b'\n')) {
                        j += 1;
                    }
                    self.i = j;
                    continue;
                }
                out.push(self.escape()?);
                continue;
            }
            out.push(c);
            self.i += c.len_utf8();
        }
    }

    fn multi_literal(&mut self) -> Result<String, Error> {
        let mut start = self.i + 3;
        if self.b().get(start) == Some(&b'\n') {
            start += 1;
        }
        match self.s[start..].find("'''") {
            Some(e) => {
                let out = self.s[start..start + e].to_string();
                self.i = start + e + 3;
                Ok(out)
            }
            None => self.fail("unterminated string"),
        }
    }

    fn array_value(&mut self) -> Result<Value, Error> {
        self.i += 1;
        let mut out = Vec::new();
        loop {
            self.blank()?;
            if self.cur() == Some(b']') {
                self.i += 1;
                return Ok(Value::Array(out));
            }
            out.push(self.value()?);
            self.blank()?;
            match self.cur() {
                Some(b',') => self.i += 1,
                Some(b']') => {}
                _ => return self.fail("\",\" or \"]\" expected"),
            }
        }
    }

    fn inline_table(&mut self) -> Result<Value, Error> {
        self.i += 1;
        let mut out = BTreeMap::new();
        self.ws();
        if self.cur() == Some(b'}') {
            self.i += 1;
            return Ok(Value::Object(out));
        }
        loop {
            self.ws();
            let path = self.key_path()?;
            self.ws();
            if self.cur() != Some(b'=') {
                return self.fail("\"=\" expected");
            }
            self.i += 1;
            self.ws();
            let (last, parents) = path.split_last().expect("non-empty path");
            let mut t = &mut out;
            for k in parents {
                t = match t
                    .entry(k.clone())
                    .or_insert_with(|| Value::Object(BTreeMap::new()))
                {
                    Value::Object(o) => o,
                    _ => {
                        let m = format!("key {k} defined twice");
                        return self.fail(m);
                    }
                };
            }
            if t.contains_key(last) {
                return self.fail(format!("key {last} defined twice"));
            }
            let v = self.value()?;
            t.insert(last.clone(), v);
            self.ws();
            let c = self.cur();
            self.i += 1;
            match c {
                Some(b'}') => return Ok(Value::Object(out)),
                Some(b',') => {}
                _ => return self.fail("\",\" or \"}\" expected"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(s: &str) -> Value {
        parse(s.as_bytes()).unwrap_or_else(|e| panic!("{s:?}: {e}"))
    }

    fn bad(s: &str) -> String {
        parse(s.as_bytes()).expect_err(s).0
    }

    #[test]
    fn document() {
        let v = ok(r#"
# comment
title = "a \"b\" \u00e9"
n = 1_000
f = -2.5e3
yes = true
lit = 'C:\path'
multi = """
line \
  joined"""
[server]
host = "127.0.0.1"
a.b = 1
[[route]]
id = "x"
cols = [ { name = "id", primary = true }, ]
[[route]]
id = "y"
[route.extra]
k = 2
"#);
        assert_eq!(v.get("title").and_then(Value::as_str), Some("a \"b\" é"));
        assert_eq!(v.get("n"), Some(&Value::Int(1000)));
        assert_eq!(v.get("f"), Some(&Value::Float(-2500.0)));
        assert_eq!(v.get("lit").and_then(Value::as_str), Some("C:\\path"));
        assert_eq!(v.get("multi").and_then(Value::as_str), Some("line joined"));
        assert_eq!(
            v.get("server")
                .and_then(|s| s.get("a"))
                .and_then(|a| a.get("b")),
            Some(&Value::Int(1))
        );
        let routes = v.get("route").and_then(Value::as_array).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(
            routes[1].get("extra").and_then(|e| e.get("k")),
            Some(&Value::Int(2))
        );
        assert_eq!(
            routes[0].get("cols").and_then(Value::as_array).unwrap()[0].get("primary"),
            Some(&Value::Bool(true))
        );
    }

    #[test]
    fn refusals() {
        assert!(bad("a = 1\na = 2").contains("defined twice"));
        assert!(bad("[t]\n[t]").contains("defined twice"));
        assert!(bad("d = 2026-12-15").contains("dates"));
        assert!(bad("x = nan").contains("value expected"));
        assert!(bad("s = \"open").contains("unterminated"));
        assert!(bad("a = 1 b").contains("unexpected character"));
        assert!(bad("i = 9223372036854775808").contains("out of range"));
        assert!(
            bad("a = 1\n[a]").contains("defined twice")
                || bad("a = 1\n[a]").contains("not a table")
        );
        assert!(bad("a.b = 1\na = 2").contains("defined twice"));
        assert!(bad("\n\nx = \"\\q\"").starts_with("TOML line 3"));
    }
}
