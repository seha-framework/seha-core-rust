//! Strict JSON: valid UTF-8, bounded depth, no duplicate keys, nothing after
//! the value. Same rules as the other cores.

use std::collections::BTreeMap;
use std::fmt;

use crate::value::Value;

pub const MAX_DEPTH: usize = 64;

#[derive(Debug, Clone, PartialEq)]
pub enum Error {
    InvalidUtf8,
    DuplicateKey(String),
    TooDeep,
    Trailing,
    Syntax(String),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::InvalidUtf8 => f.write_str("invalid UTF-8"),
            Error::DuplicateKey(k) => write!(f, "duplicate key: {k:?}"),
            Error::TooDeep => f.write_str("maximum depth exceeded"),
            Error::Trailing => f.write_str("data after the JSON value"),
            Error::Syntax(m) => write!(f, "malformed JSON: {m}"),
        }
    }
}

impl std::error::Error for Error {}

/// Decodes one JSON value with the default maximum depth.
pub fn decode(raw: &[u8]) -> Result<Value, Error> {
    decode_depth(raw, MAX_DEPTH)
}

pub fn decode_depth(raw: &[u8], max_depth: usize) -> Result<Value, Error> {
    let s = std::str::from_utf8(raw).map_err(|_| Error::InvalidUtf8)?;
    let mut p = Parser {
        s: s.as_bytes(),
        src: s,
        i: 0,
        max_depth,
    };
    p.ws();
    let v = p.value(1)?;
    p.ws();
    if p.i != p.s.len() {
        return Err(Error::Trailing);
    }
    Ok(v)
}

struct Parser<'a> {
    s: &'a [u8],
    src: &'a str,
    i: usize,
    max_depth: usize,
}

impl Parser<'_> {
    fn ws(&mut self) {
        while self.i < self.s.len() && matches!(self.s[self.i], b' ' | b'\t' | b'\n' | b'\r') {
            self.i += 1;
        }
    }

    fn syntax<T>(&self, msg: &str) -> Result<T, Error> {
        Err(Error::Syntax(format!("{msg} at offset {}", self.i)))
    }

    fn value(&mut self, depth: usize) -> Result<Value, Error> {
        match self.s.get(self.i) {
            None => self.syntax("unexpected end"),
            Some(b'{') => {
                if depth > self.max_depth {
                    return Err(Error::TooDeep);
                }
                self.object(depth)
            }
            Some(b'[') => {
                if depth > self.max_depth {
                    return Err(Error::TooDeep);
                }
                self.array(depth)
            }
            Some(b'"') => Ok(Value::Str(self.string()?)),
            Some(b't') => self.word("true", Value::Bool(true)),
            Some(b'f') => self.word("false", Value::Bool(false)),
            Some(b'n') => self.word("null", Value::Null),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(_) => self.syntax("unexpected character"),
        }
    }

    fn word(&mut self, w: &str, v: Value) -> Result<Value, Error> {
        if self.s[self.i..].starts_with(w.as_bytes()) {
            self.i += w.len();
            Ok(v)
        } else {
            self.syntax("invalid literal")
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, Error> {
        self.i += 1;
        let mut out = BTreeMap::new();
        self.ws();
        if self.s.get(self.i) == Some(&b'}') {
            self.i += 1;
            return Ok(Value::Object(out));
        }
        loop {
            self.ws();
            if self.s.get(self.i) != Some(&b'"') {
                return self.syntax("object key expected");
            }
            let k = self.string()?;
            self.ws();
            if self.s.get(self.i) != Some(&b':') {
                return self.syntax("\":\" expected");
            }
            self.i += 1;
            self.ws();
            let v = self.value(depth + 1)?;
            if out.contains_key(&k) {
                return Err(Error::DuplicateKey(k));
            }
            out.insert(k, v);
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b'}') => {
                    self.i += 1;
                    return Ok(Value::Object(out));
                }
                _ => return self.syntax("\",\" or \"}\" expected"),
            }
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, Error> {
        self.i += 1;
        let mut out = Vec::new();
        self.ws();
        if self.s.get(self.i) == Some(&b']') {
            self.i += 1;
            return Ok(Value::Array(out));
        }
        loop {
            self.ws();
            out.push(self.value(depth + 1)?);
            self.ws();
            match self.s.get(self.i) {
                Some(b',') => self.i += 1,
                Some(b']') => {
                    self.i += 1;
                    return Ok(Value::Array(out));
                }
                _ => return self.syntax("\",\" or \"]\" expected"),
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, Error> {
        let h = self
            .src
            .get(self.i..self.i + 4)
            .filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
        match h {
            Some(h) => {
                self.i += 4;
                Ok(u32::from_str_radix(h, 16).expect("hex digits"))
            }
            None => self.syntax("invalid unicode escape"),
        }
    }

    fn string(&mut self) -> Result<String, Error> {
        self.i += 1;
        let mut out = String::new();
        loop {
            let start = self.i;
            while self.i < self.s.len()
                && !matches!(self.s[self.i], b'"' | b'\\')
                && self.s[self.i] >= 0x20
            {
                self.i += 1;
            }
            out.push_str(&self.src[start..self.i]);
            match self.s.get(self.i) {
                None => return self.syntax("unterminated string"),
                Some(b'"') => {
                    self.i += 1;
                    return Ok(out);
                }
                Some(b'\\') => {
                    self.i += 1;
                    let c = match self.s.get(self.i) {
                        Some(c) => *c,
                        None => return self.syntax("unterminated string"),
                    };
                    self.i += 1;
                    match c {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{8}'),
                        b'f' => out.push('\u{c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hi = self.hex4()?;
                            let cp = if (0xD800..0xDC00).contains(&hi)
                                && self.s[self.i..].starts_with(b"\\u")
                            {
                                let save = self.i;
                                self.i += 2;
                                let lo = self.hex4()?;
                                if (0xDC00..0xE000).contains(&lo) {
                                    0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                                } else {
                                    self.i = save;
                                    0xFFFD
                                }
                            } else {
                                hi
                            };
                            out.push(char::from_u32(cp).unwrap_or('\u{FFFD}'));
                        }
                        _ => return self.syntax("invalid escape"),
                    }
                }
                Some(_) => return self.syntax("control character in string"),
            }
        }
    }

    fn number(&mut self) -> Result<Value, Error> {
        let start = self.i;
        let digits = |p: &mut Self| {
            let s = p.i;
            while p.i < p.s.len() && p.s[p.i].is_ascii_digit() {
                p.i += 1;
            }
            p.i - s
        };
        if self.s[self.i] == b'-' {
            self.i += 1;
        }
        let int_start = self.i;
        let n = digits(self);
        if n == 0 || (n > 1 && self.s[int_start] == b'0') {
            return self.syntax("invalid number");
        }
        let mut float = false;
        if self.s.get(self.i) == Some(&b'.') {
            self.i += 1;
            if digits(self) == 0 {
                return self.syntax("invalid number");
            }
            float = true;
        }
        if matches!(self.s.get(self.i), Some(b'e' | b'E')) {
            self.i += 1;
            if matches!(self.s.get(self.i), Some(b'+' | b'-')) {
                self.i += 1;
            }
            if digits(self) == 0 {
                return self.syntax("invalid number");
            }
            float = true;
        }
        let text = &self.src[start..self.i];
        if !float {
            if let Ok(n) = text.parse::<i64>() {
                return Ok(Value::Int(n));
            }
        }
        match text.parse::<f64>() {
            Ok(f) if f.is_finite() => Ok(Value::Float(f)),
            _ => self.syntax("number out of range"),
        }
    }
}

fn escape(out: &mut String, s: &str, html: bool) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            '<' | '>' | '&' if html => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

fn number(out: &mut String, f: f64) {
    out.push_str(&format_float(f));
}

/// A number as JavaScript and Go's encoding/json write it.
pub fn format_float(f: f64) -> String {
    if !f.is_finite() {
        return String::new();
    }
    let abs = f.abs();
    if abs == 0.0 || (1e-6..1e21).contains(&abs) {
        return format!("{f}");
    }
    let e = format!("{f:e}");
    let (mant, exp) = e.split_once('e').expect("exponent form");
    match exp.strip_prefix('-') {
        Some(x) => format!("{mant}e-{x}"),
        None => format!("{mant}e+{exp}"),
    }
}

fn write(out: &mut String, v: &Value, indent: Option<usize>, html: bool) {
    let nl = |out: &mut String, level: usize| {
        if indent.is_some() {
            out.push('\n');
            for _ in 0..level {
                out.push_str("  ");
            }
        }
    };
    let level = indent.unwrap_or(0);
    let next = indent.map(|l| l + 1);
    match v {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Int(n) => out.push_str(&n.to_string()),
        Value::Float(f) => number(out, *f),
        Value::Str(s) => escape(out, s, html),
        Value::Array(a) if a.is_empty() => out.push_str("[]"),
        Value::Object(o) if o.is_empty() => out.push_str("{}"),
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                nl(out, level + 1);
                write(out, x, next, html);
            }
            nl(out, level);
            out.push(']');
        }
        Value::Object(o) => {
            out.push('{');
            for (i, (k, x)) in o.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                nl(out, level + 1);
                escape(out, k, html);
                out.push(':');
                if indent.is_some() {
                    out.push(' ');
                }
                write(out, x, next, html);
            }
            nl(out, level);
            out.push('}');
        }
    }
}

/// Compact JSON with sorted keys; <, > and & are escaped.
pub fn encode(v: &Value) -> String {
    let mut out = String::new();
    write(&mut out, v, None, true);
    out
}

/// Compact JSON with sorted keys, without HTML escaping.
pub fn compact(v: &Value) -> String {
    let mut out = String::new();
    write(&mut out, v, None, false);
    out
}

/// A JSON string literal, without HTML escaping.
pub fn quote(s: &str) -> String {
    let mut out = String::new();
    escape(&mut out, s, false);
    out
}

/// Indented JSON as the emitted contract files use it: sorted keys, two
/// spaces, no HTML escaping, trailing newline.
pub fn canonical(v: &Value) -> String {
    let mut out = String::new();
    write(&mut out, v, Some(0), false);
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_rules() {
        assert_eq!(
            decode(br#"{"a":1,"a":2}"#),
            Err(Error::DuplicateKey("a".into()))
        );
        assert_eq!(decode(b"{} x"), Err(Error::Trailing));
        assert_eq!(decode(b"\xff"), Err(Error::InvalidUtf8));
        assert_eq!(decode_depth(b"[[[]]]", 2), Err(Error::TooDeep));
        assert!(decode_depth(b"[[]]", 2).is_ok());
        for bad in [
            "NaN", "01", "1.", "-", "\"a\nb\"", "\"\\x\"", "[1,]", "{\"a\"}", "tru",
        ] {
            assert!(
                matches!(decode(bad.as_bytes()), Err(Error::Syntax(_))),
                "{bad}"
            );
        }
    }

    #[test]
    fn values() {
        let v = decode(br#"{"b":[1,-2.5,true,null],"a":"\u00e9\ud83d\ude00\/"}"#).unwrap();
        assert_eq!(v.get("a").and_then(Value::as_str), Some("é😀/"));
        assert_eq!(v.get("b").unwrap().as_array().unwrap()[0], Value::Int(1));
        assert_eq!(
            v.get("b").unwrap().as_array().unwrap()[1],
            Value::Float(-2.5)
        );
        assert_eq!(
            decode(b"9223372036854775808").unwrap(),
            Value::Float(9223372036854775808.0)
        );
    }

    #[test]
    fn output() {
        let v = decode(br#"{"z":{},"a":["<x>",1.0,[]]}"#).unwrap();
        assert_eq!(encode(&v), r#"{"a":["\u003cx\u003e",1,[]],"z":{}}"#);
        assert_eq!(
            canonical(&v),
            "{\n  \"a\": [\n    \"<x>\",\n    1,\n    []\n  ],\n  \"z\": {}\n}\n"
        );
    }
}
