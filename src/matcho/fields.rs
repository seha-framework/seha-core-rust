//! Replaces the <field> tags of bound forms (<form model="m">) with ordinary
//! matcho before parsing, so that escaping and checking stay those of matcho.

use std::sync::LazyLock;

use regex::Regex;

use super::{Error, invalid};
use crate::model;

static FORM_OPEN: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^<form\b[^>]*>").unwrap());
static MODEL_ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#" model="([^"]*)""#).unwrap());
static FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^<field name="([a-z][a-z0-9_]*)">"#).unwrap());
static ENUM_SAFE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9 _.-]+$").unwrap());

fn attr_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('{', "\\{")
}

fn html(m: &model::Model, kind: &str, name: &str) -> Result<String, Error> {
    let f = match m.fields.iter().find(|f| f.name == name) {
        Some(f) if !f.readonly => f,
        _ => {
            return Err(invalid(
                "field %s is not an input of model %s",
                &[&name, &m.name],
            ));
        }
    };
    let id = format!("{}-{name}", m.name);
    let req = if kind == "create" && f.required && f.default.is_none() {
        " required"
    } else {
        ""
    };
    let mut b = format!(r#"<label for="{id}">{name}</label> "#);
    match f.kind.as_str() {
        "text" => {
            b += &format!(r#"<textarea id="{id}" name="{name}""#);
            if f.max_length > 0 {
                b += &format!(r#" maxlength="{}""#, f.max_length);
            }
            b += &format!("{req}>{{ form.values.{name} }}</textarea>");
        }
        "bool" => {
            let input = format!(r#"<input id="{id}" type="checkbox" name="{name}" value="true""#);
            b +=
                &format!(r#"<if form.values.{name} == "true">{input} checked><else>{input}></if>"#);
        }
        "enum" => {
            b += &format!(r#"<select id="{id}" name="{name}"{req}><option value="">-</option>"#);
            for v in &f.values {
                if !ENUM_SAFE.is_match(v) {
                    return Err(invalid(
                        "field %s: value %q cannot be written by <field>; write the select by hand",
                        &[&name, v],
                    ));
                }
                b += &format!(
                    r#"<if form.values.{name} == "{v}"><option value="{v}" selected>{v}</option><else><option value="{v}">{v}</option></if>"#
                );
            }
            b += "</select>";
        }
        k => {
            let typ = if f.secret {
                "password"
            } else if k == "int" {
                "number"
            } else {
                "text"
            };
            b += &format!(r#"<input id="{id}" type="{typ}" name="{name}""#);
            if f.length > 0 {
                b += &format!(r#" maxlength="{}""#, f.length);
            }
            if f.min_length > 0 {
                b += &format!(r#" minlength="{}""#, f.min_length);
            }
            if !f.pattern.is_empty() {
                b += &format!(r#" pattern="{}""#, attr_text(&f.pattern));
            }
            if let Some(v) = f.min {
                b += &format!(r#" min="{v}""#);
            }
            if let Some(v) = f.max {
                b += &format!(r#" max="{v}""#);
            }
            b += req;
            if !f.secret {
                b += &format!(r#" value="{{ form.values.{name} }}""#);
            }
            b += ">";
        }
    }
    b += &format!("<if form.errors.{name}> <small>{{ form.messages.{name} }}</small></if>");
    Ok(b)
}

/// The new source and the field names bound by <field> tags.
pub(super) fn expand(
    name: &str,
    src: &str,
    models: Option<&model::Set>,
) -> Result<(String, Vec<String>), Error> {
    if !src.contains("<field") && !MODEL_ATTR.is_match(src) {
        return Ok((src.to_string(), Vec::new()));
    }
    let line = |off: usize| src[..off].matches('\n').count() + 1;
    let mut out = String::new();
    let mut names = Vec::new();
    let mut bound: Option<&model::Model> = None;
    let mut kind = String::new();
    let mut i = 0;
    while i < src.len() {
        let Some(next) = src[i..].find('<') else {
            out += &src[i..];
            break;
        };
        out += &src[i..i + next];
        i += next;
        let rest = &src[i..];
        if let Some(m) = FORM_OPEN.find(rest).filter(|_| rest.starts_with("<form")) {
            let mut tag = m.as_str().to_string();
            let at = i;
            i += tag.len();
            if let Some(a) = MODEL_ATTR.captures(&tag.clone()) {
                if bound.is_some() {
                    return Err(invalid(
                        "%s.matcho:%d: bound forms cannot be nested",
                        &[&name, &line(at)],
                    ));
                }
                let (mname, k) = a[1].split_once('.').unwrap_or((&a[1], ""));
                let k = if k.is_empty() { "create" } else { k };
                bound = models.and_then(|s| s.0.get(mname));
                if bound.is_none() || (k != "create" && k != "update") {
                    return Err(invalid(
                        "%s.matcho:%d: unknown model %q",
                        &[&name, &line(at), &a[1].to_string()],
                    ));
                }
                kind = k.to_string();
                tag = tag.replacen(&a[0], "", 1);
            }
            out += &tag;
        } else if rest.starts_with("</form>") {
            bound = None;
            out += "</form>";
            i += 7;
        } else if rest.starts_with("<field") {
            let Some(f) = FIELD.captures(rest) else {
                return Err(invalid(
                    "%s.matcho:%d: <field name=\"...\"> expected",
                    &[&name, &line(i)],
                ));
            };
            let Some(m) = bound else {
                return Err(invalid(
                    "%s.matcho:%d: <field> outside a form with model=\"...\"",
                    &[&name, &line(i)],
                ));
            };
            out += &html(m, &kind, &f[1])
                .map_err(|e| Error::Invalid(format!("{name}.matcho:{}: {e}", line(i))))?;
            names.push(f[1].to_string());
            i += f[0].len();
        } else {
            out.push('<');
            i += 1;
        }
    }
    Ok((out, names))
}
