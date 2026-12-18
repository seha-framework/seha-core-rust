//! `lode cut gallery <model>`: the administration pages of a model.

use std::collections::BTreeMap;
use std::path::Path;

use super::{
    ControllerSpec, Journal, controller_in, handler_with, load_contract, matcho_project,
    schema_file,
};
use crate::i18n::{t, tf};
use crate::model::{Field, Model};

const LAYOUT: &str = r###"<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><zone name="title">gallery</zone> · gallery</title>
  <link rel="stylesheet" href="/assets/gallery.css">
</head>
<body>
  <header><a href="/" class="brand">gallery</a><span><if user>{ user.id }</if></span></header>
  <main>
    <zone>
  </main>
</body>
</html>
"###;

const CSS: &str = r###":root{--bg:#0F1115;--sf:#161920;--rs:#1D2129;--ln:#2A2F38;--ink:#E6E8EB;--mute:#9AA1AC;--ok:#10B981;--info:#2563EB;--fault:#DC2626;color-scheme:dark}
@media (prefers-color-scheme:light){:root{--bg:#F8F9FA;--sf:#FFFFFF;--rs:#F1F3F5;--ln:#D9DDE3;--ink:#111318;--mute:#4B5260;color-scheme:light}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 Inter,system-ui,sans-serif}
a{color:var(--info);text-decoration:none}a:hover{text-decoration:underline}:focus-visible{outline:2px solid var(--info);outline-offset:2px}
header{display:flex;justify-content:space-between;padding:12px 24px;border-bottom:1px solid var(--ln);background:var(--sf)}
.brand{color:var(--ink);font-weight:600}header span{color:var(--mute);font-family:ui-monospace,monospace;font-size:13px}
main{max-width:1100px;margin:0 auto;padding:24px}h1{font-size:20px;font-weight:600;margin:8px 0 16px}h2{font-size:16px;font-weight:600;margin:24px 0 8px}
.crumbs{font-size:13px}.mono{font-family:ui-monospace,monospace;font-size:13px}.mute{color:var(--mute)}
table{border-collapse:collapse;width:100%;font-variant-numeric:tabular-nums;border:1px solid var(--ln)}
th,td{border-bottom:1px solid var(--ln);padding:6px 12px;text-align:left;vertical-align:top}th{font-weight:500;color:var(--mute);background:var(--sf)}
tbody tr:hover{background:var(--rs)}
dl{display:grid;grid-template-columns:180px 1fr;gap:6px 16px;border:1px solid var(--ln);padding:12px 16px;background:var(--sf)}dt{color:var(--mute)}dd{margin:0}
.grid label{display:grid;grid-template-columns:180px 1fr;gap:16px;align-items:center}
input,textarea,select,button{font:inherit;color:var(--ink);background:var(--rs);border:1px solid var(--ln);border-radius:3px;padding:4px 8px}
input,textarea,select{width:100%}button{cursor:pointer}.primary{background:var(--ok);border-color:var(--ok);color:#fff}
details{margin:16px 0;border:1px solid var(--ln);padding:8px 12px;background:var(--sf)}summary{cursor:pointer;color:var(--info)}
.danger summary,.danger button{color:var(--fault)}.danger button{border-color:var(--fault);background:none}
.error{border-left:2px solid var(--fault);padding:6px 12px;background:var(--sf)}
"###;

const SIGN_IN_VIEW: &str = r###"<use layout="gallery">
<fill zone="title">sign in</fill>
<h1>gallery</h1>
<form method="post" class="grid">
  <p><label>email <input type="email" name="email" value="{ form.values.email }" required></label></p>
  <p><label>password <input type="password" name="password" required></label></p>
  <if form.errors.password><p class="error">{ form.messages.password }</p></if>
  <p><button class="primary">OK</button></p>
</form>
"###;

const SIGN_IN_SCHEMA: &str = r###"{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "gallery.sign_in_send.in",
  "type": "object",
  "additionalProperties": false,
  "required": ["email", "password"],
  "properties": {
    "email": { "type": "string", "minLength": 3, "maxLength": 254 },
    "password": { "type": "string", "minLength": 1, "maxLength": 1024 }
  }
}
"###;

const ROUTES: &str = "\n[[route]]\nid            = \"gallery.sign_in\"\nmethod        = \"GET\"\npath          = \"/gallery/sign-in\"\naccess        = \"public\"\npublic_reason = \"Sign-in page of the administration panel.\"\noutput        = \"schemas/gallery.sign_in.out.json\"\nview          = \"gallery/sign_in\"\n\n[[route]]\nid            = \"gallery.sign_in_send\"\nmethod        = \"POST\"\npath          = \"/gallery/sign-in\"\naccess        = \"public\"\npublic_reason = \"Sign-in page of the administration panel.\"\ninput         = \"schemas/gallery.sign_in_send.in.json\"\noutput        = \"schemas/gallery.sign_in_send.out.json\"\nrate          = \"10/min/ip\"\nview          = \"gallery/sign_in\"\nredirect      = \"/gallery\"\n\n[[route]]\nid            = \"gallery.home\"\nmethod        = \"GET\"\npath          = \"/gallery\"\naccess        = \"session\"\noutput        = \"schemas/gallery.home.out.json\"\nview          = \"gallery/home\"\n\n[[route]]\nid            = \"gallery.sign_out\"\nmethod        = \"POST\"\npath          = \"/gallery/sign-out\"\naccess        = \"session\"\ninput         = \"schemas/gallery.sign_out.in.json\"\noutput        = \"schemas/gallery.sign_out.out.json\"\nview          = \"gallery/home\"\nredirect      = \"/gallery/sign-in\"\n";

const SIGN_IN_HANDLER: &str = "//! Opens a page session for the administration panel.\n\nuse seha_core::Value;\nuse seha_core::gateway::{Call, Fail};\n\npub fn handle(c: &mut Call) -> Result<Value, Fail> {\n    let input = c.input.clone().unwrap_or(Value::Null);\n    let field = |k: &str| input.get(k).and_then(Value::as_str).unwrap_or(\"\").to_string();\n    c.sign_in(&field(\"email\"), &field(\"password\"))?;\n    Ok(Value::Object(Default::default()))\n}\n";

const SIGN_OUT_HANDLER: &str = "//! Closes the page session.\n\nuse seha_core::Value;\nuse seha_core::gateway::{Call, Fail};\n\npub fn handle(c: &mut Call) -> Result<Value, Fail> {\n    c.sign_out()?;\n    Ok(Value::Object(Default::default()))\n}\n";

const PAGE_HANDLER: &str = "//! A page of the administration panel: the view needs no data.\n\nuse seha_core::Value;\nuse seha_core::gateway::{Call, Fail};\n\npub fn handle(_c: &mut Call) -> Result<Value, Fail> {\n    Ok(Value::Object(Default::default()))\n}\n";

/// Adds the gallery of a model: a page resource under /gallery/<model>s,
/// reserved to the gallery_<model>:read and :write scopes.
pub fn gallery(root: &Path, model: &str) -> Result<Vec<String>, String> {
    if !matcho_project(root) {
        return Err(t(
            "the gallery needs matcho views (ui = \"matcho\" in seha.toml)",
        ));
    }
    let c = load_contract(root)?;
    let Some(m) = c.models.0.get(model) else {
        return Err(tf(
            "unknown model %q (lode cut model %s ...)",
            &[&model, &model],
        ));
    };
    if !m.unit.is_empty() {
        return Err(tf(
            "model %s is served by unit %s: not supported by the gallery yet",
            &[&model, &m.unit],
        ));
    }
    let actions: Vec<String> = if write_needs_code(m) {
        vec!["index".into(), "show".into(), "delete".into()]
    } else {
        super::ACTIONS.iter().map(|a| a.to_string()).collect()
    };
    let read = vec![format!("gallery_{model}:read")];
    let write = vec![format!("gallery_{model}:write")];
    let scopes: BTreeMap<String, Vec<String>> = [
        ("index", &read),
        ("show", &read),
        ("create", &write),
        ("update", &write),
        ("delete", &write),
    ]
    .into_iter()
    .map(|(a, s)| (a.to_string(), s.clone()))
    .collect();
    let spec = ControllerSpec {
        name: format!("gallery_{model}s"),
        model: model.to_string(),
        page: true,
        path: format!("/gallery/{}s", model.replace('_', "-")),
        access: "session".into(),
        actions,
        scopes,
        view: Some(view),
        ..Default::default()
    };
    Journal::run(root, |j| {
        let mut files = controller_in(j, root, &spec)?;
        files.extend(access(j, root)?);
        for (rel, body) in [
            ("app/views/layouts/gallery.matcho", LAYOUT),
            ("public/gallery.css", CSS),
        ] {
            if !root.join(rel).exists() {
                j.create(rel, body)?;
                files.push(rel.to_string());
            }
        }
        Ok(files)
    })
}

/// Adds, once, the sign-in, sign-out and home pages, then rewrites the home
/// view with a link per gallery resource.
fn access(j: &mut Journal, root: &Path) -> Result<Vec<String>, String> {
    let mut files = Vec::new();
    if !load_contract(root)?.routes.contains_key("gallery.sign_in") {
        j.append_contract(ROUTES)?;
        for id in [
            "gallery.sign_in.out",
            "gallery.sign_in_send.out",
            "gallery.home.out",
            "gallery.sign_out.in",
            "gallery.sign_out.out",
        ] {
            let rel = format!("contract/schemas/{id}.json");
            j.create(&rel, &schema_file(id))?;
            files.push(rel);
        }
        j.create(
            "contract/schemas/gallery.sign_in_send.in.json",
            SIGN_IN_SCHEMA,
        )?;
        j.create("app/views/gallery/sign_in.matcho", SIGN_IN_VIEW)?;
        files.push("app/views/gallery/sign_in.matcho".into());
        for (rid, body) in [
            ("gallery.sign_in", PAGE_HANDLER),
            ("gallery.sign_in_send", SIGN_IN_HANDLER),
            ("gallery.home", PAGE_HANDLER),
            ("gallery.sign_out", SIGN_OUT_HANDLER),
        ] {
            files.push(handler_with(j, rid, body)?);
        }
    }
    let c = load_contract(root)?;
    let mut b = String::from(
        "<use layout=\"gallery\">\n<fill zone=\"title\">gallery</fill>\n<h1>gallery</h1>\n<ul class=\"models\">\n",
    );
    for rs in c
        .resources
        .iter()
        .filter(|r| r.name.starts_with("gallery_"))
    {
        b += &format!(
            "  <li><a href=\"/gallery/{}s\">{}</a></li>\n",
            rs.model.replace('_', "-"),
            rs.model
        );
    }
    b += &format!(
        "</ul>\n<form method=\"post\">\n  <button formaction=\"/gallery/sign-out\">{}</button>\n</form>\n",
        t("Sign out")
    );
    let rel = "app/views/gallery/home.matcho";
    if root.join(rel).exists() {
        j.rewrite(rel, &b)?;
    } else {
        j.create(rel, &b)?;
    }
    files.push(rel.into());
    Ok(files)
}

/// A secret field must be transformed, and a required readonly field without
/// default comes from code: the default actions cannot write such a model.
fn write_needs_code(m: &Model) -> bool {
    m.fields
        .iter()
        .any(|f| f.secret || (f.readonly && f.required && f.default.is_none()))
}

/// The fields shown in the list: at most five, never secret nor text.
fn listed(m: &Model) -> Vec<&Field> {
    m.fields
        .iter()
        .filter(|f| !f.secret && f.kind != "text")
        .take(5)
        .collect()
}

#[derive(Clone, Copy, PartialEq)]
enum From {
    Empty,
    Row,
    Form,
}

/// One labelled control per writable field, typed after the model.
fn fields(b: &mut String, m: &Model, from: From) {
    for f in m.fields.iter().filter(|f| !f.readonly) {
        let n = &f.name;
        let val = match from {
            From::Form => format!("{{ form.values.{n} }}"),
            From::Row => format!("{{ {n} }}"),
            From::Empty => String::new(),
        };
        let is = |v: &str| match from {
            From::Form => format!("form.values.{n} == \"{v}\""),
            From::Row if f.kind == "bool" => format!("{n} == {v}"),
            From::Row => format!("{n} == \"{v}\""),
            From::Empty => String::new(),
        };
        let req = if f.required { " required" } else { "" };
        *b += &format!("  <p><label>{n} ");
        if f.secret {
            *b += &format!("<input type=\"password\" name=\"{n}\"{req}>");
        } else if f.kind == "text" {
            *b += &format!("<textarea name=\"{n}\" rows=\"6\"{req}>{val}</textarea>");
        } else if f.kind == "bool" || f.kind == "enum" {
            let opts: Vec<String> = if f.kind == "bool" {
                vec!["false".into(), "true".into()]
            } else {
                f.values.clone()
            };
            *b += &format!("<select name=\"{n}\"{req}>");
            if f.kind == "enum" {
                *b += "<option value=\"\">-</option>";
            }
            for o in &opts {
                if from == From::Empty {
                    *b += &format!("<option value=\"{o}\">{o}</option>");
                } else {
                    *b += &format!(
                        "<if {}><option value=\"{o}\" selected>{o}</option><else><option value=\"{o}\">{o}</option></if>",
                        is(o)
                    );
                }
            }
            *b += "</select>";
        } else {
            let typ = if f.kind == "int" { "number" } else { "text" };
            let v = if val.is_empty() {
                String::new()
            } else {
                format!(" value=\"{val}\"")
            };
            *b += &format!("<input type=\"{typ}\" name=\"{n}\"{req}{v}>");
        }
        *b += "</label></p>\n";
        if from == From::Form {
            *b += &format!(
                "  <if form.errors.{n}><p class=\"error\">{{ form.messages.{n} }}</p></if>\n"
            );
        }
    }
}

fn view(s: &ControllerSpec, m: &Model, action: &str, want: &[String]) -> String {
    let has = |a: &str| want.iter().any(|w| w == a);
    let name = &m.name;
    let path = &s.path;
    let mut b = format!("<use layout=\"gallery\">\n<fill zone=\"title\">{name}</fill>\n");
    b += &format!("<nav class=\"crumbs\"><a href=\"{path}\">{name}</a></nav>\n");
    match action {
        "index" => {
            b += &format!("<h1>{name}</h1>\n");
            if has("create") {
                b += &format!(
                    "<details class=\"new\">\n<summary>{}</summary>\n<form method=\"post\" class=\"grid\">\n",
                    t("New")
                );
                fields(&mut b, m, From::Empty);
                b += &format!(
                    "  <p><button class=\"primary\">{}</button></p>\n</form>\n</details>\n",
                    t("Create")
                );
            }
            b += "<table>\n<thead><tr><th>id</th>";
            for f in listed(m) {
                b += &format!("<th>{}</th>", f.name);
            }
            b += &format!(
                "</tr></thead>\n<tbody>\n<each item in items>\n<tr><td class=\"mono\"><a href=\"{path}/{{ item.id }}\">{{ item.id }}</a></td>"
            );
            for f in listed(m) {
                b += &format!("<td>{{ item.{} }}</td>", f.name);
            }
            b += &format!(
                "</tr>\n<empty>\n<tr><td colspan=\"{}\" class=\"mute\">{}</td></tr>\n</each>\n</tbody>\n</table>\n",
                listed(m).len() + 1,
                t("No rows.")
            );
        }
        "show" => {
            b += "<h1 class=\"mono\">{ id }</h1>\n<dl>\n";
            for f in m.fields.iter().filter(|f| !f.secret) {
                b += &format!("  <dt>{n}</dt><dd>{{ {n} }}</dd>\n", n = f.name);
            }
            b += "</dl>\n";
            if has("update") {
                b += &format!(
                    "<h2>{}</h2>\n<form method=\"post\" class=\"grid\">\n",
                    t("Edit")
                );
                fields(&mut b, m, From::Row);
                b += &format!(
                    "  <p><button class=\"primary\">{}</button></p>\n</form>\n",
                    t("Save")
                );
            }
            if has("delete") {
                b += &format!(
                    "<details class=\"danger\">\n<summary>{d}</summary>\n<form method=\"post\">\n  <p>{q}</p>\n  <button formaction=\"{path}/{{ id }}/delete\">{d}</button>\n</form>\n</details>\n",
                    d = t("Delete"),
                    q = t("Delete this row? This cannot be undone.")
                );
            }
        }
        "create" | "update" => {
            b += &format!(
                "<h1>{name}</h1>\n<p class=\"error\">{}</p>\n<form method=\"post\" class=\"grid\">\n",
                t("Some fields are invalid.")
            );
            fields(&mut b, m, From::Form);
            b += &format!(
                "  <p><button class=\"primary\">{}</button></p>\n</form>\n",
                t("Save")
            );
        }
        _ => {
            b += &format!(
                "<h1>{name}</h1>\n<p class=\"error\">{}</p>\n",
                t("Not deleted.")
            )
        }
    }
    b
}
