//! Serves a small notes project: cargo run --example notes -- <project root>

use std::path::PathBuf;

use seha_core::Value;
use seha_core::gateway::{Fail, Kernel, Options};

fn obj(f: &[(&str, Value)]) -> Value {
    Value::Object(f.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn main() {
    let root = PathBuf::from(std::env::args().nth(1).unwrap_or_else(|| ".".into()));
    let mut k = match Kernel::boot(Options::new(&root)) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };
    k.handle("notes.list", |c| {
        let n = c.query.get("limit").and_then(Value::as_int).unwrap_or(2);
        let items = (0..n).map(|i| Value::from(format!("note {i}"))).collect();
        Ok(obj(&[("items", Value::Array(items))]))
    });
    k.handle("notes.show", |c| match c.params["id"].as_str() {
        "1" => Ok(obj(&[("id", Value::Int(1)), ("title", Value::from("one"))])),
        _ => Err(Fail::new("resource.not_found", "")),
    });
    k.handle("notes.add", |c| {
        let title = c.input.as_ref().and_then(|v| v.get("title")).cloned();
        Ok(obj(&[
            ("id", Value::Int(2)),
            ("title", title.unwrap_or(Value::Null)),
        ]))
    });
    k.handle("notes.remove", |_| Ok(obj(&[("id", Value::Int(1))])));
    if k.contract()
        .routes
        .values()
        .any(|r| r.handler == "home.show")
    {
        k.handle("home.show", |_| {
            Ok(obj(&[("title", Value::from("<Notes>"))]))
        });
    }
    if let Err(e) = k.serve() {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
