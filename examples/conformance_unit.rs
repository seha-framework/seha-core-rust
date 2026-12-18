//! Unit used by the Go conformance suite; the socket comes from
//! SEHA_UNIT_SOCKET and the token from SEHA_UNIT_TOKEN.

use std::collections::BTreeMap;
use std::path::Path;
use std::process::ExitCode;

use seha_core::Value;
use seha_core::gateway::Fail;
use seha_core::schema::Schema;
use seha_core::unit::{Server, token_from_env};

fn obj(f: &[(&str, Value)]) -> Value {
    Value::Object(f.iter().map(|(k, v)| (k.to_string(), v.clone())).collect())
}

fn main() -> ExitCode {
    let run = || -> Result<(), String> {
        let mut u = Server::new(token_from_env()?);
        u.handle(
            "notes.show",
            |r| {
                let id = r.params.get("id").cloned().unwrap_or_default();
                let sub = r.subject.clone().map_or(Value::Null, Value::Str);
                Ok(obj(&[("id", Value::Str(id)), ("sub", sub)]))
            },
            None,
        );
        u.handle(
            "notes.fail",
            |_| Err(Fail::new("resource.not_found", "no note")),
            None,
        );
        u.handle("notes.bug", |_| panic!("db password=hunter2"), None);
        let schema = Schema::compile(
            br#"{"type":"object","additionalProperties":false,"required":["title"],
                "properties":{"title":{"type":"string","maxLength":5}}}"#,
        )
        .map_err(|e| e.to_string())?;
        u.handle(
            "notes.create",
            |r| {
                let title = r.input.get("title").cloned().unwrap_or(Value::Null);
                Ok(obj(&[("title", title)]))
            },
            Some(schema),
        );
        u.handle(
            "notes.slow",
            |_| {
                std::thread::sleep(std::time::Duration::from_millis(300));
                Ok(Value::Int(1))
            },
            None,
        );
        u.handle("notes.empty", |_| Ok(Value::Object(BTreeMap::new())), None);
        u.handle(
            "notes.paged",
            |r| {
                r.paginate("abc.def", 10);
                Ok(obj(&[("items", Value::Array(Vec::new()))]))
            },
            None,
        );
        let sock = std::env::var("SEHA_UNIT_SOCKET").map_err(|_| "SEHA_UNIT_SOCKET is not set")?;
        u.serve(Path::new(&sock))
    };
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("conformance_unit: {e}");
            ExitCode::FAILURE
        }
    }
}
