//! The view cases shared by every core (spec/conformance/views).

use std::path::Path;

use seha_core::Value;
use seha_core::matcho::{Set, Use};
use seha_core::schema::Schema;

fn run_case(dir: &Path) -> Result<(), String> {
    let meta = seha_core::json::decode(&std::fs::read(dir.join("case.json")).unwrap()).unwrap();
    let field = |k: &str| {
        meta.get(k)
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string()
    };
    let (view, csrf, fails) = (field("view"), field("csrf"), field("fails"));
    let models = seha_core::model::Set::load(dir).unwrap();
    let set = Set::load_models(&dir.join("views"), Some(&models));
    if fails == "compile" {
        return match set {
            Ok(_) => Err("compiled, want a refusal".into()),
            Err(_) => Ok(()),
        };
    }
    let set = set.map_err(|e| e.to_string())?;
    let load = |name: String| {
        (!name.is_empty())
            .then(|| Schema::compile(&std::fs::read(dir.join(name)).unwrap()).unwrap())
    };
    let (output, input) = (load(field("output")), load(field("input")));
    if output.is_some() || input.is_some() {
        let r = set.check(
            &view,
            &[Use {
                output: output.as_ref(),
                input: input.as_ref(),
            }],
        );
        if fails == "check" {
            return match r {
                Ok(()) => Err("check passed, want a refusal".into()),
                Err(_) => Ok(()),
            };
        }
        r.map_err(|e| e.to_string())?;
    }
    let data = seha_core::json::decode(&std::fs::read(dir.join("data.json")).unwrap()).unwrap();
    let got = set.render(&view, data.as_object().unwrap(), &csrf);
    if fails == "render" {
        return match got {
            Ok(h) => Err(format!("rendered {h:?}, want an error")),
            Err(_) => Ok(()),
        };
    }
    let got = got.map_err(|e| e.to_string())?;
    let want = std::fs::read_to_string(dir.join("expected.html")).unwrap();
    if got != want {
        return Err(format!("got:\n{got}\nwant:\n{want}"));
    }
    Ok(())
}

#[test]
fn conformance() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/views");
    let mut names: Vec<_> = std::fs::read_dir(&root)
        .unwrap()
        .flatten()
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no case in {}", root.display());
    let failures: Vec<String> = names
        .iter()
        .filter_map(|n| run_case(&root.join(n)).err().map(|e| format!("{n}: {e}")))
        .collect();
    assert!(
        failures.is_empty(),
        "{} of {} cases failed:\n{}",
        failures.len(),
        names.len(),
        failures.join("\n")
    );
}
