//! The schemas of the example projects compile with this core too.

use std::path::Path;

use seha_core::schema::Schema;

#[test]
fn example_schemas_compile() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/forum/contract/schemas");
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut n = 0;
    for e in entries.flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "json") {
            let raw = std::fs::read(&p).unwrap();
            Schema::compile(&raw).unwrap_or_else(|err| panic!("{}: {err}", p.display()));
            n += 1;
        }
    }
    assert!(n > 0, "no schema in {}", dir.display());
}

#[test]
fn example_contracts_load() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/forum");
    if !root.join("contract/routes.toml").is_file() {
        return;
    }
    let c = seha_core::contract::Contract::load(&root).unwrap_or_else(|e| panic!("{e}"));
    assert!(!c.routes.is_empty());
}

/// Emits each project found and compares with the files already in
/// contract/emitted/. Extra roots: SEHA_EMIT_ROOTS, separated by ':'.
#[test]
fn emitted_files_match() {
    let mut roots = vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/forum")];
    if let Ok(extra) = std::env::var("SEHA_EMIT_ROOTS") {
        roots.extend(
            extra
                .split(':')
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from),
        );
    }
    for root in roots {
        let dir = root.join("contract/emitted");
        if !dir.is_dir() {
            continue;
        }
        let manifest = seha_core::toml::load(&root.join("seha.toml")).unwrap();
        let project = manifest.get("project");
        let field = |k: &str, d: &str| {
            project
                .and_then(|p| p.get(k))
                .and_then(|v| v.as_str())
                .unwrap_or(d)
                .to_string()
        };
        let c = seha_core::contract::Contract::load(&root)
            .unwrap_or_else(|e| panic!("{}: {e}", root.display()));
        let api =
            seha_core::emit::openapi(&c, &field("name", ""), &field("version", "0.1.0")).unwrap();
        let ts = seha_core::emit::typescript(&c).unwrap();
        for (name, got) in [("openapi.json", api), ("client.d.ts", ts)] {
            let Ok(want) = std::fs::read_to_string(dir.join(name)) else {
                continue;
            };
            if got != want {
                let line = got
                    .lines()
                    .zip(want.lines())
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                panic!(
                    "{}/{name} differs at line {}:\n got: {:?}\nwant: {:?}",
                    root.display(),
                    line + 1,
                    got.lines().nth(line),
                    want.lines().nth(line)
                );
            }
        }
    }
}
