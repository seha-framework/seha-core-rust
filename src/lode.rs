//! lode for the Rust core. A Rust project calls `seha_core::lode::main` from
//! its own `lode` binary, so `lode run` starts the project's `app` binary.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use crate::config::{Config, ENVS};
use crate::contract::{Access, Contract, Error as ContractError};
use crate::i18n::{self, t, tf};
use crate::{emit, toml, vault};

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn find_root() -> Option<PathBuf> {
    let mut dir = std::env::current_dir().ok()?;
    loop {
        if dir.join("seha.toml").is_file() {
            return Some(dir);
        }
        if !dir.pop() {
            return None;
        }
    }
}

fn indent(e: &dyn std::fmt::Display) -> String {
    e.to_string()
        .lines()
        .map(|l| format!("  {l}"))
        .collect::<Vec<_>>()
        .join("\n")
}

fn usage() {
    print!(
        "{}",
        tf(
            "lode %s — local SEHA CLI (Rust core)\n\n  lode run [--port N]           local server (SEHA_ENV=local by default)\n  lode routes                   routes and their access level\n  lode contract:check [--env E] checks config and contract (default: local, test, prod)\n  lode contract:emit [--openapi] [--ts] [--check]\n                                writes contract/emitted/openapi.json and client.d.ts\n  lode vault:seal NAME [--remove] secret read without echo, encrypted in config/vault.sealed\n  lode vault:open [NAME]        secret names, or the value of one secret\n  lode vault:rotate             new vault key, secrets re-encrypted\n  lode assay [--offline] [--strict]\n                                audit: contract, config, SQL, secrets, dependencies, crypto\n  lode sift [--all]             empties var/cache (and var/tmp with --all)\n  lode keys:rotate              new signing key; removes keys replaced more than 2 h ago\n  lode account:new --email E [--scopes a:b,c:d]\n                                creates an account; password read without echo\n  lode db:create                creates the database when missing (MySQL; refused in prod)\n  lode quarry [--port N]        database console on 127.0.0.1 (refused in prod)\n  lode strata:new <name>        new stratum in data/strata/\n  lode strata:lay [--to id] [--dry-run] [--accept-non-atomic]\n                                lays pending strata\n  lode strata:lift [--steps n | --batch] [--dry-run] [--confirm database]\n                                lifts the last strata\n  lode strata:core              state of the strata\n  lode strata:sql <id>          generated SQL, not executed\n  lode deposit [name...] [--seed N]\n                                inserts the data of data/deposits (prod: reference data only)\n  lode cut route <id> --method M --path P --access A [...]\n                                adds a route, its schemas and its handler\n  lode cut handler <id>         creates the handler of an existing route\n  lode cut model <name> --field name:type[:option...] [...]\n                                declares a model and its first stratum\n  lode cut controller <resource> [--model m] [--page] [...]\n                                adds a resource, its controller and its views\n  lode cut gallery <model>      administration pages of a model (matcho views)\n  lode haul [--once]            run the jobs of contract/jobs.toml (worker)\n  lode haul:failed              failed jobs\n  lode haul:retry <id> | --all  put failed jobs back in the queue\n  lode haul:stratum             stratum that creates the job tables\n  lode shift                    send the jobs of contract/shift.toml when due\n  lode shift:list               scheduled tasks and their next slot\n  lode version\n",
            &[&VERSION]
        )
    );
}

pub fn main() -> ExitCode {
    let root = find_root();
    i18n::set_locale(root.as_deref().map_or_else(i18n::system, i18n::project));
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(cmd) = args.first().map(String::as_str) else {
        usage();
        return ExitCode::from(2);
    };
    if matches!(cmd, "help" | "-h" | "--help") {
        usage();
        return ExitCode::SUCCESS;
    }
    if cmd == "version" {
        println!("lode {VERSION} (seha-core-rust)");
        return ExitCode::SUCCESS;
    }
    let Some(root) = root else {
        eprintln!(
            "lode: {}",
            t("seha.toml not found: run lode from a SEHA project")
        );
        return ExitCode::from(1);
    };
    let rest = &args[1..];
    if !cmd.starts_with("vault:") {
        if let Err(e) = crate::vault::apply(&root, env_or_local() == "local") {
            eprintln!("lode: {e}");
            return ExitCode::from(1);
        }
    }
    let code = match cmd {
        "vault:seal" => vault_seal(&root, rest),
        "vault:open" => vault_open(&root, rest),
        "vault:rotate" => vault_rotate(&root, rest),
        "run" => run(&root, rest),
        "keys:rotate" => rotate(&root),
        "routes" => routes(&root),
        "contract:check" => check(&root, rest),
        "contract:emit" => emit_files(&root, rest),
        "strata:new" => strata_new(&root, rest),
        "strata:lay" | "strata:lift" | "strata:core" | "strata:sql" => strata_cmd(&root, cmd, rest),
        "account:new" => account_new(&root, rest),
        "db:create" => db_create(&root, rest),
        "quarry" => quarry(&root, rest),
        "deposit" => deposit(&root, rest),
        "cut" => cut(&root, rest),
        "sift" => sift(&root, rest),
        "assay" => assay(&root, rest),
        "haul" | "haul:stratum" | "haul:failed" | "haul:retry" | "shift" | "shift:list" => {
            haul_cmd(&root, cmd, rest)
        }
        _ => {
            eprint!("{}", tf("lode: unknown command %q\n", &[&cmd]));
            2
        }
    };
    ExitCode::from(code)
}

fn routes(root: &Path) -> u8 {
    let c = match Contract::load(root) {
        Ok(c) => c,
        Err(e) => {
            eprint!("{}", tf("lode routes:\n%s\n", &[&indent(&e)]));
            return 1;
        }
    };
    let head = t("ID\tMETHOD\tPATH\tACCESS\tRATE");
    let mut rows: Vec<Vec<String>> = vec![head.split('\t').map(str::to_string).collect()];
    for r in c.routes.values() {
        let mut access = r.access.as_str().to_string();
        if r.access == Access::Scope {
            access += &format!(" {}", r.scopes.join(","));
        }
        let rate = r.rate.map_or("-".to_string(), |r| r.to_string());
        rows.push(vec![
            r.id.clone(),
            r.method.clone(),
            r.path.clone(),
            access,
            rate,
        ]);
    }
    let widths: Vec<usize> = (0..5)
        .map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0))
        .collect();
    for row in rows {
        let mut line = String::new();
        for (i, cell) in row.iter().enumerate() {
            line.push_str(cell);
            if i < 4 {
                line.push_str(&" ".repeat(widths[i] - cell.chars().count() + 3));
            }
        }
        println!("{line}");
    }
    0
}

fn check(root: &Path, args: &[String]) -> u8 {
    let envs: Vec<&str> = match args {
        [] => ENVS.to_vec(),
        [flag, e] if flag == "--env" && ENVS.contains(&e.as_str()) => vec![e.as_str()],
        _ => {
            eprintln!(
                "{}",
                t("usage: lode contract:check [--env local|test|prod]")
            );
            return 2;
        }
    };
    let mut code = 0;
    match Contract::load(root).and_then(|c| check_views(root, &c)) {
        Ok(()) => println!("{}", t("contract    ok")),
        Err(e) => {
            print!("{}", tf("contract    FAILED\n%s\n", &[&indent(&e)]));
            code = 1;
        }
    }
    for e in envs {
        match Config::load(root, e) {
            Ok(_) => println!("config {e:<5} ok"),
            Err(err) => {
                print!(
                    "{}",
                    t("config %-5s FAILED\n%s\n")
                        .replacen("%-5s", &format!("{e:<5}"), 1)
                        .replacen("%s", &indent(&err), 1)
                );
                code = 1;
            }
        }
    }
    code
}

/// Checks app/views against the page routes, when the contract has any, and
/// each model against the table its strata build.
fn check_views(root: &Path, c: &Contract) -> Result<(), ContractError> {
    crate::haul::load(root).map_err(ContractError)?;
    if crate::typed::is_rust_project(root) {
        let stale = crate::typed::stale(root, &c.models);
        if !stale.is_empty() {
            return Err(ContractError(tf(
                "generated model code is out of date: %s (run ./lode cut model <name> --sync)",
                &[&stale.join(", ")],
            )));
        }
    }
    if !c.models.0.is_empty() {
        let all = crate::strata::load(root).map_err(ContractError)?;
        let msgs = crate::agree::check(&c.models, &all);
        if !msgs.is_empty() {
            return Err(ContractError(msgs.join("\n")));
        }
    }
    crate::matcho::load_project(root, c)
        .map(|_| ())
        .map_err(ContractError)
}

fn emit_files(root: &Path, args: &[String]) -> u8 {
    let (mut api, mut ts, mut only_check) = (false, false, false);
    for a in args {
        match a.as_str() {
            "--openapi" => api = true,
            "--ts" => ts = true,
            "--check" => only_check = true,
            _ => {
                eprintln!(
                    "{}",
                    t("usage: lode contract:emit [--openapi] [--ts] [--check]")
                );
                return 2;
            }
        }
    }
    if !api && !ts {
        (api, ts) = (true, true);
    }
    let manifest = match toml::load(&root.join("seha.toml")) {
        Ok(m) => m,
        Err(e) => {
            eprint!("{}", tf("lode contract:emit: %v\n", &[&e]));
            return 1;
        }
    };
    let field = |k: &str, d: &str| {
        manifest
            .get("project")
            .and_then(|p| p.get(k))
            .and_then(|v| v.as_str())
            .unwrap_or(d)
            .to_string()
    };
    let c = match Contract::load(root) {
        Ok(c) => c,
        Err(e) => {
            eprint!(
                "{}",
                tf("lode contract:emit: invalid contract\n%s\n", &[&indent(&e)])
            );
            return 1;
        }
    };
    let mut files = Vec::new();
    if api {
        files.push((
            "openapi.json",
            emit::openapi(&c, &field("name", ""), &field("version", "0.1.0")),
        ));
    }
    if ts {
        files.push(("client.d.ts", emit::typescript(&c)));
    }
    let mut stale = false;
    for (name, body) in files {
        let body = match body {
            Ok(b) => b,
            Err(e) => {
                eprint!("{}", tf("lode contract:emit: %v\n", &[&e]));
                return 1;
            }
        };
        let rel = format!("contract/emitted/{name}");
        let path = root.join(&rel);
        if only_check {
            let ok = std::fs::read_to_string(&path).is_ok_and(|cur| cur == body);
            stale |= !ok;
            let msg = if ok {
                "%-32s up to date\n"
            } else {
                "%-32s out of date\n"
            };
            print!("{}", t(msg).replacen("%-32s", &format!("{rel:<32}"), 1));
            continue;
        }
        if let Err(e) = write_atomic(&path, &body) {
            eprint!("{}", tf("lode contract:emit: %v\n", &[&e]));
            return 1;
        }
        println!("{rel:<32} {} routes", c.routes.len());
    }
    if stale {
        eprintln!(
            "{}",
            t("lode contract:emit: run again without --check to regenerate")
        );
        return 1;
    }
    0
}

fn write_atomic(path: &Path, body: &str) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().expect("file in a folder");
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!(
        ".emit-{}-{}",
        std::process::id(),
        path.file_name().and_then(|n| n.to_str()).unwrap_or("x")
    ));
    let res = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp)?;
        f.write_all(body.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

fn quarry(root: &Path, args: &[String]) -> u8 {
    let mut port = 0u16;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match (a.as_str(), it.next()) {
            ("--port", Some(v)) => match v.parse::<u16>() {
                Ok(p) if p >= 1024 => port = p,
                _ => {
                    eprint!(
                        "{}",
                        t("lode quarry: --port expects a number from 1024 to 65535\n")
                    );
                    return 2;
                }
            },
            _ => {
                eprint!("{}", t("usage: lode quarry [--port N]\n"));
                return 2;
            }
        }
    }
    let env = env_or_local();
    if env == "prod" {
        eprint!("{}", t("lode quarry: refused in production\n"));
        return 1;
    }
    let opened = Config::load(root, &env)
        .map_err(|e| e.to_string())
        .and_then(|cfg| crate::data::open_project(root, &cfg));
    let db = match opened {
        Ok(db) => db,
        Err(e) => {
            eprint!("{}", tf("lode quarry: %v\n", &[&e]));
            return 1;
        }
    };
    let driver = db.driver();
    let (q, listener, link) = match crate::quarry::Quarry::bind(db, port) {
        Ok(x) => x,
        Err(e) => {
            eprint!("{}", tf("lode quarry: %v\n", &[&e]));
            return 1;
        }
    };
    print!(
        "{}",
        tf(
            "quarry  %s (%s, env %s)\nopen    %s\nThe link works once and only on this machine. Ctrl+C stops the console.\n",
            &[&q.database(), &driver, &env, &link]
        )
    );
    let _ = std::io::Write::flush(&mut std::io::stdout());
    match q.serve(listener) {
        Ok(()) => 0,
        Err(e) => {
            eprint!("{}", tf("lode quarry: %v\n", &[&e]));
            1
        }
    }
}

fn db_create(root: &Path, args: &[String]) -> u8 {
    if !args.is_empty() {
        eprintln!("{}", t("usage: lode db:create"));
        return 2;
    }
    let env = env_or_local();
    if env == "prod" {
        eprint!("{}", t("lode: db:create is refused in production\n"));
        return 1;
    }
    let cfg = match Config::load(root, &env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lode db:create: {e}");
            return 1;
        }
    };
    let created = match cfg.str("database", "driver") {
        "mysql" => {
            let url = match cfg.str("database", "url_env") {
                "" => cfg.str("database", "url").to_string(),
                var => crate::vault::var(var)
                    .filter(|v| !v.is_empty())
                    .unwrap_or_else(|| cfg.str("database", "url").to_string()),
            };
            crate::my::create_database(&url)
        }
        "sqlite" => crate::data::open_project(root, &cfg).map(|_| false),
        d => Err(tf(
            "db:create supports mysql and sqlite; create the %s database with its own tools",
            &[&d],
        )),
    };
    match created {
        Ok(true) => print!("{}", t("database created\n")),
        Ok(false) => print!("{}", t("database already present\n")),
        Err(e) => {
            eprintln!("lode db:create: {e}");
            return 1;
        }
    }
    0
}

fn env_or_local() -> String {
    match std::env::var("SEHA_ENV") {
        Ok(e) if !e.is_empty() => e,
        _ => "local".to_string(),
    }
}

fn key_dir(root: &Path, env: &str) -> Result<PathBuf, String> {
    let cfg = Config::load(root, env).map_err(|e| e.to_string())?;
    let dir = Path::new(cfg.str("tokens", "key_dir"));
    Ok(if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        root.join(dir)
    })
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn rotate(root: &Path) -> u8 {
    let done =
        key_dir(root, &env_or_local()).and_then(|dir| crate::auth::keys::rotate(&dir, now_secs()));
    match done {
        Ok((kid, removed)) => {
            print!("{}", tf("active key   %s\n", &[&kid]));
            for r in removed {
                print!("{}", tf("removed key  %s\n", &[&r]));
            }
            println!("{}", t("restart the server to load the new key"));
            0
        }
        Err(e) => {
            eprint!("{}", tf("lode keys:rotate: %v\n", &[&e]));
            1
        }
    }
}

/// Checks configuration, contract and views, creates the first signing key
/// in the local environment, then hands over to the project's `app` binary.
fn run(root: &Path, args: &[String]) -> u8 {
    let mut port = None;
    let mut i = 0;
    while i < args.len() {
        if args[i] != "--port" {
            eprint!("{}", tf("lode run: unexpected argument %q\n", &[&args[i]]));
            return 2;
        }
        let Some(v) = args.get(i + 1) else {
            eprintln!("{}", t("lode run: --port without a value"));
            return 2;
        };
        match v.parse::<u16>() {
            Ok(n) if n >= 1 => port = Some(n),
            _ => {
                eprint!("{}", tf("lode run: invalid port %q\n", &[v]));
                return 2;
            }
        }
        i += 2;
    }
    let env = env_or_local();
    let mut errs = Vec::new();
    if let Err(e) = Config::load(root, &env) {
        errs.push(e.to_string());
    }
    if let Err(e) = Contract::load(root).and_then(|c| check_views(root, &c)) {
        errs.push(e.to_string());
    }
    if !errs.is_empty() {
        eprint!(
            "{}",
            tf("lode run: start refused\n%v\n", &[&errs.join("\n")])
        );
        return 1;
    }
    if env == "local" {
        let created = key_dir(root, &env).and_then(|dir| match crate::auth::keys::load(&dir) {
            Err(e) if e == crate::auth::keys::no_key() => {
                crate::auth::keys::rotate(&dir, now_secs()).map(|(kid, _)| Some(kid))
            }
            Err(e) => Err(e),
            Ok(_) => Ok(None),
        });
        match created {
            Ok(Some(kid)) => eprint!("{}", tf("lode: signing key created (%s)\n", &[&kid])),
            Ok(None) => {}
            Err(e) => {
                eprint!("{}", tf("lode run: %v\n", &[&e]));
                return 1;
            }
        }
    }
    if !root.join("Cargo.toml").is_file() {
        eprint!(
            "{}",
            tf(
                "lode run: %v\n",
                &[&t(
                    "Cargo.toml not found: lode run starts the app binary of a Rust project"
                )]
            )
        );
        return 1;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = std::process::Command::new(cargo);
    cmd.args(["run", "--quiet", "--bin", "app"])
        .current_dir(root)
        .env("SEHA_ENV", &env)
        .envs(crate::vault::secrets());
    if let Some(p) = port {
        cmd.env("SEHA_PORT", p.to_string());
    }
    let units = match start_units(root, &env) {
        Ok(u) => u,
        Err(e) => {
            eprint!("{}", tf("lode run: %v\n", &[&e]));
            return 1;
        }
    };
    if units.is_empty() {
        return launch(cmd);
    }
    cmd.env("SEHA_UNIT_TOKEN", &units[0].1);
    let code = match tethered(&cmd).spawn().and_then(|mut c| {
        // wait() would close the tether first.
        let _tether = c.stdin.take();
        c.wait()
    }) {
        Ok(s) => s.code().map_or(1, |c| u8::try_from(c).unwrap_or(1)),
        Err(e) => {
            eprint!("{}", tf("lode run: %v\n", &[&e]));
            1
        }
    };
    for (mut child, _) in units {
        let _ = child.kill();
        let _ = child.wait();
    }
    code
}

/// Wraps cmd so that the process stops when lode goes away, however lode
/// ends: the shell holds a pipe from lode and kills the process once it closes.
#[cfg(unix)]
fn tethered(cmd: &Command) -> Command {
    const SCRIPT: &str = "exec 3<&0\n\
\"$@\" </dev/null 3<&- & p=$!\n\
(read _ <&3; kill $p 2>/dev/null) &\n\
r=$!\n\
wait $p; s=$?\n\
kill $r 2>/dev/null\n\
exit $s\n";
    let mut t = Command::new("/bin/sh");
    t.arg("-c")
        .arg(SCRIPT)
        .arg("seha")
        .arg(cmd.get_program())
        .args(cmd.get_args())
        .stdin(std::process::Stdio::piped());
    if let Some(d) = cmd.get_current_dir() {
        t.current_dir(d);
    }
    for (k, v) in cmd.get_envs() {
        match v {
            Some(v) => t.env(k, v),
            None => t.env_remove(k),
        };
    }
    t
}

#[cfg(not(unix))]
fn tethered(cmd: &Command) -> Command {
    let mut t = Command::new(cmd.get_program());
    t.args(cmd.get_args());
    if let Some(d) = cmd.get_current_dir() {
        t.current_dir(d);
    }
    for (k, v) in cmd.get_envs() {
        match v {
            Some(v) => t.env(k, v),
            None => t.env_remove(k),
        };
    }
    t
}

fn stop(children: Vec<(std::process::Child, String)>) {
    for (mut c, _) in children {
        let _ = c.kill();
        let _ = c.wait();
    }
}

/// Builds the Go or Rust unit of units/<name>/ and returns its binary, so the
/// unit starts without the toolchain checking the build again.
fn build_unit(root: &Path, name: &str, lang: &str) -> Result<PathBuf, String> {
    let dir = root.join("units").join(name);
    let failed = || tf("unit %s: build failed", &[&name]);
    if lang == "go" {
        let exe = root.join("var/run").join(format!("{name}.bin"));
        let ok = std::process::Command::new("go")
            .args(["build", "-o"])
            .arg(&exe)
            .arg(".")
            .current_dir(&dir)
            .status()
            .is_ok_and(|s| s.success());
        return if ok { Ok(exe) } else { Err(failed()) };
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let out = std::process::Command::new(cargo)
        .args([
            "build",
            "--quiet",
            "--message-format=json-render-diagnostics",
            "--manifest-path",
        ])
        .arg(dir.join("Cargo.toml"))
        .current_dir(root)
        .stderr(std::process::Stdio::inherit())
        .output()
        .map_err(|_| failed())?;
    if !out.status.success() {
        return Err(failed());
    }
    let mut exe = None;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        if let Ok(m) = crate::json::decode(line.as_bytes()) {
            if m.get("reason").and_then(crate::Value::as_str) == Some("compiler-artifact") {
                if let Some(e) = m.get("executable").and_then(crate::Value::as_str) {
                    exe = Some(PathBuf::from(e));
                }
            }
        }
    }
    exe.ok_or_else(failed)
}

/// Starts the units of seha.toml other than the gateway (PHP, Python, or Go
/// and Rust once built), each
/// on its owner-only socket with a fresh shared token, and waits for their
/// sockets. Returns the children with the token.
fn start_units(root: &Path, env: &str) -> Result<Vec<(std::process::Child, String)>, String> {
    let (declared, me) = crate::unit::project_units(root)?;
    let others: Vec<_> = declared.into_iter().filter(|(n, _)| *n != me).collect();
    if others.is_empty() {
        return Ok(Vec::new());
    }
    let mut b = [0u8; 32];
    crate::gateway::support::random(&mut b);
    let token = crate::auth::codec::url_encode(&b);
    let cfg = Config::load(root, env).map_err(|e| e.to_string())?;
    let url = match cfg.str("database", "url_env") {
        "" => cfg.str("database", "url").to_string(),
        var => crate::vault::var(var).unwrap_or_default(),
    };
    let timeout_ms = (cfg.dur("database", "statement_timeout") * 1000.0) as i64;
    let run = root.join("var/run");
    std::fs::create_dir_all(&run).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&run, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(|e| e.to_string())?;
    let mut children: Vec<(std::process::Child, String)> = Vec::new();
    let mut socks = Vec::new();
    for (name, lang) in others {
        let dir = root.join("units").join(&name);
        let mut c = match lang.as_str() {
            "python" => {
                let mut c = std::process::Command::new("python3");
                c.arg("-I").arg(dir.join("main.py"));
                c
            }
            "php" => {
                let mut c = std::process::Command::new("php");
                c.arg(dir.join("main.php"));
                c
            }
            "go" | "rust" => {
                let exe = match build_unit(root, &name, &lang) {
                    Ok(e) => e,
                    Err(e) => {
                        stop(children);
                        return Err(e);
                    }
                };
                let mut c = std::process::Command::new(exe);
                c.current_dir(root);
                c
            }
            _ => {
                stop(children);
                return Err(tf(
                    "unit %s: lode run does not start %s units",
                    &[&name, &lang],
                ));
            }
        };
        let sock = crate::unit::socket_path(root, &name);
        let _ = std::fs::remove_file(&sock);
        if lang == "python" || lang == "php" {
            c.current_dir(&dir);
        }
        c.env("SEHA_UNIT_TOKEN", &token)
            .env("SEHA_UNIT_SOCKET", &sock)
            .env("SEHA_UNIT_NAME", &name)
            .env("SEHA_ENV", env)
            .env("SEHA_DB_DRIVER", cfg.str("database", "driver"))
            .env("SEHA_DB_URL", &url)
            .env("SEHA_DB_TIMEOUT_MS", timeout_ms.to_string())
            .envs(crate::vault::secrets());
        let child = tethered(&c)
            .spawn()
            .map_err(|_| tf("unit %s did not start", &[&name]))?;
        children.push((child, token.clone()));
        socks.push((name, sock));
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    for (i, (name, sock)) in socks.iter().enumerate() {
        while !sock.exists() {
            let exited = matches!(children[i].0.try_wait(), Ok(Some(_)));
            if exited || std::time::Instant::now() > deadline {
                stop(children);
                return Err(tf("unit %s did not start", &[name]));
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
    Ok(children)
}

#[cfg(unix)]
fn launch(mut cmd: std::process::Command) -> u8 {
    use std::os::unix::process::CommandExt;
    let e = cmd.exec();
    eprint!("{}", tf("lode run: %v\n", &[&e]));
    1
}

#[cfg(not(unix))]
fn launch(mut cmd: std::process::Command) -> u8 {
    match cmd.status() {
        Ok(s) => s.code().map_or(1, |c| u8::try_from(c).unwrap_or(1)),
        Err(e) => {
            eprint!("{}", tf("lode run: %v\n", &[&e]));
            1
        }
    }
}

fn strata_cmd(root: &Path, cmd: &str, args: &[String]) -> u8 {
    let all = match crate::strata::load(root) {
        Ok(a) => a,
        Err(e) => {
            eprintln!("lode {cmd}: {e}");
            return 1;
        }
    };
    let env = env_or_local();
    let cfg = match Config::load(root, &env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lode {cmd}: {e}");
            return 1;
        }
    };
    if cmd == "strata:sql" {
        let Some(id) = args.first() else {
            eprintln!("{}", t("usage: lode strata:sql <id>"));
            return 2;
        };
        let Some(s) = all.iter().find(|s| &s.id == id) else {
            eprint!("{}", tf("lode strata:sql: unknown stratum %q\n", &[id]));
            return 1;
        };
        return match crate::strata::compile(s, cfg.str("database", "driver")) {
            Ok((up, down)) => {
                println!("-- up");
                for q in up {
                    println!("{q};");
                }
                match down {
                    Some(d) => {
                        println!("-- down");
                        for q in d {
                            println!("{q};");
                        }
                    }
                    None => println!("{}", t("\n-- down: not reversible")),
                }
                0
            }
            Err(e) => {
                eprintln!("lode strata:sql: {e}");
                1
            }
        };
    }
    let mut to = String::new();
    let mut confirm = String::new();
    let (mut dry, mut batch, mut steps, mut accept) = (false, false, 1usize, false);
    let mut i = 0;
    while i < args.len() {
        let a = args[i].as_str();
        let next = args.get(i + 1).filter(|_| cmd != "strata:core");
        match (cmd, a) {
            (_, "--dry-run") if cmd != "strata:core" => dry = true,
            (_, "--accept-non-atomic") if cmd != "strata:core" => accept = true,
            ("strata:lay", "--to") if next.is_some() => {
                to = next.cloned().unwrap_or_default();
                i += 1;
            }
            ("strata:lift", "--batch") => batch = true,
            ("strata:lift", "--steps") if next.is_some() => {
                match next
                    .and_then(|n| n.parse::<usize>().ok())
                    .filter(|n| (1..=1000).contains(n))
                {
                    Some(n) => steps = n,
                    None => {
                        eprintln!(
                            "{}",
                            t("lode strata:lift: --steps expects an integer from 1 to 1000")
                        );
                        return 2;
                    }
                }
                i += 1;
            }
            ("strata:lift", "--confirm") if next.is_some() => {
                confirm = next.cloned().unwrap_or_default();
                i += 1;
            }
            _ => {
                eprintln!(
                    "{}",
                    match cmd {
                        "strata:lay" => t("usage: lode strata:lay [--to <id>] [--dry-run]"),
                        "strata:lift" => t(
                            "usage: lode strata:lift [--steps n | --batch] [--dry-run] [--confirm <database>]"
                        ),
                        _ => t("usage: lode strata:core"),
                    }
                );
                return 2;
            }
        }
        i += 1;
    }
    let db = match crate::data::open_project(root, &cfg) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("lode {cmd}: {e}");
            return 1;
        }
    };
    if cmd != "strata:core" && !dry && db.driver() == "mysql" {
        if env == "prod" && !accept {
            eprint!(
                "{}",
                tf(
                    "lode: %s cannot roll back a stratum that fails halfway; add --accept-non-atomic to run it in production\n",
                    &[&db.driver()]
                )
            );
            return 1;
        }
        eprint!(
            "{}",
            tf(
                "lode: note: %s cannot roll back a stratum that fails halfway\n",
                &[&db.driver()]
            )
        );
    }
    if cmd == "strata:core" {
        let rows = match crate::strata::status(db.as_ref(), &all) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("lode {cmd}: {e}");
                return 1;
            }
        };
        let mut table = vec![t("STRATUM\tSTATE\tBATCH\tLAID AT")];
        let mut code = 0;
        for s in rows {
            let sums: BTreeMap<&str, &str> = all
                .iter()
                .map(|x| (x.id.as_str(), x.checksum.as_str()))
                .collect();
            table.push(match &s.applied {
                Some(a) if s.missing => {
                    code = 1;
                    tf("%s\tmissing from disk\t%d\t%s\n", &[&s.id, &a.batch, &a.at])
                }
                None => tf("%s\tpending\t-\t-\n", &[&s.id]),
                Some(a) if sums.get(s.id.as_str()) != Some(&a.checksum.as_str()) => {
                    code = 1;
                    tf(
                        "%s\tchanged after laying\t%d\t%s\n",
                        &[&s.id, &a.batch, &a.at],
                    )
                }
                Some(a) => tf("%s\tlaid\t%d\t%s\n", &[&s.id, &a.batch, &a.at]),
            });
        }
        print!("{}", columns(&table));
        return code;
    }
    if cmd == "strata:lift" && env == "prod" && !dry {
        let name = match db.name() {
            Ok(n) => n,
            Err(e) => {
                eprintln!("lode {cmd}: {e}");
                return 1;
            }
        };
        if confirm != name {
            eprint!(
                "{}",
                tf(
                    "lode strata:lift: in prod, confirm with --confirm %s\n",
                    &[&name]
                )
            );
            return 1;
        }
    }
    let (done, verb) = if cmd == "strata:lift" {
        (
            crate::strata::lift(db.as_ref(), &all, steps, batch, dry),
            t("lifted "),
        )
    } else {
        (
            crate::strata::lay(db.as_ref(), &all, &to, dry),
            t("laid   "),
        )
    };
    match done {
        Ok(steps) => {
            if steps.is_empty() {
                println!("{}", t("nothing to do"));
            }
            for (id, sql) in steps {
                if dry {
                    print!("-- {id}\n{};\n\n", sql.join(";\n\n"));
                } else {
                    println!("{verb}  {id}");
                }
            }
            0
        }
        Err(e) => {
            eprintln!("lode {cmd}: {e}");
            1
        }
    }
}

/// Aligns tab-separated lines as Go's tabwriter does with a padding of 3.
fn columns(lines: &[String]) -> String {
    let rows: Vec<Vec<&str>> = lines
        .iter()
        .map(|l| l.trim_end_matches('\n').split('\t').collect())
        .collect();
    let mut widths = Vec::new();
    for r in &rows {
        for (i, c) in r.iter().enumerate().take(r.len().saturating_sub(1)) {
            if widths.len() <= i {
                widths.push(0);
            }
            widths[i] = widths[i].max(c.chars().count());
        }
    }
    let mut out = String::new();
    for r in rows {
        for (i, c) in r.iter().enumerate() {
            out.push_str(c);
            if i + 1 < r.len() {
                out.push_str(&" ".repeat(widths[i] - c.chars().count() + 3));
            }
        }
        out.push('\n');
    }
    out
}

/// Creates data/strata/<UTC time>_<name>/strata.toml.
fn strata_new(root: &Path, args: &[String]) -> u8 {
    static NAME: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new("^[a-z][a-z0-9_]{0,79}$").unwrap());
    if args.len() != 1 || !NAME.is_match(&args[0]) {
        eprintln!(
            "{}",
            t("usage: lode strata:new <name> (lowercase letters, digits, _)")
        );
        return 2;
    }
    let ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as i64;
    let st = crate::repo::stamp(ns);
    let id = format!(
        "{}{}{}_{}{}{}_{}",
        &st[0..4],
        &st[5..7],
        &st[8..10],
        &st[11..13],
        &st[14..16],
        &st[17..19],
        args[0]
    );
    let rel = format!("{}/{id}", crate::strata::DIR);
    let dir = root.join(&rel);
    let body = format!(
        "id          = \"{id}\"\ndescription = \"\"\nreversible  = true\n\n# [[op]]\n# create_table = \"{}\"\n# columns = [\n#   {{ name = \"id\", type = \"uuid\", primary = true }},\n# ]\n",
        args[0]
    );
    let made = std::fs::create_dir_all(root.join(crate::strata::DIR))
        .and_then(|_| std::fs::create_dir(&dir))
        .and_then(|_| {
            use std::io::Write;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(dir.join("strata.toml"))?
                .write_all(body.as_bytes())
        });
    if let Err(e) = made {
        eprint!("{}", tf("lode strata:new: %v\n", &[&e]));
        return 1;
    }
    println!("{rel}/strata.toml");
    0
}

/// Finds the vault key; in the local environment a missing key is created in
/// var/vault.key when create is true and no sealed file exists yet.
fn vault_key(root: &Path, create: bool) -> Result<(vault::Key, vault::Source), String> {
    let local = env_or_local() == "local";
    match vault::find_key(root, local) {
        Err(e) if e == vault::no_key() && create && local && !vault::exists(root) => {
            let k = vault::Key::new();
            vault::write_key_file(root, &k)?;
            eprint!(
                "{}",
                tf(
                    "lode: vault key created in %s (never commit it; in production, provide it through %s)\n",
                    &[&vault::LOCAL_KEY_FILE, &vault::KEY_ENV]
                )
            );
            Ok((k, vault::Source::File))
        }
        r => r,
    }
}

fn vault_seal(root: &Path, args: &[String]) -> u8 {
    let usage = || {
        eprintln!(
            "{}",
            t("usage: lode vault:seal NAME [--remove]   (NAME: A-Z, 0-9, _)")
        );
        2
    };
    let mut name = String::new();
    let mut remove = false;
    for a in args {
        if a == "--remove" {
            remove = true;
        } else if name.is_empty() && vault::valid_name(a) {
            name = a.clone();
        } else {
            return usage();
        }
    }
    if name.is_empty() {
        return usage();
    }
    let fail = |e: &dyn std::fmt::Display| {
        eprint!("{}", tf("lode vault:seal: %v\n", &[e]));
        1
    };
    let k = match vault_key(root, !remove) {
        Ok((k, _)) => k,
        Err(e) => return fail(&e),
    };
    let mut m = match vault::open(root, &k) {
        Ok(m) => m,
        Err(e) if e == vault::no_vault() => BTreeMap::new(),
        Err(e) => return fail(&e),
    };
    if remove {
        if m.remove(&name).is_none() {
            eprint!(
                "{}",
                tf("lode vault:seal: %s is not in the vault\n", &[&name])
            );
            return 1;
        }
    } else {
        let v = match read_secret(&tf("value of %s: ", &[&name])) {
            Ok(v) => v,
            Err(e) => return fail(&e),
        };
        if v.is_empty() {
            eprintln!("{}", t("lode vault:seal: empty value refused"));
            return 1;
        }
        m.insert(name.clone(), v);
    }
    if let Err(e) = vault::seal(root, &k, &m) {
        return fail(&e);
    }
    let verb = if remove { t("removed") } else { t("sealed") };
    print!(
        "{}",
        tf(
            "%s %s (%d secrets in %s)\n",
            &[&name, &t(&verb), &m.len(), &vault::FILE]
        )
    );
    0
}

fn vault_open(root: &Path, args: &[String]) -> u8 {
    if args.len() > 1 || args.first().is_some_and(|a| !vault::valid_name(a)) {
        eprintln!("{}", t("usage: lode vault:open [NAME]"));
        return 2;
    }
    let m = match vault_key(root, false).and_then(|(k, _)| vault::open(root, &k)) {
        Ok(m) => m,
        Err(e) => {
            eprint!("{}", tf("lode vault:open: %v\n", &[&e]));
            return 1;
        }
    };
    match args.first() {
        Some(n) => match m.get(n) {
            Some(v) => println!("{v}"),
            None => {
                eprint!("{}", tf("lode vault:open: %s is not in the vault\n", &[n]));
                return 1;
            }
        },
        None => m.keys().for_each(|n| println!("{n}")),
    }
    0
}

fn vault_rotate(root: &Path, args: &[String]) -> u8 {
    if !args.is_empty() {
        eprintln!("{}", t("usage: lode vault:rotate"));
        return 2;
    }
    let fail = |e: &dyn std::fmt::Display| {
        eprint!("{}", tf("lode vault:rotate: %v\n", &[e]));
        1
    };
    let (k, src) = match vault_key(root, false) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let m = match vault::open(root, &k) {
        Ok(m) => m,
        Err(e) => return fail(&e),
    };
    let nk = vault::Key::new();
    if let Err(e) = vault::seal(root, &nk, &m) {
        return fail(&e);
    }
    if src == vault::Source::File {
        if let Err(e) = vault::write_key_file(root, &nk) {
            eprint!(
                "{}",
                tf(
                    "lode vault:rotate: vault re-encrypted but key not written (%v)\nnew key: %s\n",
                    &[&e, &nk.encode()]
                )
            );
            return 1;
        }
        print!(
            "{}",
            tf(
                "vault re-encrypted (%d secrets), new key in %s\n",
                &[&m.len(), &vault::LOCAL_KEY_FILE]
            )
        );
        return 0;
    }
    print!(
        "{}",
        tf(
            "vault re-encrypted (%d secrets). Replace %s with the new key:\n%s\n",
            &[&m.len(), &vault::KEY_ENV, &nk.encode()]
        )
    );
    0
}

fn assay(root: &Path, args: &[String]) -> u8 {
    let (mut offline, mut strict) = (false, false);
    for a in args {
        match a.as_str() {
            "--offline" => offline = true,
            "--strict" => strict = true,
            _ => {
                eprintln!("{}", t("usage: lode assay [--offline] [--strict]"));
                return 2;
            }
        }
    }
    let look: &crate::assay::ToolFinder = &crate::assay::look_path;
    let findings = crate::assay::run(root, (!offline).then_some(look));
    let mut failed = false;
    for (c, label) in crate::assay::CONTROLS {
        let fs: Vec<_> = findings.iter().filter(|f| f.control == c).collect();
        let mut status = "ok".to_string();
        for f in &fs {
            if f.level == crate::assay::Level::Fail || strict {
                status = t("FAILED");
                failed = true;
                break;
            }
            status = t("warning");
        }
        println!("{:<15} {status}", t(label));
        for f in fs {
            let mark = if f.level == crate::assay::Level::Warn {
                "  ! "
            } else {
                "  ✗ "
            };
            println!("{mark}{}", f.to_string().replace('\n', "\n    "));
        }
    }
    u8::from(failed)
}

/// Empties var/cache, and var/tmp with --all.
fn sift(root: &Path, args: &[String]) -> u8 {
    let dirs: &[&str] = match args {
        [] => &["cache"],
        [a] if a == "--all" => &["cache", "tmp"],
        _ => {
            eprintln!("{}", t("usage: lode sift [--all]"));
            return 2;
        }
    };
    for d in dirs {
        let p = root.join("var").join(d);
        match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(m) if m.is_dir() => {}
            _ => {
                eprint!("{}", tf("lode sift: var/%s is not a folder\n", &[d]));
                return 1;
            }
        }
        let entries: Vec<_> =
            match std::fs::read_dir(&p).and_then(|r| r.collect::<Result<Vec<_>, _>>()) {
                Ok(e) => e,
                Err(e) => {
                    eprint!("{}", tf("lode sift: %v\n", &[&e]));
                    return 1;
                }
            };
        for e in &entries {
            let path = e.path();
            let gone = match e.file_type() {
                Ok(t) if t.is_dir() => std::fs::remove_dir_all(&path),
                _ => std::fs::remove_file(&path),
            };
            if let Err(e) = gone {
                eprint!("{}", tf("lode sift: %v\n", &[&e]));
                return 1;
            }
        }
        print!(
            "{}",
            tf("var/%-6s emptied (%d entries)\n", &[d, &entries.len()])
        );
    }
    0
}

fn option(args: &[String], name: &str) -> Option<String> {
    let flag = format!("--{name}");
    let prefix = format!("--{name}=");
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == &flag {
            return it.next().cloned();
        }
        if let Some(v) = a.strip_prefix(&prefix) {
            return Some(v.to_string());
        }
    }
    None
}

/// Reads one line from stdin; on a terminal, echo is turned off meanwhile.
fn read_secret(prompt: &str) -> std::io::Result<String> {
    use std::io::{BufRead, IsTerminal, Write};
    use std::process::{Command, Stdio};
    let tty = std::io::stdin().is_terminal();
    let stty = |arg: &str| {
        Command::new("stty")
            .arg(arg)
            .stdin(Stdio::inherit())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    };
    if tty {
        eprint!("{prompt}");
        std::io::stderr().flush()?;
        if !stty("-echo") {
            return Err(std::io::Error::other(t("cannot disable terminal echo")));
        }
    }
    let hidden = tty;
    let mut line = String::new();
    let read = std::io::stdin().lock().read_line(&mut line);
    if hidden {
        stty("echo");
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

fn account_new(root: &Path, args: &[String]) -> u8 {
    use crate::auth::password::{Hasher, Params};
    use crate::auth::sqlstore::SqlStores;
    use crate::auth::{Account, Accounts};

    let email_re =
        regex::Regex::new(r"\A[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+\z")
            .expect("static pattern");
    let scope_re =
        regex::Regex::new(r"\A[a-z][a-z0-9_]*:[a-z][a-z0-9_]*\z").expect("static pattern");
    let email = option(args, "email")
        .map(|e| e.trim().to_lowercase())
        .unwrap_or_default();
    if email.len() > 254 || !email_re.is_match(&email) {
        eprintln!(
            "lode account:new: {}",
            t("--email expected (valid address)")
        );
        return 2;
    }
    let scopes: Vec<String> = option(args, "scopes")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(bad) = scopes.iter().find(|s| !scope_re.is_match(s)) {
        eprint!("{}", tf("lode account:new: invalid scope %q\n", &[bad]));
        return 2;
    }
    let env = env_or_local();
    let cfg = match Config::load(root, &env) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("lode account:new: {e}");
            return 1;
        }
    };
    let int = |k: &str| u32::try_from(cfg.int("password", k)).unwrap_or(0);
    let hasher = match Hasher::new(Params {
        memory_kib: int("memory_kib"),
        iterations: int("iterations"),
        parallelism: int("parallelism"),
        min_length: int("min_length") as usize,
        max_length: int("max_length") as usize,
    }) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("lode account:new: {e}");
            return 1;
        }
    };
    let db = match crate::data::open_project(root, &cfg) {
        Ok(db) => db,
        Err(e) => {
            eprintln!("lode account:new: {e}");
            return 1;
        }
    };
    let stores = SqlStores::new(db as std::sync::Arc<dyn crate::repo::Db>);
    match stores.find_by_email(&email) {
        Ok(None) => {}
        Ok(Some(_)) => {
            eprintln!(
                "{}",
                t("lode account:new: an account already exists for this address")
            );
            return 1;
        }
        Err(e) => {
            eprintln!("lode account:new: {e}");
            return 1;
        }
    }
    let pw = match read_secret(&t("password: ")) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("lode account:new: {e}");
            return 1;
        }
    };
    let hash = match hasher.hash(&pw) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("lode account:new: {e}");
            return 1;
        }
    };
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    let id = crate::repo::new_id(now_ns);
    let made = stores.create(Account {
        id: id.clone(),
        email: email.clone(),
        password_hash: hash,
        scopes,
        disabled: false,
    });
    if let Some(Err(e)) = made {
        eprintln!("lode account:new: {e}");
        return 1;
    }
    print!("{}", tf("account created  %s  %s\n", &[&id, &email]));
    0
}

fn deposit(root: &Path, args: &[String]) -> u8 {
    let mut names = Vec::new();
    let mut seed = 0u64;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let v = if a == "--seed" {
            it.next().map(String::as_str)
        } else if let Some(v) = a.strip_prefix("--seed=") {
            Some(v)
        } else if a.starts_with('-') {
            eprintln!("{}", t("usage: lode deposit [name...] [--seed N]"));
            return 2;
        } else {
            names.push(a.clone());
            continue;
        };
        match v.and_then(|v| v.parse::<u64>().ok()).filter(|n| *n > 0) {
            Some(n) => seed = n,
            None => {
                eprintln!("{}", t("lode deposit: --seed expects a positive integer"));
                return 2;
            }
        }
    }
    let env = env_or_local();
    let fail = |e: &dyn std::fmt::Display| {
        eprint!("{}", tf("lode deposit: %v (nothing was inserted)\n", &[&e]));
        1
    };
    let set = match crate::deposits::Deposits::load(root) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let order = match set.order(&names) {
        Ok(o) => o,
        Err(e) => return fail(&e),
    };
    let cfg = match Config::load(root, &env) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    let int = |k: &str| u32::try_from(cfg.int("password", k)).unwrap_or(0);
    let hasher = match crate::auth::password::Hasher::new(crate::auth::password::Params {
        memory_kib: int("memory_kib"),
        iterations: int("iterations"),
        parallelism: int("parallelism"),
        min_length: int("min_length") as usize,
        max_length: int("max_length") as usize,
    }) {
        Ok(h) => h,
        Err(e) => return fail(&e),
    };
    let now_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_nanos()).unwrap_or(i64::MAX));
    let rows = match set.plan(&order, env == "prod", seed, now_ns, &|pw| hasher.hash(pw)) {
        Ok(r) => r,
        Err(e) => return fail(&e),
    };
    let db = match crate::data::open_project(root, &cfg) {
        Ok(db) => db,
        Err(e) => return fail(&e),
    };
    let stmts: Vec<(&str, &[crate::value::Value])> = rows
        .iter()
        .map(|r| (r.sql.as_str(), r.params.as_slice()))
        .collect();
    if let Err(e) = db.exec_all(&stmts) {
        return fail(&e.cause.unwrap_or(e.kind));
    }
    for name in &order {
        let n = rows.iter().filter(|r| &r.deposit == name).count();
        print!("{}", tf("%-20s %d rows", &[name, &n]));
        println!();
    }
    0
}

const CUT_USAGE: &str = "usage:\n  lode cut route <id> --method M --path /v1/... --access public|session|scope\n                [--scopes a:b,c:d] [--reason \"...\"] [--rate 10/min/ip] [--status 201]\n  lode cut gallery <model>\n  lode cut handler <id>\n  lode cut model <name> --field name:type[:option...] [--field ...]\n  lode cut model <name> --sync\n  lode cut account --field name:type[:option...] [--field ...]\n  lode cut controller <resource> [--model m] [--page] [--path /...] [--access public|session|scope]\n                [--reason \"...\"] [--write-reason \"...\"] [--actions index,show,create,update,delete]";

/// Reads `--key value` pairs; flags listed in `bare` take no value. None on
/// an unknown key, a missing value or a positional argument.
fn cut_options(
    args: &[String],
    keys: &[&str],
    bare: &[&str],
) -> Option<std::collections::BTreeMap<String, Vec<String>>> {
    let mut out: std::collections::BTreeMap<String, Vec<String>> = Default::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let k = a.strip_prefix("--")?;
        if bare.contains(&k) {
            out.entry(k.to_string()).or_default();
            continue;
        }
        if !keys.contains(&k) {
            return None;
        }
        let v = it.next().filter(|v| !v.is_empty())?;
        out.entry(k.to_string()).or_default().push(v.clone());
    }
    Some(out)
}

fn cut(root: &Path, args: &[String]) -> u8 {
    let usage = || {
        eprintln!("{}", t(CUT_USAGE));
        2
    };
    let args: Vec<String> = if args.first().map(String::as_str) == Some("account") {
        ["model".to_string(), "account".to_string()]
            .into_iter()
            .chain(args[1..].iter().cloned())
            .collect()
    } else {
        args.to_vec()
    };
    let (Some(kind), Some(name)) = (args.first(), args.get(1)) else {
        return usage();
    };
    let rest = &args[2..];
    let one = |o: &std::collections::BTreeMap<String, Vec<String>>, k: &str| {
        o.get(k).and_then(|v| v.last()).cloned().unwrap_or_default()
    };
    let list = |v: String| -> Vec<String> {
        v.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    let result = match kind.as_str() {
        "handler" if rest.is_empty() => crate::cut::handler_of(root, name),
        "model" if rest.len() == 1 && rest[0] == "--sync" => match crate::model::Set::load(root) {
            Err(e) => Err(e.to_string()),
            Ok(set) if !set.0.contains_key(name.as_str()) => Err(tf("unknown model %q", &[&name])),
            Ok(_) if !crate::typed::is_rust_project(root) => Err(tf(
                "typed model code: this core writes it for %s projects only",
                &[&"Rust"],
            )),
            Ok(set) => crate::typed::write(root, &set, name).map(|f| vec![f]),
        },
        "model" => {
            let Some(o) = cut_options(rest, &["field"], &[]) else {
                return usage();
            };
            let fields = o.get("field").cloned().unwrap_or_default();
            if fields.is_empty() {
                return usage();
            }
            let now = crate::auth::codec::format_rfc3339(
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| {
                        i64::try_from(d.as_secs()).unwrap_or(0) * 1_000_000_000
                    }),
            );
            let stamp: String = now
                .chars()
                .take(19)
                .filter(|c| c.is_ascii_digit() || *c == 'T')
                .map(|c| if c == 'T' { '_' } else { c })
                .collect();
            if name == "account" {
                crate::cut::account(root, &fields, &stamp)
            } else {
                crate::cut::model(root, name, &fields, &stamp)
            }
        }
        "controller" => {
            let keys = [
                "model",
                "path",
                "access",
                "reason",
                "write-reason",
                "actions",
            ];
            let Some(o) = cut_options(rest, &keys, &["page"]) else {
                return usage();
            };
            crate::cut::controller(
                root,
                &crate::cut::ControllerSpec {
                    name: name.clone(),
                    model: one(&o, "model"),
                    page: o.contains_key("page"),
                    path: one(&o, "path"),
                    access: one(&o, "access"),
                    reason: one(&o, "reason"),
                    write_reason: one(&o, "write-reason"),
                    actions: list(one(&o, "actions")),
                    ..Default::default()
                },
            )
        }
        "gallery" if rest.is_empty() => crate::cut::gallery(root, name),
        "route" => {
            let keys = [
                "method", "path", "access", "scopes", "reason", "rate", "status",
            ];
            let Some(o) = cut_options(rest, &keys, &[]) else {
                return usage();
            };
            let status = one(&o, "status");
            let Ok(status) = (if status.is_empty() {
                Ok(0)
            } else {
                status.parse::<u16>()
            }) else {
                return usage();
            };
            if ["method", "path", "access"]
                .iter()
                .any(|k| one(&o, k).is_empty())
            {
                return usage();
            }
            crate::cut::route(
                root,
                &crate::cut::RouteSpec {
                    id: name.clone(),
                    method: one(&o, "method"),
                    path: one(&o, "path"),
                    access: one(&o, "access"),
                    scopes: list(one(&o, "scopes")),
                    reason: one(&o, "reason"),
                    rate: one(&o, "rate"),
                    status,
                },
            )
        }
        _ => return usage(),
    };
    match result {
        Ok(files) => {
            for f in files {
                println!("  {f}");
            }
            if kind == "model" && rest.first().map(String::as_str) != Some("--sync") {
                println!("{}", t("Then: ./lode strata:lay"));
            }
            0
        }
        Err(e) => {
            eprint!(
                "{}",
                tf("lode cut: nothing was changed\n%s\n", &[&indent(&e)])
            );
            1
        }
    }
}

fn haul_cmd(root: &Path, cmd: &str, args: &[String]) -> u8 {
    match cmd {
        "haul" => return haul_run(root, args),
        "haul:stratum" => {
            if !args.is_empty() {
                eprint!("{}", t("usage: lode haul:stratum\n"));
                return 2;
            }
            let ns = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as i64;
            let st = crate::repo::stamp(ns);
            let id = format!(
                "{}{}{}_{}{}{}_create_haul",
                &st[0..4],
                &st[5..7],
                &st[8..10],
                &st[11..13],
                &st[14..16],
                &st[17..19]
            );
            let rel = format!("{}/{id}", crate::strata::DIR);
            let body = format!(
                "id          = {}\n{}",
                crate::json::quote(&id),
                crate::haul::STRATUM
            );
            let made = std::fs::create_dir_all(root.join(&rel))
                .and_then(|_| std::fs::write(root.join(&rel).join("strata.toml"), body));
            if let Err(e) = made {
                eprint!("{}", tf("lode %s: %v\n", &[&cmd, &e]));
                return 1;
            }
            println!("{rel}/strata.toml");
            return 0;
        }
        _ => {}
    }
    let env = env_or_local();
    let opened = Config::load(root, &env)
        .map_err(|e| e.to_string())
        .and_then(|cfg| crate::data::open_project(root, &cfg))
        .and_then(|db| crate::haul::Queue::open(root, db));
    let q = match opened {
        Ok(q) => q,
        Err(e) => {
            eprint!("{}", tf("lode %s: %v\n", &[&cmd, &e]));
            return 1;
        }
    };
    match cmd {
        "haul:failed" => {
            let recs = match q.failed(100) {
                Ok(r) => r,
                Err(e) => {
                    eprint!("{}", tf("lode %s: %v\n", &[&cmd, &e]));
                    return 1;
                }
            };
            if recs.is_empty() {
                println!("{}", t("no failed job"));
                return 0;
            }
            let mut lines = vec![t("ID\tJOB\tATTEMPTS\tFAILED AT\tERROR")];
            for r in recs {
                let err: String = r.error.chars().take(80).collect();
                lines.push(format!(
                    "{}\t{}\t{}\t{}\t{err}",
                    r.id, r.job, r.attempts, r.updated_at
                ));
            }
            print!("{}", columns(&lines));
        }
        "haul:retry" => {
            let id = match args {
                [a] if a == "--all" => "",
                [a] => a.as_str(),
                _ => {
                    eprint!("{}", t("usage: lode haul:retry <id> | --all\n"));
                    return 2;
                }
            };
            match q.retry(id) {
                Ok(n) => print!("{}", tf("%d job(s) back in the queue\n", &[&n])),
                Err(e) => {
                    eprint!("{}", tf("lode %s: %v\n", &[&cmd, &e]));
                    return 1;
                }
            }
        }
        "shift:list" => {
            if q.set.shifts.is_empty() {
                println!("{}", t("no scheduled task (contract/shift.toml)"));
                return 0;
            }
            let now = crate::gateway::http::now_secs();
            let mut lines = vec![t("SHIFT\tEVERY\tJOB\tNEXT")];
            for s in &q.set.shifts {
                let next = s
                    .next(now)
                    .map(|z| crate::haul::label(&z))
                    .unwrap_or_default();
                lines.push(format!("{}\t{}\t{}\t{next}", s.name, s.every, s.job));
            }
            print!("{}", columns(&lines));
        }
        _ => {
            if !args.is_empty() {
                eprint!("{}", t("usage: lode shift\n"));
                return 2;
            }
            eprint!(
                "{}",
                tf(
                    "shift: %d scheduled task(s); Ctrl+C stops\n",
                    &[&q.set.shifts.len()]
                )
            );
            q.scheduler().run_forever(std::time::Duration::from_secs(5));
        }
    }
    0
}

/// Starts the application as a worker: its main sees SEHA_PROCESS=haul and
/// runs its job handlers instead of serving HTTP.
fn haul_run(root: &Path, args: &[String]) -> u8 {
    let mut once = false;
    for a in args {
        if a != "--once" {
            eprint!("{}", t("usage: lode haul [--once]\n"));
            return 2;
        }
        once = true;
    }
    match crate::unit::project_units(root) {
        Ok((units, _)) if units.len() > 1 => {
            eprint!(
                "{}",
                t("lode haul: projects with several units are not supported yet\n")
            );
            return 1;
        }
        Err(e) => {
            eprint!("{}", tf("lode haul: %v\n", &[&e]));
            return 1;
        }
        Ok(_) => {}
    }
    let env = env_or_local();
    let mut errs = Vec::new();
    if let Err(e) = Config::load(root, &env) {
        errs.push(e.to_string());
    }
    if let Err(e) = Contract::load(root).and_then(|c| check_views(root, &c)) {
        errs.push(e.to_string());
    }
    if !errs.is_empty() {
        eprint!(
            "{}",
            tf("lode haul: start refused\n%v\n", &[&errs.join("\n")])
        );
        return 1;
    }
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let mut cmd = std::process::Command::new(cargo);
    cmd.args(["run", "--quiet", "--bin", "app"])
        .current_dir(root)
        .env("SEHA_ENV", &env)
        .env(crate::haul::PROCESS_ENV, "haul")
        .envs(crate::vault::secrets());
    if once {
        cmd.env("SEHA_HAUL_ONCE", "1");
    }
    launch(cmd)
}
