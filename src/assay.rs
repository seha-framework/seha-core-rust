//! Project audit, with the controls, order and messages of the other cores:
//! contract, configuration of every environment, database access in
//! application code, secrets left in clear, lock files and known
//! vulnerabilities.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::i18n::{t, tf};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Fail,
    Warn,
}

#[derive(Debug, Clone)]
pub struct Finding {
    pub control: &'static str,
    pub level: Level,
    /// Relative to the project root, slash-separated; may be empty.
    pub file: String,
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for Finding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut loc = self.file.clone();
        if self.line > 0 {
            loc += &format!(":{}", self.line);
        }
        if loc.is_empty() {
            f.write_str(&self.message)
        } else {
            write!(f, "{loc} {}", self.message)
        }
    }
}

/// The controls in report order, with their labels.
pub const CONTROLS: [(&str, &str); 6] = [
    ("routes", "routes"),
    ("config", "configuration"),
    ("sql", "SQL access"),
    ("secrets", "secrets"),
    ("deps", "dependencies"),
    ("crypto", "cryptography"),
];

const SKIP_DIRS: [&str; 8] = [
    ".git",
    "var",
    "bin",
    "vendor",
    "node_modules",
    "__pycache__",
    ".venv",
    "target",
];
const MAX_SCAN: u64 = 1 << 20;

fn re(p: &str) -> Regex {
    Regex::new(p).expect("static pattern")
}

static GO_DRIVER: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#""(database/sql|github\.com/jackc/pgx/v5|github\.com/jackc/pgx/v5/pgxpool|modernc\.org/sqlite|github\.com/mattn/go-sqlite3|github\.com/go-sql-driver/mysql)""#,
    )
});
static RUST_DRIVER: LazyLock<Regex> = LazyLock::new(|| {
    re(r"^\s*(pub\s+)?(use|extern\s+crate)\s+(rusqlite|postgres|tokio_postgres|sqlx|mysql)\b")
});
static PHP_RAW_SQL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)(->\s*(query|exec|prepare)\s*\(|\b(mysqli_query|pg_query|sqlite_query)\s*\()[^;]*(\$\w+|"\s*\.|\.\s*")"#,
    )
});
static PY_RAW_SQL: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"\.(execute|executemany|executescript)\s*\(\s*(f["']|[^,)]*%\s*[(\w]|[^,)]*\.format\(|[^,)]*\+)"#,
    )
});
static SECRET_PATTERNS: LazyLock<Vec<(Regex, &'static str)>> = LazyLock::new(|| {
    vec![
        (
            re(r"-----BEGIN ([A-Z]+ )?PRIVATE KEY-----"),
            "plaintext private key",
        ),
        (re(r"\bAKIA[0-9A-Z]{16}\b"), "AWS key id"),
        (re(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
        (re(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
        (re(r"\bsk_live_[A-Za-z0-9]{16,}\b"), "live Stripe key"),
        (re(r"\bAIza[0-9A-Za-z_-]{35}\b"), "Google API key"),
        (
            re(r#"\b[a-z][a-z0-9+.-]*://[^\s:/@"']+:[^\s@"'/]{3,}@"#),
            "URL with a password",
        ),
    ]
});
static SECRET_ASSIGN: LazyLock<Regex> = LazyLock::new(|| {
    re(
        r#"(?i)\b[\w.-]*(pass(word)?|secret|token|api_?key|private_?key)[\w.-]*["']?\s*[:=]>?\s*["']([^"'\s]{12,})["']"#,
    )
});
static SENSITIVE: LazyLock<Regex> =
    LazyLock::new(|| re(r"(^|/)(\.env(\..+)?|[^/]+\.(key|pem|p12|pfx)|id_(rsa|ed25519|ecdsa))$"));
static GENERATOR_CALL: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z_][a-z0-9_]*\(.*\)$"));

/// Locates an external tool.
pub type ToolFinder = dyn Fn(&str) -> Option<std::path::PathBuf>;

/// Audits the project at root. find_tool locates an external tool; None
/// skips the vulnerability checks.
pub fn run(root: &Path, find_tool: Option<&ToolFinder>) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Err(e) = crate::contract::Contract::load(root) {
        out.extend(split("routes", "contract/routes.toml", &e.to_string()));
    }
    configs(root, &mut out);
    let mut files = Vec::new();
    if let Err(e) = walk(root, root, &mut files) {
        out.push(fail("secrets", "", 0, e.to_string()));
    }
    files.sort();
    sql(root, &files, &mut out);
    secrets(root, &files, &mut out);
    deps(root, find_tool, &mut out);
    out.sort_by_key(|f| CONTROLS.iter().position(|(c, _)| *c == f.control));
    out
}

fn fail(control: &'static str, file: &str, line: usize, message: String) -> Finding {
    Finding {
        control,
        level: Level::Fail,
        file: file.to_string(),
        line,
        message,
    }
}

fn split(control: &'static str, file: &str, msg: &str) -> Vec<Finding> {
    msg.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(|l| fail(control, file, 0, l.to_string()))
        .collect()
}

fn configs(root: &Path, out: &mut Vec<Finding>) {
    for env in crate::config::ENVS {
        let file = format!("config/env/{env}.toml");
        match crate::config::Config::load(root, env) {
            Err(e) => {
                let msg = e.to_string();
                let msg = msg.strip_prefix(&t("configuration: ")).unwrap_or(&msg);
                for part in msg.split("; ").flat_map(str::lines) {
                    let part = part.trim();
                    if part.is_empty() {
                        continue;
                    }
                    let control = if part.contains("Argon2id") || part.contains("tokens.format") {
                        "crypto"
                    } else {
                        "config"
                    };
                    out.push(fail(control, &file, 0, part.to_string()));
                }
            }
            Ok(cfg) if env == "prod" => {
                let warn = |m: &str| Finding {
                    control: "config",
                    level: Level::Warn,
                    file: file.clone(),
                    line: 0,
                    message: t(m),
                };
                if cfg.bool("security", "hsts_preload") {
                    out.push(warn(
                        "hsts_preload is on: a commitment that is hard to undo",
                    ));
                }
                if cfg.list("cors", "origins").is_empty() {
                    out.push(warn(
                        "no CORS origin: browsers on other domains will be refused",
                    ));
                }
            }
            Ok(_) => {}
        }
    }
}

fn walk(root: &Path, dir: &Path, files: &mut Vec<String>) -> std::io::Result<()> {
    for e in std::fs::read_dir(dir)? {
        let e = e?;
        let ft = e.file_type()?;
        let path = e.path();
        if ft.is_dir() {
            if !SKIP_DIRS.contains(&e.file_name().to_string_lossy().as_ref()) {
                walk(root, &path, files)?;
            }
        } else if ft.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path);
            files.push(
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/"),
            );
        }
    }
    Ok(())
}

fn read_limited(p: &Path) -> Option<Vec<u8>> {
    let m = std::fs::metadata(p).ok()?;
    if m.len() > MAX_SCAN {
        return None;
    }
    std::fs::read(p).ok()
}

fn lines(root: &Path, f: &str) -> Option<Vec<String>> {
    let b = read_limited(&root.join(f))?;
    if b.contains(&0) {
        return None;
    }
    Some(
        String::from_utf8_lossy(&b)
            .split('\n')
            .map(|l| l.trim_end_matches('\r').to_string())
            .collect(),
    )
}

fn sql(root: &Path, files: &[String], out: &mut Vec<Finding>) {
    for f in files {
        if !(f.starts_with("app/") || f.starts_with("units/")) {
            continue;
        }
        let ext = f.rsplit_once('.').map_or("", |(_, e)| e);
        if !matches!(ext, "go" | "rs" | "php" | "py") {
            continue;
        }
        let Some(ls) = lines(root, f) else { continue };
        for (i, l) in ls.iter().enumerate() {
            let hit = match ext {
                "go" => GO_DRIVER
                    .captures(l)
                    .filter(|_| {
                        l.trim_start().starts_with('"') || l.trim_start().starts_with("import")
                    })
                    .map(|c| {
                        tf(
                            "direct import of %q: go through the data package",
                            &[&c[1].to_string()],
                        )
                    }),
                "rs" => RUST_DRIVER.captures(l).map(|c| {
                    tf(
                        "direct import of %q: go through the data package",
                        &[&c[3].to_string()],
                    )
                }),
                "php" => PHP_RAW_SQL
                    .is_match(l)
                    .then(|| t("SQL built from a variable: use bound parameters")),
                _ => PY_RAW_SQL
                    .is_match(l)
                    .then(|| t("SQL built by string formatting: use bound parameters")),
            };
            if let Some(m) = hit {
                out.push(fail("sql", f, i + 1, m));
            }
        }
    }
}

fn binary(f: &str) -> bool {
    let ext = f
        .rsplit_once('.')
        .map_or(String::new(), |(_, e)| e.to_lowercase());
    matches!(
        ext.as_str(),
        "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "ico"
            | "pdf"
            | "zip"
            | "gz"
            | "woff"
            | "woff2"
            | "db"
            | "sqlite"
    ) || f == "go.sum"
        || f.ends_with(".lock")
}

fn secrets(root: &Path, files: &[String], out: &mut Vec<Finding>) {
    let ignored = gitignored(root);
    for f in files {
        if SENSITIVE.is_match(f) && !f.ends_with(".env.example") {
            out.push(if ignored(f) {
                Finding {
                    control: "secrets",
                    level: Level::Warn,
                    file: f.clone(),
                    line: 0,
                    message: t("sensitive file present (ignored by git)"),
                }
            } else {
                fail("secrets", f, 0, t("sensitive file not ignored by git"))
            });
            continue;
        }
        if f == "config/vault.sealed" || binary(f) {
            continue;
        }
        let Some(ls) = lines(root, f) else { continue };
        for (i, l) in ls.iter().enumerate() {
            for (rx, msg) in SECRET_PATTERNS.iter() {
                if rx.is_match(l) {
                    out.push(fail("secrets", f, i + 1, t(msg)));
                }
            }
            if let Some(c) = SECRET_ASSIGN.captures(l) {
                let v = c.get(c.len() - 1).map_or("", |m| m.as_str());
                if entropy(v) >= 3.5 && !placeholder(v) {
                    out.push(fail(
                        "secrets",
                        f,
                        i + 1,
                        t("probable plaintext secret: put it in the vault (lode vault:seal)"),
                    ));
                }
            }
        }
    }
}

fn placeholder(v: &str) -> bool {
    if GENERATOR_CALL.is_match(v) {
        return true;
    }
    let l = v.to_lowercase();
    [
        "example",
        "changeme",
        "xxxx",
        "placeholder",
        "your_",
        "<",
        "${",
        "{{",
    ]
    .iter()
    .any(|w| l.contains(w))
}

fn entropy(s: &str) -> f64 {
    let mut freq: BTreeMap<char, f64> = BTreeMap::new();
    for c in s.chars() {
        *freq.entry(c).or_default() += 1.0;
    }
    let n = s.chars().count() as f64;
    freq.values().map(|c| -(c / n) * (c / n).log2()).sum()
}

/// Shell-style match of one pattern with *, ? and [...] against a name.
fn glob(p: &[char], s: &[char]) -> bool {
    match p.first() {
        None => s.is_empty(),
        Some('*') => (0..=s.len()).any(|i| !s[..i].contains(&'/') && glob(&p[1..], &s[i..])),
        Some('?') => !s.is_empty() && s[0] != '/' && glob(&p[1..], &s[1..]),
        Some('[') => match p.iter().position(|&c| c == ']') {
            Some(end) if !s.is_empty() => {
                let set = &p[1..end];
                let (neg, set) = match set.first() {
                    Some('^') | Some('!') => (true, &set[1..]),
                    _ => (false, set),
                };
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == '-' {
                        hit |= set[i] <= s[0] && s[0] <= set[i + 2];
                        i += 3;
                    } else {
                        hit |= set[i] == s[0];
                        i += 1;
                    }
                }
                hit != neg && glob(&p[end + 1..], &s[1..])
            }
            _ => false,
        },
        Some(c) => !s.is_empty() && *c == s[0] && glob(&p[1..], &s[1..]),
    }
}

/// A matcher for the simple patterns of the root .gitignore; negations count
/// as not ignored.
fn gitignored(root: &Path) -> impl Fn(&str) -> bool {
    let raw = std::fs::read_to_string(root.join(".gitignore")).unwrap_or_default();
    let pats: Vec<String> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(str::to_string)
        .collect();
    move |f: &str| {
        pats.iter().any(|p| {
            let anchored = p.starts_with('/');
            let p = p.trim_matches('/');
            if anchored {
                return f == p || f.starts_with(&format!("{p}/"));
            }
            let pc: Vec<char> = p.chars().collect();
            f.split('/')
                .chain(std::iter::once(f))
                .any(|part| glob(&pc, &part.chars().collect::<Vec<_>>()))
        })
    }
}

fn units(root: &Path) -> Result<Vec<(String, String, bool)>, String> {
    let m = crate::toml::load(&root.join("seha.toml")).map_err(|e| e.0)?;
    let mut out = Vec::new();
    if let Some(list) = m.get("unit").and_then(|u| u.as_array()) {
        for u in list {
            let s = |k: &str| u.get(k).and_then(|v| v.as_str()).unwrap_or("").to_string();
            let gw = u.get("gateway").and_then(|v| v.as_bool()).unwrap_or(false);
            out.push((s("name"), s("lang"), gw));
        }
    }
    if out.is_empty() {
        let lang = m
            .get("project")
            .and_then(|p| p.get("lang"))
            .and_then(|v| v.as_str())
            .unwrap_or("go")
            .to_string();
        out.push(("app".into(), lang, true));
    }
    Ok(out)
}

fn deps(root: &Path, find_tool: Option<&ToolFinder>, out: &mut Vec<Finding>) {
    let us = match units(root) {
        Ok(u) => u,
        Err(e) => {
            out.push(fail("deps", "seha.toml", 0, e));
            return;
        }
    };
    let mut need: BTreeMap<String, &str> = BTreeMap::new();
    for (name, lang, gw) in &us {
        let dir = if *gw {
            String::new()
        } else {
            format!("units/{name}/")
        };
        match lang.as_str() {
            "go" => {
                need.insert("go.sum".into(), "go");
            }
            "php" => {
                need.insert(format!("{dir}composer.lock"), "php");
            }
            "python" => {
                need.insert(format!("{dir}requirements.lock"), "python");
            }
            "rust" => {
                need.insert(format!("{dir}Cargo.lock"), "rust");
            }
            _ => {}
        }
    }
    for (f, lang) in &need {
        let manifest = match *lang {
            "go" => "go.mod",
            "php" => "composer.json",
            "python" => "requirements.txt",
            _ => "Cargo.toml",
        };
        let dir = Path::new(f).parent().unwrap_or(Path::new(""));
        if !root.join(dir).join(manifest).exists() {
            continue;
        }
        if !root.join(f).exists() {
            out.push(fail("deps", f, 0, t("lock file missing")));
        }
    }
    let Some(find) = find_tool else { return };
    let mut audit = |file: &str, tool: &str, args: &[&str], missing: &str, label: &str| {
        if !need.contains_key(file) {
            return;
        }
        let Some(bin) = find(tool) else {
            out.push(Finding {
                control: "deps",
                level: Level::Warn,
                file: String::new(),
                line: 0,
                message: t(missing),
            });
            return;
        };
        let dir = root.join(Path::new(file).parent().unwrap_or(Path::new("")));
        match std::process::Command::new(bin)
            .args(args)
            .current_dir(dir)
            .output()
        {
            Ok(r) if r.status.success() => {}
            Ok(r) => {
                let mut msg = String::from_utf8_lossy(&r.stdout).into_owned();
                msg += &String::from_utf8_lossy(&r.stderr);
                let mut msg = msg.trim().to_string();
                if msg.chars().count() > 2000 {
                    msg = msg.chars().take(2000).collect::<String>() + "…";
                }
                out.push(fail("deps", "", 0, format!("{label} :\n{msg}")));
            }
            Err(e) => out.push(fail("deps", "", 0, format!("{label} : {e}"))),
        }
    };
    audit(
        "go.sum",
        "govulncheck",
        &["./..."],
        "govulncheck missing: Go vulnerabilities not checked (go install golang.org/x/vuln/cmd/govulncheck@latest)",
        "govulncheck",
    );
    let rust_locks: Vec<String> = need
        .iter()
        .filter(|(_, l)| **l == "rust")
        .map(|(f, _)| f.clone())
        .collect();
    for f in rust_locks {
        audit(
            &f,
            "cargo-audit",
            &["audit"],
            "cargo-audit missing: Rust vulnerabilities not checked (cargo install cargo-audit)",
            "cargo-audit",
        );
    }
}

/// Finds an executable in PATH.
pub fn look_path(name: &str) -> Option<std::path::PathBuf> {
    use std::os::unix::fs::PermissionsExt;
    std::env::var_os("PATH").and_then(|p| {
        std::env::split_paths(&p).map(|d| d.join(name)).find(|f| {
            f.metadata()
                .is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        let g = |p: &str, s: &str| {
            glob(
                &p.chars().collect::<Vec<_>>(),
                &s.chars().collect::<Vec<_>>(),
            )
        };
        assert!(g("*.key", "server.key") && !g("*.key", "a/b.key") && g("id_[re]sa", "id_rsa"));
        assert!(placeholder("changeme-please-now") && placeholder("env(\"X\")"));
        assert!(entropy("aaaaaaaaaaaa") < 1.0 && entropy("q8Zr2LmX0pTv9K") > 3.5);
        assert!(RUST_DRIVER.is_match("use rusqlite::Connection;"));
        assert!(!RUST_DRIVER.is_match("use seha_core::data;"));
    }
}
