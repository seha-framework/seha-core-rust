//! Local database console started by `lode quarry`.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::data::{Database, Grid};
use crate::gateway::http::{self, Body, Request, Response};
use crate::i18n::{locale, t, tf};

pub const COOKIE: &str = "seha_quarry";
pub const CSP: &str = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'";
const CSS: &str = include_str!("../quarry/quarry.css");
const PAGE_SIZE: u64 = 50;
const SQL_ROWS: usize = 500;
const TIMEOUT: Duration = Duration::from_secs(15);
const READ_VERBS: [&str; 5] = ["select", "show", "explain", "describe", "values"];

/// Reports whether a column holds a secret by its name.
pub fn is_secret(name: &str) -> bool {
    const WORDS: [&str; 6] = ["password", "passwd", "hash", "secret", "token", "key"];
    name.split('_').any(|p| WORDS.contains(&p))
}

fn valid_ident(n: &str) -> bool {
    let b = n.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn pg_type_ok(s: &str) -> bool {
    let s = s.strip_prefix('_').unwrap_or(s);
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 63
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

fn e(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&#34;"),
            '\'' => o.push_str("&#39;"),
            _ => o.push(c),
        }
    }
    o
}

/// Encodes query pairs as Go's url.Values does.
fn encode(pairs: &[(&str, &str)]) -> String {
    let esc = |s: &str| {
        let mut o = String::new();
        for b in s.bytes() {
            match b {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    o.push(b as char)
                }
                b' ' => o.push('+'),
                _ => {
                    let _ = write!(o, "%{b:02X}");
                }
            }
        }
        o
    };
    let mut v: Vec<_> = pairs.to_vec();
    v.sort();
    v.iter()
        .map(|(k, x)| format!("{}={}", esc(k), esc(x)))
        .collect::<Vec<_>>()
        .join("&")
}

fn same(a: &str, b: &str) -> bool {
    if a.is_empty() || a.len() != b.len() {
        return false;
    }
    a.bytes()
        .zip(b.bytes())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

fn random_hex() -> String {
    let mut b = [0u8; 32];
    crate::gateway::support::random(&mut b);
    crate::auth::codec::hex(&b)
}

#[derive(Clone)]
struct Column {
    name: String,
    ty: String,
    nullable: bool,
    default: String,
    primary: bool,
    secret: bool,
    pg_type: String,
}

struct Table {
    name: String,
    columns: Vec<Column>,
    rows: u64,
    read_only: bool,
}

impl Table {
    fn pk(&self) -> &str {
        let mut keys = self.columns.iter().filter(|c| c.primary);
        match (keys.next(), keys.next()) {
            (Some(c), None) => &c.name,
            _ => "",
        }
    }
    fn col(&self, n: &str) -> Option<&Column> {
        self.columns.iter().find(|c| c.name == n)
    }
    fn has_secrets(&self) -> bool {
        self.columns.iter().any(|c| c.secret)
    }
}

struct Cell {
    text: String,
    null: bool,
}

fn display(v: &Option<String>, limit: usize) -> Cell {
    match v {
        None => Cell {
            text: String::new(),
            null: true,
        },
        Some(s) if limit > 0 && s.chars().count() > limit => Cell {
            text: s.chars().take(limit).collect::<String>() + "…",
            null: false,
        },
        Some(s) => Cell {
            text: s.clone(),
            null: false,
        },
    }
}

fn single(q: &str) -> Result<String, String> {
    let mut q = q.trim();
    if let Some(x) = q.strip_suffix(';') {
        q = x.trim();
    }
    let mut quote = None;
    for c in q.chars() {
        match quote {
            Some(x) if c == x => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' || c == '`' => quote = Some(c),
            None if c == ';' => return Err(t("One statement at a time.")),
            None => {}
        }
    }
    if q.is_empty() {
        return Err(t("Write a statement."));
    }
    Ok(q.to_string())
}

fn verb(q: &str) -> String {
    q.split_whitespace()
        .next()
        .unwrap_or("")
        .trim_start_matches('(')
        .to_lowercase()
}

/// The console: one database, the one-time link and the session secrets.
pub struct Quarry {
    db: Arc<dyn Database>,
    driver: &'static str,
    database: String,
    link: Mutex<String>,
    session: String,
    csrf: String,
    origin: String,
    hosts: [String; 2],
}

struct Page {
    title: String,
    current: String,
    error: String,
    notice: String,
    tables: Option<Vec<String>>,
}

impl Page {
    fn new(title: &str, current: &str) -> Page {
        Page {
            title: title.to_string(),
            current: current.to_string(),
            error: String::new(),
            notice: String::new(),
            tables: None,
        }
    }
}

fn text(status: u16, msg: &str) -> Response {
    let mut r = Response {
        status,
        body: format!("{msg}\n").into_bytes(),
        ..Response::default()
    };
    r.set("Content-Type", "text/plain; charset=utf-8");
    r
}

struct Field {
    col: Column,
    value: String,
    null: bool,
}

impl Quarry {
    /// Binds 127.0.0.1:port (0 picks a free port) and returns the console,
    /// its listener and the link to print.
    pub fn bind(
        db: Arc<dyn Database>,
        port: u16,
    ) -> Result<(Arc<Quarry>, TcpListener, String), String> {
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let driver = db.driver();
        let database = match driver {
            "postgres" => db.console("SELECT current_database()", &[], TIMEOUT).ok(),
            "mysql" => db.console("SELECT DATABASE()", &[], TIMEOUT).ok(),
            _ => None,
        }
        .and_then(|g| g.rows.into_iter().next())
        .and_then(|r| r.into_iter().next().flatten())
        .unwrap_or_else(|| db.name().unwrap_or_else(|_| driver.to_string()));
        let origin = format!("http://127.0.0.1:{port}");
        let q = Quarry {
            db,
            driver,
            database,
            link: Mutex::new(random_hex()),
            session: random_hex(),
            csrf: random_hex(),
            hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
            origin,
        };
        let link = format!(
            "{}/?k={}",
            q.origin,
            q.link.lock().unwrap_or_else(|e| e.into_inner())
        );
        Ok((Arc::new(q), listener, link))
    }

    /// The database name shown in the header.
    pub fn database(&self) -> &str {
        &self.database
    }

    /// Serves until the listener fails.
    pub fn serve(self: Arc<Self>, listener: TcpListener) -> std::io::Result<()> {
        let limits = http::Limits {
            body_limit: 4 << 20,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            idle: Duration::from_secs(60),
        };
        http::serve(listener, 4, limits, move |r| {
            let mut res = self.handle(r);
            for (k, v) in [
                ("Content-Security-Policy", CSP),
                ("Cache-Control", "no-store"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "no-referrer"),
            ] {
                res.set(k, v);
            }
            res
        })
    }

    fn query(&self, sql: &str, params: &[Option<String>]) -> Result<Grid, String> {
        self.db.console(sql, params, TIMEOUT)
    }

    fn quote(n: &str) -> String {
        format!("\"{n}\"")
    }

    fn select_col(&self, n: &str) -> String {
        if self.driver == "postgres" {
            format!("CAST({} AS text)", Self::quote(n))
        } else {
            Self::quote(n)
        }
    }

    fn param(&self, c: &Column) -> Result<String, String> {
        if self.driver != "postgres" {
            return Ok("?".into());
        }
        if !pg_type_ok(&c.pg_type) {
            return Err(format!("column {}: unsupported type", c.name));
        }
        Ok(format!("CAST(? AS {})", c.pg_type))
    }

    fn key_expr(&self, col: &str) -> String {
        if self.driver == "postgres" {
            format!("CAST({} AS text) = ?", Self::quote(col))
        } else {
            format!("{} = ?", Self::quote(col))
        }
    }

    fn text_cast(&self, col: &str) -> String {
        if self.driver == "mysql" {
            format!("CAST({} AS CHAR)", Self::quote(col))
        } else {
            format!("CAST({} AS TEXT)", Self::quote(col))
        }
    }

    fn tables(&self) -> Result<Vec<String>, String> {
        let q = match self.driver {
            "sqlite" => {
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
            }
            "postgres" => {
                "SELECT table_name FROM information_schema.tables WHERE table_schema = current_schema() AND table_type = 'BASE TABLE' ORDER BY 1"
            }
            "mysql" => {
                "SELECT TABLE_NAME FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_TYPE = 'BASE TABLE' ORDER BY 1"
            }
            d => return Err(format!("quarry does not support {d}")),
        };
        Ok(self
            .query(q, &[])?
            .rows
            .into_iter()
            .filter_map(|r| r.into_iter().next().flatten())
            .filter(|n| valid_ident(n))
            .collect())
    }

    fn describe(&self, name: &str) -> Result<Table, String> {
        if !valid_ident(name) {
            return Err("invalid table name".into());
        }
        let s = |v: &Option<String>| v.clone().unwrap_or_default();
        let col = |n: String,
                   ty: String,
                   nullable: bool,
                   default: String,
                   primary: bool,
                   pg_type: String| Column {
            secret: is_secret(&n),
            name: n,
            ty,
            nullable,
            default,
            primary,
            pg_type,
        };
        let mut columns = Vec::new();
        match self.driver {
            "sqlite" => {
                for r in self
                    .query(&format!("PRAGMA table_info({})", Self::quote(name)), &[])?
                    .rows
                {
                    columns.push(col(
                        s(&r[1]),
                        s(&r[2]),
                        s(&r[3]) == "0",
                        s(&r[4]),
                        s(&r[5]) != "0",
                        String::new(),
                    ));
                }
            }
            "postgres" => {
                let sql = "SELECT c.column_name, c.data_type, c.udt_name, c.is_nullable, COALESCE(c.column_default, ''),
                    CAST(EXISTS (SELECT 1 FROM information_schema.table_constraints tc JOIN information_schema.key_column_usage k
                    ON tc.constraint_name = k.constraint_name AND tc.table_schema = k.table_schema AND tc.table_name = k.table_name
                    WHERE tc.constraint_type = 'PRIMARY KEY' AND tc.table_schema = c.table_schema AND tc.table_name = c.table_name AND k.column_name = c.column_name) AS text)
                    FROM information_schema.columns c WHERE c.table_schema = current_schema() AND c.table_name = CAST(? AS text) ORDER BY c.ordinal_position";
                for r in self.query(sql, &[Some(name.to_string())])?.rows {
                    columns.push(col(
                        s(&r[0]),
                        s(&r[1]),
                        s(&r[3]) == "YES",
                        s(&r[4]),
                        s(&r[5]) == "true",
                        s(&r[2]),
                    ));
                }
            }
            "mysql" => {
                let sql = "SELECT COLUMN_NAME, COLUMN_TYPE, IS_NULLABLE, COALESCE(COLUMN_DEFAULT, ''), COLUMN_KEY
                    FROM information_schema.COLUMNS WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = ? ORDER BY ORDINAL_POSITION";
                for r in self.query(sql, &[Some(name.to_string())])?.rows {
                    columns.push(col(
                        s(&r[0]),
                        s(&r[1]),
                        s(&r[2]) == "YES",
                        s(&r[3]),
                        s(&r[4]) == "PRI",
                        String::new(),
                    ));
                }
            }
            d => return Err(format!("quarry does not support {d}")),
        }
        if columns.is_empty() {
            return Err("unknown table".into());
        }
        if columns.iter().any(|c| !valid_ident(&c.name)) {
            return Err(format!(
                "table {name}: column names outside [a-z_][a-z0-9_]* are not supported"
            ));
        }
        let rows = self.count(&format!("SELECT COUNT(*) FROM {}", Self::quote(name)), &[])?;
        Ok(Table {
            name: name.to_string(),
            columns,
            rows,
            read_only: name.starts_with("seha_"),
        })
    }

    fn count(&self, sql: &str, params: &[Option<String>]) -> Result<u64, String> {
        Ok(self
            .query(sql, params)?
            .rows
            .first()
            .and_then(|r| r.first().cloned().flatten())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0))
    }

    fn log(msg: &str) {
        eprint!("{msg}");
    }

    // ── HTTP ────────────────────────────────────────────────────────────

    fn handle(&self, r: &Request) -> Response {
        let path = r.path().to_string();
        let query = crate::gateway::parse_query(r.raw_query());
        let q = |k: &str| {
            query
                .get(k)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default()
        };
        let host = r.header("host").unwrap_or("");
        if !self.hosts.iter().any(|h| h == host) {
            return text(403, &t("Host refused."));
        }
        let method = r.method.as_str();
        if !q("k").is_empty() && path == "/" && method == "GET" {
            let ok = {
                let mut l = self.link.lock().unwrap_or_else(|e| e.into_inner());
                let ok = same(&q("k"), &l);
                if ok {
                    l.clear();
                }
                ok
            };
            if !ok {
                return text(
                    403,
                    &t("This link was already used. Restart lode quarry for a new one."),
                );
            }
            let mut res = redirect("/");
            res.set(
                "Set-Cookie",
                format!(
                    "{COOKIE}={}; Path=/; HttpOnly; SameSite=Strict",
                    self.session
                ),
            );
            return res;
        }
        if !same(&r.cookie(COOKIE).unwrap_or_default(), &self.session) {
            return text(403, &t("Open the link printed by lode quarry."));
        }
        let mut form = BTreeMap::new();
        if method == "POST" {
            let o = r.header("origin").unwrap_or("");
            let site = r.header("sec-fetch-site").unwrap_or("");
            if (!o.is_empty() && o != self.origin) || (!site.is_empty() && site != "same-origin") {
                return text(403, &t("Origin refused."));
            }
            let body = match &r.body {
                Body::Bytes(b) => String::from_utf8_lossy(b).into_owned(),
                Body::TooLarge => return text(413, "request body too large"),
            };
            form = crate::gateway::parse_query(&body);
            let token = form
                .get("_csrf")
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default();
            if !same(&token, &self.csrf) {
                return text(403, &t("Form expired. Reload the page."));
            }
        }
        let f = |k: &str| {
            form.get(k)
                .and_then(|v| v.first())
                .cloned()
                .unwrap_or_default()
        };
        match (path.as_str(), method) {
            ("/", "GET") => return self.home(),
            ("/quarry.css", "GET") => {
                let mut res = Response {
                    status: 200,
                    body: CSS.as_bytes().to_vec(),
                    ..Response::default()
                };
                res.set("Content-Type", "text/css; charset=utf-8");
                return res;
            }
            ("/sql", "GET") => {
                return self.sql_page(Page::new("SQL", "/sql"), &SqlState::default());
            }
            ("/sql", "POST") => return self.sql_run(&f),
            ("/", _) | ("/quarry.css", _) | ("/sql", _) => return text(405, "Method Not Allowed"),
            _ => {}
        }
        let Some(rest) = path.strip_prefix("/t/") else {
            return text(404, "404 page not found");
        };
        let (name, part) = match rest.split_once('/') {
            Some((n, p)) => (n, p),
            None => (rest, ""),
        };
        if name.is_empty() || !matches!(part, "" | "structure" | "edit" | "delete") {
            return text(404, "404 page not found");
        }
        match (part, method) {
            ("", "GET") => self.browse(name, &q),
            ("structure", "GET") => self.structure(name),
            ("edit", "GET") => self.edit_form(name, &q),
            ("edit", "POST") => self.save(name, &f),
            ("delete", "GET") => self.delete_form(name, &q),
            ("delete", "POST") => self.delete(name, &f),
            _ => text(405, "Method Not Allowed"),
        }
    }

    fn table(&self, name: &str) -> Result<Table, Response> {
        match self.tables() {
            Ok(list) if list.iter().any(|n| n == name) => self
                .describe(name)
                .map_err(|_| text(404, &t("Unknown table."))),
            _ => Err(text(404, &t("Unknown table."))),
        }
    }

    fn editable(&self, name: &str) -> Result<Table, Response> {
        let tb = self.table(name)?;
        if tb.read_only {
            return Err(text(403, &t("SEHA tables are read-only here.")));
        }
        if tb.pk().is_empty() {
            return Err(text(403, &t("Editing needs a single-column primary key.")));
        }
        Ok(tb)
    }

    fn render(&self, p: Page, body: &str) -> Response {
        let tables = p
            .tables
            .clone()
            .unwrap_or_else(|| self.tables().unwrap_or_default());
        let mut nav = String::new();
        for n in &tables {
            let on = if p.current == *n { "on" } else { "" };
            let _ = write!(nav, "<a class=\"mono {on}\" href=\"/t/{0}\">{0}</a>", e(n));
        }
        let mut html = String::new();
        let _ = write!(
            html,
            "<!doctype html>\n<html lang=\"{}\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>{} · quarry</title><link rel=\"stylesheet\" href=\"/quarry.css\"></head>\n<body><header><a class=\"brand\" href=\"/\">lode quarry</a><span class=\"mono\">{}</span><span class=\"mono\">{}</span><span class=\"local\">{}</span></header>\n<div class=\"frame\"><nav><a href=\"/sql\" class=\"{}\">{}</a><h2>{}</h2>\n{}</nav>\n<main><h1>{}</h1>",
            e(locale()),
            e(&p.title),
            e(self.driver),
            e(&self.database),
            e(&t("local only")),
            if p.current == "/sql" { "on" } else { "" },
            e(&t("SQL console")),
            e(&t("Tables")),
            nav,
            e(&p.title)
        );
        if !p.notice.is_empty() {
            let _ = write!(html, "<p class=\"notice\">{}</p>", e(&p.notice));
        }
        if !p.error.is_empty() {
            let _ = write!(html, "<p class=\"error mono\">{}</p>", e(&p.error));
        }
        html.push_str(body);
        html.push_str("</main></div></body></html>");
        let mut res = Response {
            status: if p.error.is_empty() { 200 } else { 422 },
            body: html.into_bytes(),
            ..Response::default()
        };
        res.set("Content-Type", "text/html; charset=utf-8");
        res
    }

    fn tabs(tb: &Table) -> String {
        let tag = if tb.read_only {
            format!("<span class=\"tag\">{}</span>", e(&t("read-only")))
        } else if tb.pk().is_empty() {
            format!(
                "<span class=\"tag\">{}</span>",
                e(&t("no single primary key: read-only"))
            )
        } else {
            String::new()
        };
        format!(
            "<p class=\"tabs\"><a href=\"/t/{0}\">{1}</a><a href=\"/t/{0}/structure\">{2}</a>{3}</p>",
            e(&tb.name),
            e(&t("Data")),
            e(&t("Structure")),
            tag
        )
    }

    fn cell(c: &Cell) -> String {
        if c.null {
            "<td class=\"mono\"><span class=\"null\">NULL</span></td>".into()
        } else {
            format!("<td class=\"mono\">{}</td>", e(&c.text))
        }
    }

    fn home(&self) -> Response {
        let mut p = Page::new(&t("Tables"), "");
        let mut list = Vec::new();
        match self.tables() {
            Ok(names) => {
                for n in names {
                    match self.describe(&n) {
                        Ok(tb) => list.push(tb),
                        Err(x) => {
                            p.error = x;
                            break;
                        }
                    }
                }
            }
            Err(x) => p.error = x,
        }
        p.tables = Some(list.iter().map(|tb| tb.name.clone()).collect());
        let mut rows = String::new();
        for tb in &list {
            let _ = write!(
                rows,
                "<tr><td class=\"mono\"><a href=\"/t/{0}\">{0}</a></td><td class=\"num mono\">{1}</td><td class=\"num mono\">{2}</td><td>{3}</td></tr>",
                e(&tb.name),
                tb.rows,
                tb.columns.len(),
                if tb.read_only {
                    format!("<span class=\"tag\">{}</span>", e(&t("read-only")))
                } else {
                    String::new()
                }
            );
        }
        let body = format!(
            "<table><thead><tr><th>{}</th><th class=\"num\">{}</th><th>{}</th><th></th></tr></thead><tbody>\n{rows}\n</tbody></table>",
            e(&t("Table")),
            e(&t("Rows")),
            e(&t("Columns"))
        );
        self.render(p, &body)
    }

    fn browse(&self, name: &str, q: &dyn Fn(&str) -> String) -> Response {
        let tb = match self.table(name) {
            Ok(tb) => tb,
            Err(r) => return r,
        };
        let mut p = Page::new(name, name);
        let cols: Vec<&Column> = tb.columns.iter().filter(|c| !c.secret).collect();
        let pk = tb.pk().to_string();
        let mut page: u64 = 1;
        if let Ok(n) = q("page").parse::<u64>() {
            if n > 1 && n < 1_000_000 {
                page = n;
            }
        }
        let dir = if q("dir") == "desc" { "desc" } else { "asc" };
        let sort = tb
            .col(&q("sort"))
            .filter(|c| !c.secret)
            .map(|c| c.name.clone())
            .unwrap_or_default();
        let (mut filter_col, mut needle) = (String::new(), String::new());
        let (mut matched, mut pages) = (0u64, 1u64);
        let mut rows: Vec<Vec<Cell>> = Vec::new();
        let mut keys: Vec<String> = Vec::new();
        let (mut prev, mut next) = (String::new(), String::new());
        let run = (|| -> Result<(), String> {
            let mut wh = String::new();
            let mut args = Vec::new();
            if let Some(fc) = tb.col(&q("col")).filter(|c| !c.secret) {
                if !q("q").is_empty() {
                    filter_col = fc.name.clone();
                    needle = q("q");
                    let esc = needle
                        .replace('!', "!!")
                        .replace('%', "!%")
                        .replace('_', "!_");
                    wh = format!(" WHERE {} LIKE ? ESCAPE '!'", self.text_cast(&fc.name));
                    args.push(Some(format!("%{esc}%")));
                }
            }
            matched = self.count(
                &format!("SELECT COUNT(*) FROM {}{wh}", Self::quote(&tb.name)),
                &args,
            )?;
            pages = matched.div_ceil(PAGE_SIZE).max(1);
            let mut order = String::new();
            if !sort.is_empty() {
                order = format!(" ORDER BY {} {}", Self::quote(&sort), dir.to_uppercase());
                if !pk.is_empty() && pk != sort {
                    order += &format!(", {}", Self::quote(&pk));
                }
            } else if !pk.is_empty() {
                order = format!(" ORDER BY {}", Self::quote(&pk));
            }
            if !cols.is_empty() {
                let sel: Vec<String> = cols.iter().map(|c| self.select_col(&c.name)).collect();
                let g = self.query(
                    &format!(
                        "SELECT {} FROM {}{wh}{order} LIMIT {PAGE_SIZE} OFFSET {}",
                        sel.join(", "),
                        Self::quote(&tb.name),
                        (page - 1) * PAGE_SIZE
                    ),
                    &args,
                )?;
                rows = g
                    .rows
                    .iter()
                    .map(|r| r.iter().map(|v| display(v, 80)).collect())
                    .collect();
                if let Some(at) = cols.iter().position(|c| c.name == pk) {
                    keys = rows
                        .iter()
                        .map(|r: &Vec<Cell>| r[at].text.clone())
                        .collect();
                }
            }
            let link = |n: u64| {
                let ns = n.to_string();
                let mut u = vec![("page", ns.as_str())];
                if !sort.is_empty() {
                    u.push(("sort", &sort));
                    u.push(("dir", dir));
                }
                if !needle.is_empty() {
                    u.push(("col", &filter_col));
                    u.push(("q", &needle));
                }
                format!("?{}", encode(&u))
            };
            if page > 1 {
                prev = link(page - 1);
            }
            if page < pages {
                next = link(page + 1);
            }
            Ok(())
        })();
        if let Err(x) = run {
            p.error = x;
        }
        let editable = !tb.read_only && !pk.is_empty();
        let mut out = Self::tabs(&tb);
        let mut opts = String::new();
        for c in &cols {
            let sel = if filter_col == c.name { "selected" } else { "" };
            let _ = write!(opts, "<option value=\"{0}\" {sel}>{0}</option>", e(&c.name));
        }
        let _ = write!(
            out,
            "\n<form class=\"bar\" method=\"get\"><label>{} <select name=\"col\">{opts}</select></label>\n<input name=\"q\" value=\"{}\" placeholder=\"{}\">{}\n<button>{}</button>{}\n<span class=\"grow\"></span><span class=\"mute mono\">{matched} {}</span>{}</form>\n",
            e(&t("Filter")),
            e(&needle),
            e(&t("contains")),
            if sort.is_empty() {
                String::new()
            } else {
                format!(
                    "<input type=\"hidden\" name=\"sort\" value=\"{}\"><input type=\"hidden\" name=\"dir\" value=\"{dir}\">",
                    e(&sort)
                )
            },
            e(&t("Apply")),
            if needle.is_empty() {
                String::new()
            } else {
                format!("<a href=\"/t/{}\">{}</a>", e(&tb.name), e(&t("Clear")))
            },
            e(&t("rows")),
            if editable {
                format!(
                    "<a class=\"primary\" href=\"/t/{}/edit\">{}</a>",
                    e(&tb.name),
                    e(&t("New row"))
                )
            } else {
                String::new()
            }
        );
        if rows.is_empty() {
            let _ = write!(out, "<p class=\"mute\">{}</p>", e(&t("No rows.")));
        } else {
            let mut heads = String::new();
            for c in &cols {
                let d = if sort == c.name && dir == "asc" {
                    "desc"
                } else {
                    "asc"
                };
                let mut u = vec![("sort", c.name.as_str()), ("dir", d)];
                if !needle.is_empty() {
                    u.push(("col", &filter_col));
                    u.push(("q", &needle));
                }
                let arrow = if sort == c.name {
                    if dir == "asc" { " ↑" } else { " ↓" }
                } else {
                    ""
                };
                let _ = write!(
                    heads,
                    "<th><a href=\"?{}\">{}{arrow}</a></th>",
                    e(&encode(&u)),
                    e(&c.name)
                );
            }
            let mut body = String::new();
            for (i, row) in rows.iter().enumerate() {
                body.push_str("<tr>");
                if editable {
                    let _ = write!(
                        body,
                        "<td><a href=\"/t/{}/edit?{}\">{}</a></td>",
                        e(&tb.name),
                        e(&encode(&[("pk", keys.get(i).map_or("", String::as_str))])),
                        e(&t("Edit"))
                    );
                }
                for c in row {
                    body.push_str(&Self::cell(c));
                }
                body.push_str("</tr>");
            }
            let _ = write!(
                out,
                "<div class=\"scroll\"><table><thead><tr>{}{heads}</tr></thead><tbody>\n{body}\n</tbody></table></div>\n<p class=\"pager\">{}<span class=\"mono\">{page} / {pages}</span>{}</p>\n",
                if editable { "<th></th>" } else { "" },
                if prev.is_empty() {
                    String::new()
                } else {
                    format!("<a href=\"{}\">{}</a>", e(&prev), e(&t("Previous")))
                },
                if next.is_empty() {
                    String::new()
                } else {
                    format!("<a href=\"{}\">{}</a>", e(&next), e(&t("Next")))
                }
            );
        }
        if tb.has_secrets() {
            let _ = write!(
                out,
                "<p class=\"mute\">{}</p>",
                e(&t("Secret columns are hidden."))
            );
        }
        self.render(p, &out)
    }

    fn structure(&self, name: &str) -> Response {
        let tb = match self.table(name) {
            Ok(tb) => tb,
            Err(r) => return r,
        };
        let mut rows = String::new();
        for c in &tb.columns {
            let _ = write!(
                rows,
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td><td>{}</td><td class=\"mono\">{}</td><td>{}</td><td>{}</td></tr>",
                e(&c.name),
                e(&c.ty),
                e(&t(if c.nullable { "yes" } else { "no" })),
                e(&c.default),
                if c.primary {
                    "<span class=\"tag\">PK</span>"
                } else {
                    ""
                },
                if c.secret {
                    format!("<span class=\"tag\">{}</span>", e(&t("hidden")))
                } else {
                    String::new()
                }
            );
        }
        let body = format!(
            "{}<table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th>{}</th><th></th></tr></thead><tbody>\n{rows}\n</tbody></table>",
            Self::tabs(&tb),
            e(&t("Column")),
            e(&t("Type")),
            e(&t("Null")),
            e(&t("Default")),
            e(&t("Key"))
        );
        self.render(Page::new(&tb.name, &tb.name), &body)
    }

    fn load_row(&self, tb: &Table, key: &str) -> Result<Vec<Field>, String> {
        let cols: Vec<&Column> = tb.columns.iter().filter(|c| !c.secret).collect();
        let sel: Vec<String> = cols.iter().map(|c| self.select_col(&c.name)).collect();
        let g = self.query(
            &format!(
                "SELECT {} FROM {} WHERE {}",
                sel.join(", "),
                Self::quote(&tb.name),
                self.key_expr(tb.pk())
            ),
            &[Some(key.to_string())],
        )?;
        if g.rows.len() != 1 {
            return Err(t("Row not found."));
        }
        Ok(cols
            .into_iter()
            .zip(&g.rows[0])
            .map(|(c, v)| Field {
                col: c.clone(),
                value: v.clone().unwrap_or_default(),
                null: v.is_none(),
            })
            .collect())
    }

    fn edit_page(&self, tb: &Table, key: &str, new: bool, fields: &[Field]) -> String {
        let mut out = Self::tabs(tb);
        let _ = writeln!(
            out,
            "<form method=\"post\" class=\"edit\"><input type=\"hidden\" name=\"_csrf\" value=\"{}\"><input type=\"hidden\" name=\"pk\" value=\"{}\">",
            e(&self.csrf),
            e(key)
        );
        for f in fields {
            let n = e(&f.col.name);
            let _ = writeln!(
                out,
                "<div class=\"row\"><label class=\"mono\" for=\"v_{n}\">{n}</label><span class=\"mute mono\">{}</span>",
                e(&f.col.ty)
            );
            if !new && f.col.primary {
                let _ = write!(out, "<span class=\"mono\">{}</span>", e(&f.value));
            } else {
                let _ = write!(
                    out,
                    "<textarea id=\"v_{n}\" name=\"v_{n}\" rows=\"1\">\n{}</textarea>",
                    e(&f.value)
                );
                if f.col.nullable {
                    let _ = write!(
                        out,
                        "<label class=\"nul\"><input type=\"checkbox\" name=\"null_{n}\" value=\"1\" {}> NULL</label>",
                        if f.null { "checked" } else { "" }
                    );
                }
            }
            out.push('\n');
            if !new {
                let _ = write!(
                    out,
                    "<input type=\"hidden\" name=\"o_{n}\" value=\"{}\">",
                    e(&f.value)
                );
                if f.null {
                    let _ = write!(
                        out,
                        "<input type=\"hidden\" name=\"onull_{n}\" value=\"1\">"
                    );
                }
            }
            out.push_str("</div>");
        }
        let _ = write!(
            out,
            "\n<div class=\"actions\"><button class=\"primary\">{}</button>{}<a href=\"/t/{}\">{}</a></div></form>\n",
            e(&t("Save")),
            if new {
                String::new()
            } else {
                format!(
                    "<a class=\"danger\" href=\"/t/{}/delete?{}\">{}</a>",
                    e(&tb.name),
                    e(&encode(&[("pk", key)])),
                    e(&t("Delete"))
                )
            },
            e(&tb.name),
            e(&t("Cancel"))
        );
        if new {
            let _ = write!(
                out,
                "<p class=\"mute\">{}</p>",
                e(&t("Empty fields take the column default."))
            );
        }
        if tb.has_secrets() {
            let _ = write!(
                out,
                "<p class=\"mute\">{}</p>",
                e(&t("Secret columns are hidden."))
            );
        }
        out
    }

    fn edit_form(&self, name: &str, q: &dyn Fn(&str) -> String) -> Response {
        let tb = match self.editable(name) {
            Ok(tb) => tb,
            Err(r) => return r,
        };
        let key = q("pk");
        let mut p = Page::new(name, name);
        if q("saved") == "1" {
            p.notice = t("Saved.");
        }
        let fields = if key.is_empty() {
            tb.columns
                .iter()
                .filter(|c| !c.secret)
                .map(|c| Field {
                    col: c.clone(),
                    value: String::new(),
                    null: false,
                })
                .collect()
        } else {
            self.load_row(&tb, &key).unwrap_or_else(|x| {
                p.error = x;
                Vec::new()
            })
        };
        let body = self.edit_page(&tb, &key, key.is_empty(), &fields);
        self.render(p, &body)
    }

    fn save(&self, name: &str, f: &dyn Fn(&str) -> String) -> Response {
        let tb = match self.editable(name) {
            Ok(tb) => tb,
            Err(r) => return r,
        };
        let key = f("pk");
        let new = key.is_empty();
        let pk = tb.pk().to_string();
        let mut fields = Vec::new();
        let res = (|| -> Result<String, String> {
            let (mut cols, mut vals, mut args) = (Vec::new(), Vec::new(), Vec::new());
            for c in tb.columns.iter().filter(|c| !c.secret) {
                let fl = Field {
                    col: c.clone(),
                    value: f(&format!("v_{}", c.name)),
                    null: f(&format!("null_{}", c.name)) == "1",
                };
                let skip = if new {
                    !fl.null && fl.value.is_empty()
                } else {
                    let was_null = f(&format!("onull_{}", c.name)) == "1";
                    c.name == pk
                        || (fl.null == was_null
                            && (fl.null || fl.value == f(&format!("o_{}", c.name))))
                };
                if !skip {
                    vals.push(self.param(c)?);
                    cols.push(Self::quote(&c.name));
                    args.push(if fl.null {
                        None
                    } else {
                        Some(fl.value.clone())
                    });
                }
                fields.push(fl);
            }
            if new {
                if cols.is_empty() {
                    return Err(t("Fill at least one field."));
                }
                self.query(
                    &format!(
                        "INSERT INTO {} ({}) VALUES ({})",
                        Self::quote(&tb.name),
                        cols.join(", "),
                        vals.join(", ")
                    ),
                    &args,
                )?;
                Self::log(&tf("quarry: row added to %s\n", &[&tb.name]));
                let k = f(&format!("v_{pk}"));
                return Ok(if k.is_empty() {
                    format!("/t/{}", tb.name)
                } else {
                    format!(
                        "/t/{}/edit?{}",
                        tb.name,
                        encode(&[("pk", &k), ("saved", "1")])
                    )
                });
            }
            if !cols.is_empty() {
                let sets: Vec<String> = cols
                    .iter()
                    .zip(&vals)
                    .map(|(c, v)| format!("{c} = {v}"))
                    .collect();
                args.push(Some(key.clone()));
                let n = self
                    .query(
                        &format!(
                            "UPDATE {} SET {} WHERE {}",
                            Self::quote(&tb.name),
                            sets.join(", "),
                            self.key_expr(&pk)
                        ),
                        &args,
                    )?
                    .affected;
                if n > 1 {
                    return Err("more than one row updated".into());
                }
                Self::log(&tf("quarry: row %s updated in %s\n", &[&key, &tb.name]));
            }
            Ok(format!(
                "/t/{}/edit?{}",
                tb.name,
                encode(&[("pk", &key), ("saved", "1")])
            ))
        })();
        match res {
            Ok(target) => redirect(&target),
            Err(x) => {
                let mut p = Page::new(name, name);
                p.error = x;
                let body = self.edit_page(&tb, &key, new, &fields);
                self.render(p, &body)
            }
        }
    }

    fn delete_form(&self, name: &str, q: &dyn Fn(&str) -> String) -> Response {
        let tb = match self.editable(name) {
            Ok(tb) => tb,
            Err(r) => return r,
        };
        let key = q("pk");
        let mut p = Page::new(name, name);
        let fields = self.load_row(&tb, &key).unwrap_or_else(|x| {
            p.error = x;
            Vec::new()
        });
        let mut rows = String::new();
        for f in &fields {
            let _ = write!(
                rows,
                "<tr><td class=\"mono\">{}</td><td class=\"mono\">{}</td></tr>",
                e(&f.col.name),
                if f.null {
                    "NULL".to_string()
                } else {
                    e(&f.value)
                }
            );
        }
        let body = format!(
            "{}<p>{}</p><table><tbody>{rows}</tbody></table>\n<form method=\"post\" class=\"actions\"><input type=\"hidden\" name=\"_csrf\" value=\"{}\"><input type=\"hidden\" name=\"pk\" value=\"{}\"><button class=\"danger\">{}</button><a href=\"/t/{}/edit?{}\">{}</a></form>",
            Self::tabs(&tb),
            e(&t("Delete this row? This cannot be undone.")),
            e(&self.csrf),
            e(&key),
            e(&t("Delete")),
            e(&tb.name),
            e(&encode(&[("pk", &key)])),
            e(&t("Cancel"))
        );
        self.render(p, &body)
    }

    fn delete(&self, name: &str, f: &dyn Fn(&str) -> String) -> Response {
        let tb = match self.editable(name) {
            Ok(tb) => tb,
            Err(r) => return r,
        };
        let key = f("pk");
        let res = self
            .query(
                &format!(
                    "DELETE FROM {} WHERE {}",
                    Self::quote(&tb.name),
                    self.key_expr(tb.pk())
                ),
                &[Some(key.clone())],
            )
            .and_then(|g| {
                if g.affected == 0 {
                    Err(t("Row not found."))
                } else {
                    Ok(())
                }
            });
        match res {
            Ok(()) => {
                Self::log(&tf("quarry: row %s deleted from %s\n", &[&key, &tb.name]));
                redirect(&format!("/t/{}", tb.name))
            }
            Err(x) => {
                let mut p = Page::new(name, name);
                p.error = x;
                self.render(p, &format!("<p><a href=\"/\">{}</a></p>", e(&t("Tables"))))
            }
        }
    }

    fn sql_page(&self, p: Page, s: &SqlState) -> Response {
        let mut out = format!(
            "<form method=\"post\" class=\"sql\"><input type=\"hidden\" name=\"_csrf\" value=\"{}\"><textarea name=\"q\" rows=\"6\" class=\"mono\" spellcheck=\"false\">\n{}</textarea>\n<div class=\"actions\"><button class=\"primary\">{}</button><label><input type=\"checkbox\" name=\"write\" value=\"1\" {}> {}</label></div></form>\n",
            e(&self.csrf),
            e(&s.query),
            e(&t("Run")),
            if s.write { "checked" } else { "" },
            e(&t("I confirm this statement can change data"))
        );
        if s.ran {
            let _ = writeln!(
                out,
                "<p class=\"mute mono\">{}{}</p>",
                e(&s.took),
                if s.cols.is_empty() {
                    format!(" · {} {}", s.affected, e(&t("rows affected")))
                } else {
                    String::new()
                }
            );
        }
        if !s.cols.is_empty() {
            out.push_str("<div class=\"scroll\"><table><thead><tr>");
            for c in &s.cols {
                let _ = write!(out, "<th class=\"mono\">{}</th>", e(c));
            }
            out.push_str("</tr></thead><tbody>");
            for r in &s.rows {
                out.push_str("<tr>");
                for c in r {
                    out.push_str(&Self::cell(c));
                }
                out.push_str("</tr>");
            }
            out.push_str("</tbody></table></div>");
            if s.more {
                let _ = write!(
                    out,
                    "<p class=\"mute\">{}</p>",
                    e(&tf("First %d rows shown.", &[&SQL_ROWS]))
                );
            }
        }
        self.render(p, &out)
    }

    fn sql_run(&self, f: &dyn Fn(&str) -> String) -> Response {
        let mut s = SqlState {
            query: f("q"),
            write: f("write") == "1",
            ..SqlState::default()
        };
        let mut p = Page::new("SQL", "/sql");
        let res = (|| -> Result<(), String> {
            let q = single(&s.query)?;
            let read = READ_VERBS.contains(&verb(&q).as_str());
            if !read && !s.write {
                return Err(t(
                    "This statement can change data: tick the confirmation box.",
                ));
            }
            let start = Instant::now();
            let g = self.query(&q, &[]);
            s.took = format!("{}ms", start.elapsed().as_millis());
            let g = g?;
            if read {
                s.more = g.rows.len() > SQL_ROWS;
                s.rows = g
                    .rows
                    .iter()
                    .take(SQL_ROWS)
                    .map(|r| r.iter().map(|v| display(v, 500)).collect())
                    .collect();
                s.cols = g.cols;
            } else {
                s.affected = g.affected;
                Self::log(&tf("quarry: SQL statement run (%s)\n", &[&verb(&q)]));
            }
            s.ran = true;
            Ok(())
        })();
        if let Err(x) = res {
            p.error = x;
        }
        self.sql_page(p, &s)
    }
}

#[derive(Default)]
struct SqlState {
    query: String,
    write: bool,
    cols: Vec<String>,
    rows: Vec<Vec<Cell>>,
    more: bool,
    affected: u64,
    ran: bool,
    took: String,
}

fn redirect(to: &str) -> Response {
    let mut r = text(303, "");
    r.body.clear();
    r.set("Location", to);
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_names() {
        for n in [
            "password",
            "password_hash",
            "api_key",
            "reset_token",
            "secret",
            "key",
        ] {
            assert!(is_secret(n), "{n}");
        }
        for n in ["keyboard", "monkey", "title", "hashtag", "tokens"] {
            assert!(!is_secret(n), "{n}");
        }
    }

    #[test]
    fn one_statement() {
        assert_eq!(single("SELECT 1;").unwrap(), "SELECT 1");
        assert_eq!(single("SELECT ';'").unwrap(), "SELECT ';'");
        assert!(single("SELECT 1; SELECT 2").is_err());
        assert!(single("  ").is_err());
        assert_eq!(verb("(SELECT 1)"), "select");
    }

    #[test]
    fn query_encoding() {
        assert_eq!(
            encode(&[("q", "50% off"), ("col", "a")]),
            "col=a&q=50%25+off"
        );
    }
}
