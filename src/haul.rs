//! Background jobs declared in contract/jobs.toml and scheduled tasks declared
//! in contract/shift.toml.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use jiff::Zoned;
use jiff::tz::TimeZone;

use crate::auth::sqlstore::{db_time, parse_db_time};
use crate::data::Database;
use crate::i18n::{t, tf};
use crate::repo::Db;
use crate::schema::Schema;
use crate::value::Value;

/// The stratum that creates the job and schedule tables.
pub const STRATUM: &str = r#"description = "Background jobs and scheduled tasks"
reversible  = true

[[op]]
create_table = "seha_haul"
columns = [
  { name = "id",           type = "uuid",      primary = true },
  { name = "queue",        type = "string",    length = 64 },
  { name = "job",          type = "string",    length = 200 },
  { name = "input",        type = "text" },
  { name = "attempts",     type = "integer",   default = 0 },
  { name = "max_attempts", type = "integer" },
  { name = "status",       type = "string",    length = 16 },
  { name = "run_at",       type = "timestamp" },
  { name = "locked_by",    type = "string",    length = 64, nullable = true },
  { name = "locked_until", type = "timestamp", nullable = true },
  { name = "last_error",   type = "text",      nullable = true },
  { name = "created_at",   type = "timestamp" },
  { name = "updated_at",   type = "timestamp" },
]

[[op]]
create_index = "seha_haul_ready_idx"
table = "seha_haul"
keys = ["status", "queue", "run_at"]

[[op]]
create_table = "seha_shift"
columns = [
  { name = "id",     type = "string",    length = 255, primary = true },
  { name = "shift",  type = "string",    length = 200 },
  { name = "slot",   type = "timestamp" },
  { name = "ran_at", type = "timestamp" },
]
"#;

/// Set by `lode haul`: the application runs its workers instead of serving HTTP.
pub const PROCESS_ENV: &str = "SEHA_PROCESS";

const STOPPED: &str = "worker stopped while running the job";
const JOB_KEYS: [&str; 6] = ["name", "queue", "input", "timeout", "attempts", "backoff"];
const SHIFT_KEYS: [&str; 5] = ["name", "every", "zone", "job", "input"];

/// Whether the process was started by `lode haul`.
pub fn worker_mode() -> bool {
    std::env::var(PROCESS_ENV).is_ok_and(|v| v == "haul")
}

fn job_name(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() <= 4 && parts.iter().all(|p| ident(p))
}

fn ident(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 41
        && b[0].is_ascii_lowercase()
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
}

/// Formats seconds the way Go prints a time.Duration.
pub fn go_duration(secs: f64) -> String {
    let ns = (secs * 1e9).round() as i64;
    if ns == 0 {
        return "0s".into();
    }
    let sign = if ns < 0 { "-" } else { "" };
    let ns = ns.unsigned_abs();
    let frac = |v: u64, unit: u64| {
        let (whole, rest) = (v / unit, v % unit);
        if rest == 0 {
            return whole.to_string();
        }
        let digits = unit.to_string().len() - 1;
        let r = format!("{rest:0digits$}");
        format!("{whole}.{}", r.trim_end_matches('0'))
    };
    if ns < 1_000 {
        return format!("{sign}{ns}ns");
    }
    if ns < 1_000_000 {
        return format!("{sign}{}µs", frac(ns, 1_000));
    }
    if ns < 1_000_000_000 {
        return format!("{sign}{}ms", frac(ns, 1_000_000));
    }
    let h = ns / 3_600_000_000_000;
    let m = ns % 3_600_000_000_000 / 60_000_000_000;
    let s = ns % 60_000_000_000;
    let mut out = String::from(sign);
    if h > 0 {
        out += &format!("{h}h");
    }
    if h > 0 || m > 0 {
        out += &format!("{m}m");
    }
    out + &frac(s, 1_000_000_000) + "s"
}

fn duration(v: Option<&Value>, default: f64, lo: f64, hi: f64) -> Result<f64, String> {
    let s = match v {
        None => return Ok(default),
        Some(Value::Str(s)) if s.is_empty() => return Ok(default),
        Some(Value::Str(s)) => s.clone(),
        Some(other) => crate::json::compact(other),
    };
    match crate::config::duration(&s) {
        Ok(d) if (lo..=hi).contains(&d) => Ok(d),
        _ => Err(tf(
            "duration %q must be between %s and %s",
            &[&s, &go_duration(lo), &go_duration(hi)],
        )),
    }
}

// Schedules: minute hour day-of-month month day-of-week.

fn number(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(s.parse::<u32>().unwrap_or(u32::MAX))
}

fn field(f: &str, lo: u32, hi: u32) -> Result<u64, String> {
    let mut bits = 0u64;
    for whole in f.split(',') {
        let mut part = whole;
        let mut step = 1;
        if let Some((p, s)) = whole.split_once('/') {
            match number(s) {
                Some(n) if (1..=hi).contains(&n) => step = n,
                _ => return Err(tf("invalid step in %q", &[&whole])),
            }
            part = p;
        }
        let (a, b) = if part == "*" {
            (lo, hi)
        } else if let Some((x, y)) = part.split_once('-') {
            match (number(x), number(y)) {
                (Some(x), Some(y)) if x <= y => (x, y),
                _ => return Err(tf("invalid range %q", &[&part])),
            }
        } else {
            let Some(v) = number(part) else {
                return Err(tf("invalid value %q", &[&part]));
            };
            (v, if step > 1 { hi } else { v })
        };
        if a < lo || b > hi {
            return Err(tf("%q is outside %d-%d", &[&part, &lo, &hi]));
        }
        for v in (a..=b).step_by(step as usize) {
            bits |= 1 << v;
        }
    }
    Ok(bits)
}

/// A parsed schedule expression.
#[derive(Debug, Clone)]
pub struct Cron {
    min: u64,
    hour: u64,
    dom: u64,
    mon: u64,
    dow: u64,
    dom_any: bool,
    dow_any: bool,
}

impl Cron {
    pub fn parse(expr: &str) -> Result<Cron, String> {
        let f: Vec<&str> = expr.split_whitespace().collect();
        if f.len() != 5 {
            return Err(t("five fields expected: minute hour day month weekday"));
        }
        let mut dow = field(f[4], 0, 7)?;
        if dow & (1 << 7) != 0 {
            dow |= 1;
        }
        Ok(Cron {
            min: field(f[0], 0, 59)?,
            hour: field(f[1], 0, 23)?,
            dom: field(f[2], 1, 31)?,
            mon: field(f[3], 1, 12)?,
            dow,
            dom_any: f[2] == "*",
            dow_any: f[4] == "*",
        })
    }

    fn day_matches(&self, z: &Zoned) -> bool {
        if self.hour >> z.hour() & 1 == 0 || self.mon >> z.month() & 1 == 0 {
            return false;
        }
        let dom = self.dom >> z.day() & 1 == 1;
        let dow = self.dow >> z.weekday().to_sunday_zero_offset() & 1 == 1;
        match (self.dom_any, self.dow_any) {
            (true, true) => true,
            (true, false) => dow,
            (false, true) => dom,
            (false, false) => dom || dow,
        }
    }

    /// The first minute strictly after the Unix second `after`, in zone;
    /// None when the expression never runs within five years.
    pub fn next(&self, zone: &TimeZone, after: i64) -> Option<Zoned> {
        let mut t = after.div_euclid(60) * 60 + 60;
        let end = t + 366 * 24 * 3600 * 5;
        while t < end {
            let z = Timestamp::from_second(t).ok()?.to_zoned(zone.clone());
            if !self.day_matches(&z) {
                // Nothing matches before the next hour of the local clock.
                t += (60 - i64::from(z.minute())) * 60;
                continue;
            }
            if self.min >> z.minute() & 1 == 1 {
                return Some(z);
            }
            t += 60;
        }
        None
    }
}

/// Loads a zone by IANA name; "Local" and unknown names are refused.
pub fn load_zone(name: &str) -> Result<TimeZone, String> {
    if name.is_empty() || name == "Local" {
        return Err(tf("unknown zone %q", &[&name]));
    }
    TimeZone::get(name).map_err(|_| tf("unknown zone %q", &[&name]))
}

/// "2026-12-21 06:30 CET": the slot as the zone's clock shows it.
pub fn label(z: &Zoned) -> String {
    z.strftime("%Y-%m-%d %H:%M %Z").to_string()
}

// Declarations.

/// A job of contract/jobs.toml.
#[derive(Debug, Clone)]
pub struct Job {
    pub name: String,
    pub queue: String,
    pub input: Schema,
    pub input_file: String,
    pub timeout: f64,
    pub attempts: i64,
    pub backoff: f64,
}

/// A scheduled task of contract/shift.toml.
#[derive(Debug, Clone)]
pub struct Shift {
    pub name: String,
    pub every: String,
    pub zone: TimeZone,
    pub job: String,
    pub input: Value,
    cron: Cron,
}

impl Shift {
    /// The first slot strictly after the Unix second `after`.
    pub fn next(&self, after: i64) -> Option<Zoned> {
        self.cron.next(&self.zone, after)
    }
}

/// The declarations of a project.
#[derive(Debug, Clone, Default)]
pub struct Set {
    pub jobs: BTreeMap<String, Job>,
    pub shifts: Vec<Shift>,
}

fn read(path: &Path) -> Result<BTreeMap<String, Value>, String> {
    if !path.exists() {
        return Ok(BTreeMap::new());
    }
    match crate::toml::load(path).map_err(|e| e.to_string())? {
        Value::Object(m) => Ok(m),
        _ => Err("table expected".into()),
    }
}

fn unknown(entry: &BTreeMap<String, Value>, allowed: &[&str]) -> Result<(), String> {
    let extra: Vec<&str> = entry
        .keys()
        .map(String::as_str)
        .filter(|k| !allowed.contains(k))
        .collect();
    if extra.is_empty() {
        Ok(())
    } else {
        Err(tf("unknown keys: %s", &[&extra.join(", ")]))
    }
}

fn schema_file(contract: &Path, rel: &str) -> Result<Schema, String> {
    let escapes = rel.starts_with('/') || rel.contains('\\') || rel.split('/').any(|p| p == "..");
    let path = contract.join(rel);
    let inside = match (
        std::fs::canonicalize(&path),
        std::fs::canonicalize(contract),
    ) {
        (Ok(p), Ok(base)) => p.starts_with(&base) && p != base,
        _ => true,
    };
    if escapes || !inside {
        return Err(tf("input: %w", &[&"path escapes contract/"]));
    }
    let raw = std::fs::read(&path).map_err(|_| {
        tf(
            "input: %w",
            &[&format!("open {rel}: no such file or directory")],
        )
    })?;
    Schema::compile(&raw).map_err(|e| tf("input %s: %w", &[&rel, &e]))
}

fn build_job(rj: &BTreeMap<String, Value>, contract: &Path) -> Result<Job, String> {
    unknown(rj, &JOB_KEYS)?;
    let name = rj.get("name").and_then(Value::as_str).unwrap_or("");
    if !job_name(name) {
        return Err(t(
            "name must look like mail.welcome (lowercase, dot-separated)",
        ));
    }
    let queue = match rj.get("queue") {
        None => "default".to_string(),
        Some(Value::Str(s)) if s.is_empty() => "default".to_string(),
        Some(Value::Str(s)) if ident(s) => s.clone(),
        Some(v) => {
            let shown = v
                .as_str()
                .map_or_else(|| crate::json::compact(v), String::from);
            return Err(tf("invalid queue %q", &[&shown]));
        }
    };
    let rel = match rj.get("input").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s,
        _ => return Err(t("input is required (JSON Schema file in contract/)")),
    };
    let input = schema_file(contract, rel)?;
    let timeout =
        duration(rj.get("timeout"), 60.0, 1.0, 3600.0).map_err(|e| tf("timeout: %w", &[&e]))?;
    let backoff =
        duration(rj.get("backoff"), 10.0, 1.0, 3600.0).map_err(|e| tf("backoff: %w", &[&e]))?;
    let attempts = match rj.get("attempts") {
        None => 3,
        Some(Value::Int(n)) if (1..=25).contains(n) => *n,
        Some(_) => return Err(t("attempts must be between 1 and 25")),
    };
    Ok(Job {
        name: name.to_string(),
        queue,
        input,
        input_file: rel.to_string(),
        timeout,
        attempts,
        backoff,
    })
}

fn build_shift(
    rs: &BTreeMap<String, Value>,
    jobs: &BTreeMap<String, Job>,
) -> Result<Shift, String> {
    unknown(rs, &SHIFT_KEYS)?;
    let name = rs.get("name").and_then(Value::as_str).unwrap_or("");
    if !job_name(name) {
        return Err(t(
            "name must look like reports.daily (lowercase, dot-separated)",
        ));
    }
    let zone_name = rs.get("zone").and_then(Value::as_str).unwrap_or("");
    if zone_name.is_empty() {
        return Err(t(
            "zone is required (for example \"UTC\" or \"Europe/Paris\")",
        ));
    }
    let zone = load_zone(zone_name)?;
    let every = rs.get("every").and_then(Value::as_str).unwrap_or("");
    let cron = Cron::parse(every).map_err(|e| tf("every %q: %w", &[&every, &e]))?;
    let job_ref = rs.get("job").and_then(Value::as_str).unwrap_or("");
    let Some(job) = jobs.get(job_ref) else {
        return Err(tf("unknown job %q", &[&job_ref]));
    };
    let input = rs
        .get("input")
        .cloned()
        .unwrap_or_else(|| Value::Object(BTreeMap::new()));
    let input = job.input.validate(&input).map_err(|errs| {
        tf(
            "input does not match %s: %s %s",
            &[&job.input_file, &errs[0].path, &errs[0].rule],
        )
    })?;
    let sh = Shift {
        name: name.to_string(),
        every: every.to_string(),
        zone,
        job: job.name.clone(),
        input,
        cron,
    };
    // 2000-01-01T00:00:00Z
    if sh.next(946_684_800).is_none() {
        return Err(tf("every %q: never runs", &[&every]));
    }
    Ok(sh)
}

fn entry_label(v: &Value, i: usize) -> String {
    match v.get("name").and_then(Value::as_str) {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => format!("#{}", i + 1),
    }
}

/// Reads contract/jobs.toml and contract/shift.toml; both are optional.
pub fn load(root: &Path) -> Result<Set, String> {
    let contract = root.join("contract");
    let raw = read(&contract.join("jobs.toml"))
        .and_then(|r| unknown(&r, &["job"]).map(|_| r))
        .map_err(|e| tf("contract/jobs.toml: %w", &[&e]))?;
    let mut errs = Vec::new();
    let mut set = Set::default();
    let empty = Vec::new();
    for (i, v) in raw
        .get("job")
        .and_then(Value::as_array)
        .unwrap_or(&empty)
        .iter()
        .enumerate()
    {
        let built = match v.as_object() {
            Some(rj) => build_job(rj, &contract),
            None => Err("table expected".into()),
        };
        match built {
            Err(e) => errs.push(tf("job %s: %w", &[&entry_label(v, i), &e])),
            Ok(j) if set.jobs.contains_key(&j.name) => {
                errs.push(tf("job %s: duplicate name", &[&j.name]))
            }
            Ok(j) => {
                set.jobs.insert(j.name.clone(), j);
            }
        }
    }
    let raw =
        match read(&contract.join("shift.toml")).and_then(|r| unknown(&r, &["shift"]).map(|_| r)) {
            Ok(r) => r,
            Err(e) => {
                errs.push(tf("contract/shift.toml: %w", &[&e]));
                BTreeMap::new()
            }
        };
    let mut seen = BTreeSet::new();
    for (i, v) in raw
        .get("shift")
        .and_then(Value::as_array)
        .unwrap_or(&empty)
        .iter()
        .enumerate()
    {
        let built = match v.as_object() {
            Some(rs) => build_shift(rs, &set.jobs),
            None => Err("table expected".into()),
        };
        match built {
            Err(e) => errs.push(tf("shift %s: %w", &[&entry_label(v, i), &e])),
            Ok(s) if seen.contains(&s.name) => {
                errs.push(tf("shift %s: duplicate name", &[&s.name]))
            }
            Ok(s) => {
                seen.insert(s.name.clone());
                set.shifts.push(s);
            }
        }
    }
    if errs.is_empty() {
        Ok(set)
    } else {
        Err(errs.join("\n"))
    }
}

// Queue.

fn now_secs() -> f64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0.0, |d| d.as_secs_f64())
}

/// A time as every core writes it in the job tables.
fn at(secs: f64) -> Value {
    let ns = (secs * 1e9) as i64;
    Value::Str(db_time(ns - ns.rem_euclid(1000)))
}

/// A UUID v7.
pub fn new_id(now: f64) -> String {
    let ms = (now * 1000.0) as u64;
    let mut b = [0u8; 16];
    b[..6].copy_from_slice(&ms.to_be_bytes()[2..]);
    crate::gateway::support::random(&mut b[6..]);
    b[6] = b[6] & 0x0f | 0x70;
    b[8] = b[8] & 0x3f | 0x80;
    let h = crate::auth::codec::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// A failed job, as `lode haul:failed` lists it.
#[derive(Debug, Clone)]
pub struct Failed {
    pub id: String,
    pub job: String,
    pub attempts: i64,
    pub error: String,
    pub updated_at: String,
}

type Clock = Arc<dyn Fn() -> f64 + Send + Sync>;

/// Sends jobs and manages failed ones.
#[derive(Clone)]
pub struct Queue {
    pub set: Arc<Set>,
    pub db: Arc<dyn Database>,
    now: Clock,
}

impl Queue {
    pub fn new(set: Set, db: Arc<dyn Database>) -> Queue {
        Queue {
            set: Arc::new(set),
            db,
            now: Arc::new(now_secs),
        }
    }

    /// Reads the project's declarations.
    pub fn open(root: &Path, db: Arc<dyn Database>) -> Result<Queue, String> {
        Ok(Queue::new(load(root)?, db))
    }

    /// Replaces the clock (tests).
    pub fn with_clock(mut self, now: impl Fn() -> f64 + Send + Sync + 'static) -> Queue {
        self.now = Arc::new(now);
        self
    }

    pub fn now(&self) -> f64 {
        (self.now)()
    }

    fn insert(
        &self,
        name: &str,
        input: &Value,
        delay: f64,
    ) -> Result<(String, Vec<Value>), String> {
        let Some(j) = self.set.jobs.get(name) else {
            return Err(tf("unknown job %q", &[&name]));
        };
        if delay < 0.0 {
            return Err("negative delay".into());
        }
        let norm = j
            .input
            .validate(input)
            .map_err(|errs| tf("job %s: %s %s", &[&name, &errs[0].path, &errs[0].rule]))?;
        let now = self.now();
        let id = new_id(now);
        let vals = vec![
            Value::Str(id.clone()),
            Value::Str(j.queue.clone()),
            Value::Str(j.name.clone()),
            Value::Str(crate::json::canonical(&norm)),
            Value::Int(j.attempts),
            Value::Str("ready".into()),
            at(now + delay),
            at(now),
            at(now),
        ];
        Ok((id, vals))
    }

    /// Queues a job to run after delay seconds; returns its id.
    pub fn send(&self, name: &str, input: &Value, delay: f64) -> Result<String, String> {
        let (id, vals) = self.insert(name, input, delay)?;
        self.db.exec(INSERT_JOB, &vals).map_err(|e| e.to_string())?;
        Ok(id)
    }

    /// The most recent failed jobs.
    pub fn failed(&self, limit: i64) -> Result<Vec<Failed>, String> {
        let rows = self
            .db
            .select(
                r#"SELECT "id", "job", "attempts", "last_error", "updated_at" FROM "seha_haul" WHERE "status" = ? ORDER BY "updated_at" DESC LIMIT ?"#,
                &[Value::Str("failed".into()), Value::Int(limit)],
            )
            .map_err(|e| e.to_string())?;
        Ok(rows
            .iter()
            .map(|r| {
                let s = |k: &str| match r.get(k) {
                    Some(Value::Str(s)) => s.clone(),
                    Some(Value::Null) | None => String::new(),
                    Some(v) => crate::json::compact(v),
                };
                let when = s("updated_at");
                let updated_at = parse_db_time(&when)
                    .or_else(|| crate::repo::parse_time(&when))
                    .map(|ns| crate::auth::codec::format_rfc3339(ns - ns.rem_euclid(1_000_000_000)))
                    .unwrap_or(when);
                Failed {
                    id: s("id"),
                    job: s("job"),
                    attempts: r.get("attempts").and_then(Value::as_int).unwrap_or(0),
                    error: s("last_error"),
                    updated_at,
                }
            })
            .collect())
    }

    /// Puts failed jobs back in the queue: one by id, or all with "".
    pub fn retry(&self, id: &str) -> Result<u64, String> {
        let now = at(self.now());
        let mut sql = r#"UPDATE "seha_haul" SET "status" = ?, "attempts" = 0, "run_at" = ?, "updated_at" = ? WHERE "status" = ?"#.to_string();
        let mut vals = vec![
            Value::Str("ready".into()),
            now.clone(),
            now,
            Value::Str("failed".into()),
        ];
        if !id.is_empty() {
            sql += r#" AND "id" = ?"#;
            vals.push(Value::Str(id.into()));
        }
        self.db.exec(&sql, &vals).map_err(|e| e.to_string())
    }

    pub fn worker(&self) -> Worker {
        Worker::new(self.clone())
    }

    pub fn scheduler(&self) -> Scheduler {
        Scheduler {
            q: self.clone(),
            next: None,
            log: Box::new(std::io::stderr()),
        }
    }
}

const INSERT_JOB: &str = r#"INSERT INTO "seha_haul" ("id", "queue", "job", "input", "attempts", "max_attempts", "status", "run_at", "created_at", "updated_at") VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)"#;

// Worker.

/// A job handler: an error, or a panic, is a failed attempt.
pub type Handler = Box<dyn Fn(&Value) -> Result<(), String> + Send + Sync>;

struct Claimed {
    id: String,
    job: String,
    input: String,
    attempt: i64,
}

/// Claims and runs jobs, one at a time.
pub struct Worker {
    pub q: Queue,
    pub queues: Vec<String>,
    pub poll: Duration,
    handlers: HashMap<String, Handler>,
    id: String,
    log: Mutex<Box<dyn Write + Send>>,
}

impl Worker {
    pub fn new(q: Queue) -> Worker {
        let host = std::env::var("HOSTNAME").unwrap_or_else(|_| "host".into());
        let host: String = host.chars().take(40).collect();
        Worker {
            q,
            queues: Vec::new(),
            poll: Duration::from_secs(1),
            handlers: HashMap::new(),
            id: format!("{host}:{}", std::process::id()),
            log: Mutex::new(Box::new(std::io::stderr())),
        }
    }

    /// Sends the worker's messages to w instead of stderr.
    pub fn set_log(&mut self, w: impl Write + Send + 'static) {
        self.log = Mutex::new(Box::new(w));
    }

    /// Gives a declared job its handler.
    pub fn handle(
        &mut self,
        name: &str,
        f: impl Fn(&Value) -> Result<(), String> + Send + Sync + 'static,
    ) -> Result<(), String> {
        if !self.q.set.jobs.contains_key(name) {
            return Err(tf(
                "unknown job %q (declare it in contract/jobs.toml)",
                &[&name],
            ));
        }
        if self.handlers.contains_key(name) {
            return Err(tf("job %q has two handlers", &[&name]));
        }
        self.handlers.insert(name.to_string(), Box::new(f));
        Ok(())
    }

    fn say(&self, msg: &str) {
        let mut w = self.log.lock().unwrap_or_else(|e| e.into_inner());
        let _ = w.write_all(msg.as_bytes());
        let _ = w.flush();
    }

    fn served(&self) -> Vec<String> {
        if !self.queues.is_empty() {
            return self.queues.clone();
        }
        let set: BTreeSet<String> = self.q.set.jobs.values().map(|j| j.queue.clone()).collect();
        set.into_iter().collect()
    }

    /// Refuses to start while a job of the served queues has no handler.
    pub fn check(&self) -> Result<(), String> {
        let serve = self.served();
        let errs: Vec<String> = self
            .q
            .set
            .jobs
            .values()
            .filter(|j| serve.contains(&j.queue) && !self.handlers.contains_key(&j.name))
            .map(|j| tf("job %s has no handler", &[&j.name]))
            .collect();
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("\n"))
        }
    }

    fn claim(&self, n: usize) -> Result<Vec<Claimed>, String> {
        let db = &self.q.db;
        let now = self.q.now();
        let mut out = Vec::new();
        for queue in self.served() {
            let rows = db
                .select(
                    r#"SELECT "id", "job", "input", "attempts" FROM "seha_haul" WHERE "status" = ? AND "queue" = ? AND "run_at" <= ? ORDER BY "run_at", "id" LIMIT ?"#,
                    &[
                        Value::Str("ready".into()),
                        Value::Str(queue),
                        at(now),
                        Value::Int((n - out.len()) as i64),
                    ],
                )
                .map_err(|e| e.to_string())?;
            for r in rows {
                let text = |k: &str| r.get(k).and_then(Value::as_str).unwrap_or("").to_string();
                let (id, job) = (text("id"), text("job"));
                let Some(j) = self.q.set.jobs.get(&job) else {
                    continue;
                };
                let k = db
                    .exec(
                        r#"UPDATE "seha_haul" SET "status" = ?, "attempts" = "attempts" + 1, "locked_by" = ?, "locked_until" = ?, "updated_at" = ? WHERE "id" = ? AND "status" = ?"#,
                        &[
                            Value::Str("running".into()),
                            Value::Str(self.id.clone()),
                            at(now + j.timeout + 30.0),
                            at(now),
                            Value::Str(id.clone()),
                            Value::Str("ready".into()),
                        ],
                    )
                    .map_err(|e| e.to_string())?;
                if k == 1 {
                    let attempt = r.get("attempts").and_then(Value::as_int).unwrap_or(0) + 1;
                    out.push(Claimed {
                        id,
                        job,
                        input: text("input"),
                        attempt,
                    });
                }
            }
            if out.len() >= n {
                break;
            }
        }
        Ok(out)
    }

    fn run(&self, c: Claimed) {
        let j = &self.q.set.jobs[&c.job];
        let start = Instant::now();
        let input = crate::json::decode(c.input.as_bytes()).unwrap_or(Value::Null);
        let h = &self.handlers[&c.job];
        let mut res = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(&input))) {
            Ok(r) => r,
            Err(p) => {
                let what = p
                    .downcast_ref::<&str>()
                    .map(|s| s.to_string())
                    .or_else(|| p.downcast_ref::<String>().cloned())
                    .unwrap_or_default();
                Err(format!("panic: {what}"))
            }
        };
        if res.is_ok() && start.elapsed().as_secs_f64() > j.timeout {
            res = Err("context deadline exceeded".into());
        }
        let db = &self.q.db;
        let now = self.q.now();
        let mine = [Value::Str(c.id.clone()), Value::Str(self.id.clone())];
        let msg = match res {
            Ok(()) => {
                if let Err(e) = db.exec(
                    r#"DELETE FROM "seha_haul" WHERE "id" = ? AND "locked_by" = ?"#,
                    &mine,
                ) {
                    self.say(&tf("haul: %v\n", &[&e]));
                }
                let took = start.elapsed().as_millis() as f64 / 1000.0;
                self.say(&tf(
                    "haul: %s %s done in %s\n",
                    &[&c.job, &c.id, &go_duration(took)],
                ));
                return;
            }
            Err(e) => e.chars().take(1000).collect::<String>(),
        };
        let done = if c.attempt >= j.attempts {
            let r = db.exec(
                r#"UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, "updated_at" = ? WHERE "id" = ? AND "locked_by" = ?"#,
                &[
                    Value::Str("failed".into()),
                    Value::Str(msg.clone()),
                    at(now),
                    mine[0].clone(),
                    mine[1].clone(),
                ],
            );
            self.say(&tf(
                "haul: %s %s failed after %d attempts: %s\n",
                &[&c.job, &c.id, &c.attempt, &msg],
            ));
            r
        } else {
            let wait = (j.backoff * 2f64.powi((c.attempt - 1).min(20) as i32)).min(3600.0);
            let r = db.exec(
                r#"UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, "run_at" = ?, "updated_at" = ? WHERE "id" = ? AND "locked_by" = ?"#,
                &[
                    Value::Str("ready".into()),
                    Value::Str(msg.clone()),
                    at(now + wait),
                    at(now),
                    mine[0].clone(),
                    mine[1].clone(),
                ],
            );
            self.say(&tf(
                "haul: %s %s attempt %d failed, retry in %s: %s\n",
                &[&c.job, &c.id, &c.attempt, &go_duration(wait), &msg],
            ));
            r
        };
        if let Err(e) = done {
            self.say(&tf("haul: %v\n", &[&e]));
        }
    }

    /// Puts back jobs whose worker stopped while running them.
    pub fn reap(&self) -> Result<(), String> {
        let now = at(self.q.now());
        let stopped = Value::Str(STOPPED.into());
        self.q
            .db
            .exec(
                r#"UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, "updated_at" = ? WHERE "status" = ? AND "locked_until" < ? AND "attempts" >= "max_attempts""#,
                &[
                    Value::Str("failed".into()),
                    stopped.clone(),
                    now.clone(),
                    Value::Str("running".into()),
                    now.clone(),
                ],
            )
            .map_err(|e| e.to_string())?;
        self.q
            .db
            .exec(
                r#"UPDATE "seha_haul" SET "status" = ?, "last_error" = ?, "locked_by" = NULL, "locked_until" = NULL, "updated_at" = ? WHERE "status" = ? AND "locked_until" < ?"#,
                &[
                    Value::Str("ready".into()),
                    stopped,
                    now.clone(),
                    Value::Str("running".into()),
                    now,
                ],
            )
            .map_err(|e| e.to_string())?;
        Ok(())
    }

    /// Runs the jobs that are due, then returns how many ran.
    pub fn run_once(&self) -> Result<usize, String> {
        self.check()?;
        let mut n = 0;
        loop {
            let jobs = self.claim(16)?;
            if jobs.is_empty() {
                return Ok(n);
            }
            for c in jobs {
                self.run(c);
                n += 1;
            }
        }
    }

    /// Runs jobs until the process is stopped.
    pub fn run_forever(&self) -> Result<(), String> {
        self.check()?;
        loop {
            if let Err(e) = self.reap() {
                self.say(&tf("haul: %v\n", &[&e]));
            }
            loop {
                match self.claim(1) {
                    Ok(mut jobs) if !jobs.is_empty() => self.run(jobs.remove(0)),
                    Ok(_) => break,
                    Err(e) => {
                        self.say(&tf("haul: %v\n", &[&e]));
                        break;
                    }
                }
            }
            std::thread::sleep(self.poll);
        }
    }

    /// Runs the way `lode haul` asked: once (SEHA_HAUL_ONCE=1) or until stopped.
    pub fn serve(&self) -> Result<(), String> {
        if std::env::var("SEHA_HAUL_ONCE").is_ok_and(|v| v == "1") {
            let n = self.run_once()?;
            self.say(&tf("haul: %d job(s) run\n", &[&n]));
            return Ok(());
        }
        self.check()?;
        self.say(&tf(
            "haul: worker started, queues %v; Ctrl+C stops\n",
            &[&format!("[{}]", self.served().join(" "))],
        ));
        self.run_forever()
    }
}

// Scheduler.

/// Sends the jobs of contract/shift.toml when their slot comes. Slots missed
/// while no scheduler ran are not caught up.
pub struct Scheduler {
    pub q: Queue,
    next: Option<HashMap<String, Option<i64>>>,
    log: Box<dyn Write + Send>,
}

impl Scheduler {
    pub fn set_log(&mut self, w: impl Write + Send + 'static) {
        self.log = Box::new(w);
    }

    /// Sends what is due; the first call only computes the next slots.
    pub fn tick(&mut self) -> Result<usize, String> {
        let now = self.q.now();
        let now_s = now.floor() as i64;
        if self.next.is_none() {
            self.next = Some(
                self.q
                    .set
                    .shifts
                    .iter()
                    .map(|s| {
                        (
                            s.name.clone(),
                            s.next(now_s).map(|z| z.timestamp().as_second()),
                        )
                    })
                    .collect(),
            );
            return Ok(0);
        }
        let Some(next) = self.next.as_mut() else {
            return Ok(0);
        };
        let mut sent = 0;
        for sh in &self.q.set.shifts {
            let Some(Some(mut slot)) = next.get(&sh.name).copied() else {
                continue;
            };
            if (slot as f64) > now {
                continue;
            }
            while let Some(n) = sh.next(slot) {
                let s = n.timestamp().as_second();
                if s as f64 > now {
                    break;
                }
                slot = s;
            }
            next.insert(
                sh.name.clone(),
                sh.next(slot).map(|z| z.timestamp().as_second()),
            );
            let utc = Timestamp::from_second(slot).map_err(|e| e.to_string())?;
            let id = format!("{}@{}", sh.name, utc.strftime("%Y-%m-%dT%H:%M:%SZ"));
            let (_, job) = self.q.insert(&sh.job, &sh.input, 0.0)?;
            let shift_row = [
                Value::Str(id),
                Value::Str(sh.name.clone()),
                at(slot as f64),
                at(now),
            ];
            let res = self.q.db.exec_all(&[
                (
                    r#"INSERT INTO "seha_shift" ("id", "shift", "slot", "ran_at") VALUES (?, ?, ?, ?)"#,
                    &shift_row,
                ),
                (INSERT_JOB, &job),
            ]);
            match res {
                Ok(()) => {
                    sent += 1;
                    let local = utc.to_zoned(sh.zone.clone());
                    let _ = self.log.write_all(
                        tf(
                            "shift: %s sent %s for %s\n",
                            &[&sh.name, &sh.job, &label(&local)],
                        )
                        .as_bytes(),
                    );
                    let _ = self.log.flush();
                }
                // Another scheduler already sent this slot.
                Err(e) if e.kind == "resource.conflict" => {}
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(sent)
    }

    /// Ticks every poll until the process is stopped.
    pub fn run_forever(&mut self, poll: Duration) {
        loop {
            if let Err(e) = self.tick() {
                let _ = self.log.write_all(tf("shift: %v\n", &[&e]).as_bytes());
                let _ = self.log.flush();
            }
            std::thread::sleep(poll);
        }
    }
}
