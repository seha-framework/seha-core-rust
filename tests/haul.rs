//! Jobs and scheduled tasks, on the shared cases of spec/conformance/haul.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use seha_core::Value;
use seha_core::data::{Database, Sqlite};
use seha_core::haul::{self, Cron, Queue, label, load_zone};

static N: AtomicU64 = AtomicU64::new(0);

fn shared() -> Value {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/haul/cases.json");
    seha_core::json::decode(&std::fs::read(p).unwrap()).unwrap()
}

fn project(jobs: &str, shifts: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "seha-haul-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    let c = d.join("contract");
    std::fs::create_dir_all(c.join("jobs")).unwrap();
    let mail = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/conformance/haul/mail.json");
    std::fs::copy(mail, c.join("jobs/mail.json")).unwrap();
    std::fs::write(d.join("secret.json"), "{}").unwrap();
    if !jobs.is_empty() {
        std::fs::write(c.join("jobs.toml"), jobs).unwrap();
    }
    if !shifts.is_empty() {
        std::fs::write(c.join("shift.toml"), shifts).unwrap();
    }
    d
}

fn text<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap()
}

#[test]
fn shared_cases() {
    let c = shared();
    let jobs = text(&c, "jobs");
    for (name, body) in c.get("bad_jobs").and_then(Value::as_object).unwrap() {
        assert!(
            haul::load(&project(body.as_str().unwrap(), "")).is_err(),
            "job {name} accepted"
        );
    }
    for (name, body) in c.get("bad_shifts").and_then(Value::as_object).unwrap() {
        assert!(
            haul::load(&project(jobs, body.as_str().unwrap())).is_err(),
            "shift {name} accepted"
        );
    }
    let set = haul::load(&project(jobs, text(&c, "good_shift"))).unwrap();
    let j = &set.jobs["mail.welcome"];
    let want = c.get("job").unwrap();
    assert_eq!(j.queue, text(want, "queue"));
    assert_eq!(
        j.attempts,
        want.get("attempts").and_then(Value::as_int).unwrap()
    );
    assert_eq!(
        j.backoff as i64,
        want.get("backoff_s").and_then(Value::as_int).unwrap()
    );
    assert_eq!(
        j.timeout as i64,
        want.get("timeout_s").and_then(Value::as_int).unwrap()
    );
    for b in c.get("bad_cron").and_then(Value::as_array).unwrap() {
        assert!(Cron::parse(b.as_str().unwrap()).is_err(), "{b:?} accepted");
    }
    for n in c.get("next").and_then(Value::as_array).unwrap() {
        let cr = Cron::parse(text(n, "every")).unwrap();
        let zone = load_zone(text(n, "zone")).unwrap();
        let from: jiff::Timestamp = text(n, "from").parse().unwrap();
        let got = cr.next(&zone, from.as_second()).unwrap();
        let next = got.timestamp().strftime("%Y-%m-%dT%H:%M:%SZ").to_string();
        assert_eq!(
            (next.as_str(), label(&got).as_str()),
            (text(n, "next"), text(n, "label")),
            "{} {} from {}",
            text(n, "every"),
            text(n, "zone"),
            text(n, "from")
        );
    }
}

const TABLES: &str = r#"CREATE TABLE "seha_haul" ("id" TEXT PRIMARY KEY, "queue" TEXT NOT NULL, "job" TEXT NOT NULL,
  "input" TEXT NOT NULL, "attempts" INTEGER NOT NULL DEFAULT 0, "max_attempts" INTEGER NOT NULL,
  "status" TEXT NOT NULL, "run_at" TEXT NOT NULL, "locked_by" TEXT, "locked_until" TEXT,
  "last_error" TEXT, "created_at" TEXT NOT NULL, "updated_at" TEXT NOT NULL);
CREATE TABLE "seha_shift" ("id" TEXT PRIMARY KEY, "shift" TEXT NOT NULL, "slot" TEXT NOT NULL, "ran_at" TEXT NOT NULL);"#;

fn queue(shifts: &str, clock: Arc<Mutex<f64>>) -> Queue {
    let root = project(text(&shared(), "jobs"), shifts);
    let db = Sqlite::open(&root, "sqlite::memory:", 1000).unwrap();
    db.batch(&[TABLES.to_string()]).unwrap();
    let db: Arc<dyn Database> = Arc::new(db);
    Queue::open(&root, db)
        .unwrap()
        .with_clock(move || *clock.lock().unwrap())
}

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Log {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Log {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

fn mail(to: &str) -> Value {
    Value::object([("to", Value::from(to))])
}

#[test]
fn send_run_retry_and_fail() {
    let clock = Arc::new(Mutex::new(1_800_000_000.0));
    let q = queue("", clock.clone());
    assert!(
        q.send("mail.welcome", &Value::object([("to", Value::Int(3))]), 0.0)
            .is_err()
    );
    assert!(q.send("nope", &mail("a@b.cd"), 0.0).is_err());
    q.send("mail.welcome", &mail("a@b.cd"), 0.0).unwrap();
    q.send("mail.welcome", &mail("later@b.cd"), 120.0).unwrap();

    let seen = Arc::new(Mutex::new(Vec::new()));
    let mut w = q.worker();
    let log = Log::default();
    w.set_log(log.clone());
    assert!(
        w.run_once().is_err(),
        "a job without handler must refuse to start"
    );
    let s = seen.clone();
    w.handle("mail.welcome", move |input| {
        let to = input
            .get("to")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        s.lock().unwrap().push(to.clone());
        if to.starts_with("boom") {
            panic!("no mail server");
        }
        if to.starts_with("bad") {
            return Err("refused".into());
        }
        Ok(())
    })
    .unwrap();
    assert!(w.handle("mail.welcome", |_| Ok(())).is_err());
    assert_eq!(w.run_once().unwrap(), 1);
    assert_eq!(*seen.lock().unwrap(), ["a@b.cd"]);
    assert!(log.text().contains("mail.welcome"), "{}", log.text());

    *clock.lock().unwrap() += 121.0;
    assert_eq!(w.run_once().unwrap(), 1);

    q.send("mail.welcome", &mail("bad@b.cd"), 0.0).unwrap();
    assert_eq!(w.run_once().unwrap(), 1);
    assert_eq!(w.run_once().unwrap(), 0, "retry waits for the backoff");
    *clock.lock().unwrap() += 61.0;
    assert_eq!(w.run_once().unwrap(), 1);
    let failed = q.failed(10).unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(
        (failed[0].attempts, failed[0].error.as_str()),
        (2, "refused")
    );

    q.send("mail.welcome", &mail("boom@b.cd"), 0.0).unwrap();
    w.run_once().unwrap();
    *clock.lock().unwrap() += 61.0;
    w.run_once().unwrap();
    let failed = q.failed(10).unwrap();
    assert!(
        failed.iter().any(|f| f.error == "panic: no mail server"),
        "{failed:?}"
    );

    assert_eq!(q.retry("").unwrap(), 2);
    assert!(q.failed(10).unwrap().is_empty());
}

#[test]
fn stopped_worker_jobs_are_reaped() {
    let clock = Arc::new(Mutex::new(1_800_000_000.0));
    let q = queue("", clock.clone());
    let id = q.send("mail.welcome", &mail("a@b.cd"), 0.0).unwrap();
    q.db.exec(
        r#"UPDATE "seha_haul" SET "status" = ?, "attempts" = 1, "locked_by" = ?, "locked_until" = ? WHERE "id" = ?"#,
        &[
            Value::from("running"),
            Value::from("gone:1"),
            Value::from("2020-01-01 00:00:00 +0000 UTC"), Value::from(id.as_str())],
    )
    .unwrap();
    let mut w = q.worker();
    w.set_log(Log::default());
    w.handle("mail.welcome", |_| Ok(())).unwrap();
    w.reap().unwrap();
    assert_eq!(w.run_once().unwrap(), 1);
}

#[test]
fn scheduler_sends_each_slot_once() {
    let shifts = "[[shift]]\nname = \"r.d\"\nevery = \"*/5 * * * *\"\nzone = \"UTC\"\njob = \"mail.welcome\"\ninput = { to = \"a@b.c\" }\n";
    // 2027-01-15T08:00:30Z
    let clock = Arc::new(Mutex::new(1_799_913_630.0));
    let q = queue(shifts, clock.clone());
    let mut a = q.scheduler();
    let mut b = q.scheduler();
    let log = Log::default();
    a.set_log(log.clone());
    b.set_log(Log::default());
    assert_eq!(a.tick().unwrap(), 0);
    assert_eq!(b.tick().unwrap(), 0);
    *clock.lock().unwrap() += 300.0;
    assert_eq!(a.tick().unwrap(), 1);
    assert_eq!(
        b.tick().unwrap(),
        0,
        "the other scheduler must not send the slot again"
    );
    assert!(log.text().contains("r.d"), "{}", log.text());
    let rows =
        q.db.select(r#"SELECT "job" FROM "seha_haul""#, &[])
            .unwrap();
    assert_eq!(rows.len(), 1);
}

#[test]
fn durations_print_like_go() {
    assert_eq!(haul::go_duration(60.0), "1m0s");
    assert_eq!(haul::go_duration(3600.0), "1h0m0s");
    assert_eq!(haul::go_duration(0.0123), "12.3ms");
    assert_eq!(haul::go_duration(90.5), "1m30.5s");
}
