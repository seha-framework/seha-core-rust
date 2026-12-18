//! A MySQL or MariaDB database, opened with the session settings every core
//! uses: ANSI quotes and strict modes, UTC, exact (binary) comparisons. DDL is
//! not transactional: a stratum that fails halfway keeps what already ran.

use std::sync::Mutex;
use std::time::Duration;

use mysql::consts::{ColumnFlags, ColumnType};
use mysql::prelude::Queryable;
use mysql::{Conn, OptsBuilder, Params};

use crate::data::{Database, check_sql};
use crate::gateway::Fail;
use crate::repo::{Db, Row, stamp};
use crate::value::Value;

const MODE: &str = "ANSI_QUOTES,STRICT_ALL_TABLES,NO_ZERO_DATE,NO_ZERO_IN_DATE,ERROR_FOR_DIVISION_BY_ZERO,NO_ENGINE_SUBSTITUTION";

/// The parts of a mysql:// URL.
#[derive(Debug, PartialEq)]
pub struct Target {
    pub host: String,
    pub port: u16,
    pub socket: String,
    pub user: String,
    pub password: String,
    pub database: String,
}

fn decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Splits a mysql:// URL. Only the "socket" parameter is accepted, and the
/// database name must be a plain identifier.
pub fn target(url: &str) -> Result<Target, String> {
    let rest = url
        .strip_prefix("mysql://")
        .ok_or("mysql driver needs a mysql:// URL")?;
    let (rest, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (auth_host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let (auth, host) = auth_host.rsplit_once('@').unwrap_or(("", auth_host));
    let (user, password) = auth.split_once(':').unwrap_or((auth, ""));
    let database = decode(path);
    let valid = !database.is_empty()
        && database.len() <= 63
        && database.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && database
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if !valid {
        return Err("mysql URL: the database name must match [a-z_][a-z0-9_]*".into());
    }
    let mut socket = String::new();
    for kv in query.split('&').filter(|s| !s.is_empty()) {
        let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
        if k != "socket" {
            return Err(format!("mysql URL: unknown parameter \"{}\"", decode(k)));
        }
        socket = decode(v);
    }
    let (h, port) = match host.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => (
            h,
            p.parse::<u16>()
                .map_err(|_| "mysql URL: invalid port".to_string())?,
        ),
        _ => (host, 3306),
    };
    Ok(Target {
        host: if h.is_empty() { "127.0.0.1" } else { h }
            .trim_matches(['[', ']'])
            .to_string(),
        port,
        socket,
        user: decode(user),
        password: decode(password),
        database,
    })
}

fn connect(t: &Target, with_db: bool, timeout_ms: u64) -> Result<Conn, String> {
    let mut o = OptsBuilder::new()
        .user(Some(&t.user))
        .pass(Some(&t.password))
        .prefer_socket(false)
        .tcp_connect_timeout(Some(std::time::Duration::from_secs(10)))
        .init(vec![format!(
            "SET NAMES utf8mb4 COLLATE utf8mb4_bin, time_zone = '+00:00', sql_mode = '{MODE}'"
        )]);
    o = if t.socket.is_empty() {
        o.ip_or_hostname(Some(&t.host)).tcp_port(t.port)
    } else {
        o.socket(Some(&t.socket))
    };
    if with_db {
        o = o.db_name(Some(&t.database));
    }
    let mut c = Conn::new(o).map_err(|e| format!("database: {e}"))?;
    if c.query_drop(format!(
        "SET SESSION max_execution_time = {}",
        timeout_ms.max(1)
    ))
    .is_err()
    {
        // MariaDB
        c.query_drop(format!(
            "SET SESSION max_statement_time = {}",
            (timeout_ms.max(1) as f64) / 1000.0
        ))
        .map_err(|e| format!("database: {e}"))?;
    }
    Ok(c)
}

/// Creates the database named in a mysql:// URL when missing; false when it
/// already existed.
pub fn create_database(url: &str) -> Result<bool, String> {
    let t = target(url)?;
    let mut c = connect(&t, false, 5000)?;
    let n: Option<i64> = c
        .exec_first(
            "SELECT COUNT(*) FROM information_schema.SCHEMATA WHERE SCHEMA_NAME = ?",
            (t.database.as_str(),),
        )
        .map_err(|e| format!("database: {e}"))?;
    if n.unwrap_or(0) > 0 {
        return Ok(false);
    }
    c.query_drop(format!(
        "CREATE DATABASE \"{}\" CHARACTER SET utf8mb4 COLLATE utf8mb4_bin",
        t.database
    ))
    .map_err(|e| format!("database: {e}"))?;
    Ok(true)
}

pub struct MySql {
    target: Target,
    timeout_ms: u64,
    conn: Mutex<Option<Conn>>,
}

impl MySql {
    pub fn open(url: &str, timeout_ms: u64) -> Result<MySql, String> {
        let target = target(url)?;
        let conn = connect(&target, true, timeout_ms)?;
        Ok(MySql {
            target,
            timeout_ms,
            conn: Mutex::new(Some(conn)),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Conn) -> Result<T, Fail>) -> Result<T, Fail> {
        let mut g = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if g.as_mut().is_none_or(|c| c.ping().is_err()) {
            *g = Some(
                connect(&self.target, true, self.timeout_ms)
                    .map_err(|e| Fail::new("system.unavailable", "").wrap(e))?,
            );
        }
        let c = g
            .as_mut()
            .ok_or_else(|| Fail::new("system.unavailable", ""))?;
        f(c)
    }

    fn raw<T>(&self, f: impl FnOnce(&mut Conn) -> Result<T, String>) -> Result<T, String> {
        self.with(|c| f(c).map_err(|e| Fail::new("system.fault", "").wrap(e)))
            .map_err(|e| e.cause.unwrap_or(e.kind))
    }
}

/// Values as MySQL reads them; timestamps lose the zone suffix (stored in UTC).
fn param(v: &Value) -> mysql::Value {
    match v {
        Value::Null => mysql::Value::NULL,
        Value::Bool(b) => mysql::Value::Int(i64::from(*b)),
        Value::Int(n) => mysql::Value::Int(*n),
        Value::Float(f) => mysql::Value::Double(*f),
        Value::Str(s) => {
            let s = s
                .strip_suffix(" +0000 UTC")
                .or_else(|| s.strip_suffix("+00:00"))
                .unwrap_or(s);
            mysql::Value::Bytes(s.as_bytes().to_vec())
        }
        v => mysql::Value::Bytes(crate::json::compact(v).into_bytes()),
    }
}

fn params(values: &[Value]) -> Params {
    if values.is_empty() {
        Params::Empty
    } else {
        Params::Positional(values.iter().map(param).collect())
    }
}

fn failure(e: mysql::Error) -> Fail {
    let code = match &e {
        mysql::Error::MySqlError(m) => m.code,
        _ => 0,
    };
    match code {
        1062 => Fail::new("resource.conflict", "").wrap(e),
        1048 | 1264 | 1265 | 1292 | 1366 | 1406 | 1451 | 1452 | 3819 => {
            Fail::new("input.invalid", "").wrap(e)
        }
        _ => Fail::new("system.unavailable", "").wrap(e),
    }
}

/// Days from 1970-01-01 to a civil date.
fn days(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn cell(v: mysql::Value, col: &mysql::Column) -> Value {
    match v {
        mysql::Value::NULL => Value::Null,
        mysql::Value::Int(n)
            if col.column_type() == ColumnType::MYSQL_TYPE_TINY && col.column_length() == 1 =>
        {
            Value::Bool(n != 0)
        }
        mysql::Value::Int(n) => Value::Int(n),
        mysql::Value::UInt(n) => i64::try_from(n).map_or(Value::Float(n as f64), Value::Int),
        mysql::Value::Float(f) => Value::Float(f.into()),
        mysql::Value::Double(f) => Value::Float(f),
        mysql::Value::Date(y, mo, d, h, mi, s, us) => {
            let secs = days(y.into(), mo.into(), d.into()) * 86_400
                + i64::from(h) * 3600
                + i64::from(mi) * 60
                + i64::from(s);
            Value::Str(stamp(secs * 1_000_000_000 + i64::from(us) * 1000))
        }
        mysql::Value::Time(..) => Value::Null,
        mysql::Value::Bytes(b) => {
            if col.flags().contains(ColumnFlags::BINARY_FLAG)
                && col.column_type() == ColumnType::MYSQL_TYPE_BLOB
                && std::str::from_utf8(&b).is_err()
            {
                Value::Null
            } else {
                Value::Str(String::from_utf8_lossy(&b).into_owned())
            }
        }
    }
}

fn query(c: &mut Conn, sql: &str, values: &[Value]) -> Result<Vec<Row>, Fail> {
    let res = c.exec_iter(sql, params(values)).map_err(failure)?;
    let cols = res.columns().as_ref().to_vec();
    let mut out = Vec::new();
    for r in res {
        let r = r.map_err(failure)?;
        let mut row = Row::new();
        for (i, col) in cols.iter().enumerate() {
            let v = r.as_ref(i).cloned().unwrap_or(mysql::Value::NULL);
            row.insert(col.name_str().into_owned(), cell(v, col));
        }
        out.push(row);
    }
    Ok(out)
}

impl Db for MySql {
    fn select(&self, sql: &str, values: &[Value]) -> Result<Vec<Row>, Fail> {
        check_sql(sql)?;
        self.with(|c| query(c, sql, values))
    }

    fn exec(&self, sql: &str, values: &[Value]) -> Result<u64, Fail> {
        check_sql(sql)?;
        self.with(|c| {
            c.exec_drop(sql, params(values)).map_err(failure)?;
            Ok(c.affected_rows())
        })
    }

    fn insert_id(&self, sql: &str, values: &[Value]) -> Result<i64, Fail> {
        check_sql(sql)?;
        self.with(|c| {
            c.exec_drop(sql, params(values)).map_err(failure)?;
            i64::try_from(c.last_insert_id()).map_err(|e| Fail::new("system.fault", "").wrap(e))
        })
    }

    fn dialect(&self) -> &'static str {
        "mysql"
    }
}

impl Database for MySql {
    fn driver(&self) -> &'static str {
        "mysql"
    }

    fn name(&self) -> Result<String, String> {
        Ok(self.target.database.clone())
    }

    fn batch(&self, statements: &[String]) -> Result<(), String> {
        self.raw(|c| {
            for s in statements {
                c.query_drop(s).map_err(|e| format!("{e}: {s}"))?;
            }
            Ok(())
        })
    }

    fn apply(&self, statements: &[String], record: &str, values: &[Value]) -> Result<(), String> {
        self.raw(|c| {
            c.query_drop("START TRANSACTION")
                .map_err(|e| e.to_string())?;
            let run = |c: &mut Conn| -> Result<(), String> {
                for s in statements {
                    c.query_drop(s).map_err(|e| format!("{e}: {s}"))?;
                }
                c.exec_drop(record, params(values))
                    .map_err(|e| e.to_string())
            };
            let r = run(c);
            let end = if r.is_ok() { "COMMIT" } else { "ROLLBACK" };
            c.query_drop(end).map_err(|e| e.to_string())?;
            r
        })
    }

    fn exec_all(&self, statements: &[(&str, &[Value])]) -> Result<(), Fail> {
        for (sql, _) in statements {
            check_sql(sql)?;
        }
        self.with(|c| {
            let mut tx = c
                .start_transaction(mysql::TxOpts::default())
                .map_err(failure)?;
            for (sql, values) in statements {
                tx.exec_drop(*sql, params(values)).map_err(failure)?;
            }
            tx.commit().map_err(failure)
        })
    }

    fn lock(&self) -> Result<(), String> {
        self.raw(|c| {
            let got: Option<Option<i64>> = c
                .query_first("SELECT GET_LOCK('seha_strata', 60)")
                .map_err(|e| e.to_string())?;
            if got.flatten() == Some(1) {
                Ok(())
            } else {
                Err("another process holds the migration lock".into())
            }
        })
    }

    fn unlock(&self) {
        let _ = self.raw(|c| {
            c.query_drop("SELECT RELEASE_LOCK('seha_strata')")
                .map_err(|e| e.to_string())
        });
    }
    fn console(
        &self,
        sql: &str,
        values: &[Option<String>],
        timeout: Duration,
    ) -> Result<crate::data::Grid, String> {
        self.with(|c| {
            let set = format!("SET SESSION max_execution_time = {}", timeout.as_millis());
            if c.query_drop(&set).is_err() {
                let _ = c.query_drop(format!(
                    "SET SESSION max_statement_time = {}",
                    timeout.as_secs()
                ));
            }
            let res = if values.is_empty() {
                console_rows(c.query_iter(sql))
            } else {
                let p: Vec<mysql::Value> = values
                    .iter()
                    .map(|v| {
                        v.as_ref().map_or(mysql::Value::NULL, |s| {
                            mysql::Value::Bytes(s.clone().into_bytes())
                        })
                    })
                    .collect();
                console_rows(c.exec_iter(sql, Params::Positional(p)))
            };
            Ok(res)
        })
        .map_err(|e| e.to_string())?
    }
}

fn console_rows<P: mysql::prelude::Protocol>(
    res: Result<mysql::QueryResult<'_, '_, '_, P>, mysql::Error>,
) -> Result<crate::data::Grid, String> {
    let mut res = res.map_err(|e| e.to_string())?;
    let mut out = crate::data::Grid {
        cols: res
            .columns()
            .as_ref()
            .iter()
            .map(|c| c.name_str().into_owned())
            .collect(),
        ..Default::default()
    };
    if out.cols.is_empty() {
        out.affected = res.affected_rows();
    }
    for r in res.by_ref() {
        let r = r.map_err(|e| e.to_string())?;
        out.rows.push(
            (0..out.cols.len())
                .map(|i| console_text(r.as_ref(i).cloned().unwrap_or(mysql::Value::NULL)))
                .collect(),
        );
    }
    Ok(out)
}

fn console_text(v: mysql::Value) -> Option<String> {
    Some(match v {
        mysql::Value::NULL => return None,
        mysql::Value::Bytes(b) => crate::data::bytes_text(&b),
        mysql::Value::Int(n) => n.to_string(),
        mysql::Value::UInt(n) => n.to_string(),
        mysql::Value::Float(f) => f.to_string(),
        mysql::Value::Double(f) => f.to_string(),
        mysql::Value::Date(y, mo, d, h, mi, s, us) => {
            format!("{y:04}-{mo:02}-{d:02} {h:02}:{mi:02}:{s:02}.{us:06}")
        }
        mysql::Value::Time(neg, d, h, mi, s, us) => format!(
            "{}{:02}:{mi:02}:{s:02}.{us:06}",
            if neg { "-" } else { "" },
            u32::from(h) + d * 24
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let t = target("mysql://app:s%40cret@db.local:3307/shop").unwrap();
        assert_eq!(
            (
                t.host.as_str(),
                t.port,
                t.user.as_str(),
                t.password.as_str(),
                t.database.as_str()
            ),
            ("db.local", 3307, "app", "s@cret", "shop")
        );
        let t = target("mysql://root@localhost/shop?socket=/tmp/m.sock").unwrap();
        assert_eq!((t.socket.as_str(), t.port), ("/tmp/m.sock", 3306));
        for bad in [
            "mysql://root@localhost/shop?ssl=false",
            "mysql://root@localhost/Shop-1",
            "postgres://root@localhost/shop",
            "mysql://root@localhost/",
        ] {
            assert!(target(bad).is_err(), "{bad}");
        }
        assert_eq!(days(1970, 1, 1), 0);
        assert_eq!(days(2026, 12, 17), 20_804);
    }

    /// Runs when SEHA_TEST_MYSQL_URL names a server (for example
    /// mysql://root@127.0.0.1:3306/seha_test).
    #[test]
    fn live() {
        let Ok(url) = std::env::var("SEHA_TEST_MYSQL_URL") else {
            return;
        };
        create_database(&url).unwrap();
        assert!(!create_database(&url).unwrap());
        let db = MySql::open(&url, 5000).unwrap();
        db.batch(&["DROP TABLE IF EXISTS \"rs_items\"".into()])
            .unwrap();
        db.batch(&[
            "CREATE TABLE \"rs_items\" (\"id\" int NOT NULL AUTO_INCREMENT PRIMARY KEY, \
             \"title\" varchar(20) NOT NULL UNIQUE, \"done\" boolean NOT NULL DEFAULT 0, \
             \"at\" datetime(6) NULL) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin"
                .into(),
        ])
        .unwrap();
        let id = db
            .insert_id(
                "INSERT INTO \"rs_items\" (\"title\", \"done\", \"at\") VALUES (?, ?, ?)",
                &[
                    Value::from("Abc"),
                    Value::Bool(true),
                    Value::from("2026-12-17 10:00:00.5 +0000 UTC"),
                ],
            )
            .unwrap();
        assert!(id > 0);
        let rows = db
            .select(
                "SELECT \"title\", \"done\", \"at\" FROM \"rs_items\" WHERE \"title\" = ?",
                &[Value::from("Abc")],
            )
            .unwrap();
        assert_eq!(rows[0].get("done"), Some(&Value::Bool(true)));
        assert_eq!(
            rows[0].get("at"),
            Some(&Value::from("2026-12-17T10:00:00.500000Z"))
        );
        assert!(
            db.select(
                "SELECT \"id\" FROM \"rs_items\" WHERE \"title\" = ?",
                &[Value::from("abc")]
            )
            .unwrap()
            .is_empty(),
            "binary collation"
        );
        let e = db
            .exec(
                "INSERT INTO \"rs_items\" (\"title\") VALUES (?)",
                &[Value::from("Abc")],
            )
            .unwrap_err();
        assert_eq!(e.kind, "resource.conflict");
        let e = db
            .exec(
                "INSERT INTO \"rs_items\" (\"title\") VALUES (?)",
                &[Value::from("x".repeat(21))],
            )
            .unwrap_err();
        assert_eq!(e.kind, "input.invalid");
        let r = db.exec_all(&[
            (
                "INSERT INTO \"rs_items\" (\"title\") VALUES (?)",
                &[Value::from("tx")],
            ),
            (
                "INSERT INTO \"rs_items\" (\"title\") VALUES (?)",
                &[Value::from("Abc")],
            ),
        ]);
        assert!(r.is_err());
        assert!(
            db.select(
                "SELECT \"id\" FROM \"rs_items\" WHERE \"title\" = ?",
                &[Value::from("tx")]
            )
            .unwrap()
            .is_empty(),
            "exec_all rolled back"
        );
        db.lock().unwrap();
        db.unlock();
        db.batch(&["DROP TABLE \"rs_items\"".into()]).unwrap();
    }
}
