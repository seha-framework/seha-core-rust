//! Database access: values always bound, never written into the SQL text.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rusqlite::types::{ToSqlOutput, Value as Sql, ValueRef};
use rusqlite::{Connection, ToSql, params_from_iter};

use crate::gateway::Fail;
use crate::repo::{Db, Row};
use crate::value::Value;

/// Refuses SQL text that could carry a value: quotes, comments, a second statement.
pub fn check_sql(sql: &str) -> Result<(), Fail> {
    if sql.contains('\'')
        || sql.contains("--")
        || sql.contains("/*")
        || sql.trim_end().contains(';')
    {
        return Err(Fail::fault(
            "SQL text must be a single statement without quotes or comments: pass values as parameters",
        ));
    }
    Ok(())
}

struct Param<'a>(&'a Value);

impl ToSql for Param<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(match self.0 {
            Value::Null => ToSqlOutput::Owned(Sql::Null),
            Value::Bool(b) => ToSqlOutput::Owned(Sql::Integer(*b as i64)),
            Value::Int(n) => ToSqlOutput::Owned(Sql::Integer(*n)),
            Value::Float(f) => ToSqlOutput::Owned(Sql::Real(*f)),
            Value::Str(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            Value::Array(_) | Value::Object(_) => {
                return Err(rusqlite::Error::ToSqlConversionFailure(
                    "parameters must be scalar".into(),
                ));
            }
        })
    }
}

/// A project database: the repository's operations, plus what migrations,
/// deposits and the migration lock need.
pub trait Database: Db {
    fn driver(&self) -> &'static str;
    /// Runs statements that the checked API refuses (strata), in one transaction.
    fn batch(&self, statements: &[String]) -> Result<(), String>;
    /// Runs the statements of a migration and its history record in one transaction.
    fn apply(&self, statements: &[String], record: &str, params: &[Value]) -> Result<(), String>;
    /// Runs checked statements with bound values in one transaction: all or nothing.
    fn exec_all(&self, statements: &[(&str, &[Value])]) -> Result<(), Fail>;
    /// Holds the migration lock until unlock; nothing to do on SQLite.
    fn lock(&self) -> Result<(), String> {
        Ok(())
    }
    fn unlock(&self) {}
    /// The name typed to confirm a destructive operation in production.
    fn name(&self) -> Result<String, String>;
    /// Runs one statement of any kind for the local console, with text
    /// parameters (`?`), each cell read back as display text.
    fn console(
        &self,
        sql: &str,
        params: &[Option<String>],
        timeout: Duration,
    ) -> Result<Grid, String>;
}

/// The result of a console statement: no columns for a statement that
/// returns no rows.
#[derive(Debug, Default)]
pub struct Grid {
    pub cols: Vec<String>,
    pub rows: Vec<Vec<Option<String>>>,
    pub affected: u64,
}

/// Text shown for bytes: the string itself, or 0x and hex digits.
pub fn bytes_text(b: &[u8]) -> String {
    match std::str::from_utf8(b) {
        Ok(s) => s.to_string(),
        Err(_) => format!("0x{}", crate::auth::codec::hex(b)),
    }
}

impl Db for Arc<dyn Database> {
    fn select(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Fail> {
        (**self).select(sql, params)
    }
    fn exec(&self, sql: &str, params: &[Value]) -> Result<u64, Fail> {
        (**self).exec(sql, params)
    }
    fn insert_id(&self, sql: &str, params: &[Value]) -> Result<i64, Fail> {
        (**self).insert_id(sql, params)
    }
    fn dialect(&self) -> &'static str {
        (**self).driver()
    }
}

impl Database for Sqlite {
    fn driver(&self) -> &'static str {
        "sqlite"
    }
    fn batch(&self, statements: &[String]) -> Result<(), String> {
        Sqlite::batch(self, statements)
    }
    fn apply(&self, statements: &[String], record: &str, params: &[Value]) -> Result<(), String> {
        Sqlite::apply(self, statements, record, params)
    }
    fn exec_all(&self, statements: &[(&str, &[Value])]) -> Result<(), Fail> {
        Sqlite::exec_all(self, statements)
    }
    fn name(&self) -> Result<String, String> {
        Ok(self.path.clone())
    }
    fn console(
        &self,
        sql: &str,
        params: &[Option<String>],
        timeout: Duration,
    ) -> Result<Grid, String> {
        let c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        let (done, wait) = std::sync::mpsc::channel::<()>();
        let stop = c.get_interrupt_handle();
        std::thread::spawn(move || {
            if wait.recv_timeout(timeout) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
                stop.interrupt();
            }
        });
        let out = (|| {
            let mut st = c.prepare(sql).map_err(|e| e.to_string())?;
            let cols: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
            let bind = params_from_iter(params.iter());
            if cols.is_empty() {
                let n = st.execute(bind).map_err(|e| e.to_string())?;
                return Ok(Grid {
                    affected: n as u64,
                    ..Grid::default()
                });
            }
            let mut rows = st.query(bind).map_err(|e| e.to_string())?;
            let mut out = Grid {
                cols,
                ..Grid::default()
            };
            while let Some(r) = rows.next().map_err(|e| e.to_string())? {
                let mut row = Vec::with_capacity(out.cols.len());
                for i in 0..out.cols.len() {
                    row.push(match r.get_ref(i).map_err(|e| e.to_string())? {
                        ValueRef::Null => None,
                        ValueRef::Integer(n) => Some(n.to_string()),
                        ValueRef::Real(f) => Some(f.to_string()),
                        ValueRef::Text(t) | ValueRef::Blob(t) => Some(bytes_text(t)),
                    });
                }
                out.rows.push(row);
            }
            Ok(out)
        })();
        let _ = done.send(());
        out
    }
}

/// A SQLite database.
pub struct Sqlite {
    conn: Mutex<Connection>,
    path: String,
}

impl Sqlite {
    /// Opens a `sqlite:<path>` URL; a relative path is taken from root.
    pub fn open(root: &Path, url: &str, timeout_ms: u64) -> Result<Sqlite, String> {
        let path = url
            .strip_prefix("sqlite:")
            .ok_or_else(|| "sqlite driver needs a sqlite: URL".to_string())?;
        let conn = if path == ":memory:" {
            Connection::open_in_memory()
        } else {
            let p = if Path::new(path).is_absolute() {
                Path::new(path).to_path_buf()
            } else {
                root.join(path)
            };
            if let Some(d) = p.parent() {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            Connection::open(p)
        }
        .map_err(|e| e.to_string())?;
        conn.busy_timeout(Duration::from_millis(timeout_ms.max(1)))
            .map_err(|e| e.to_string())?;
        conn.execute_batch("PRAGMA foreign_keys = ON")
            .map_err(|e| e.to_string())?;
        Ok(Sqlite {
            conn: Mutex::new(conn),
            path: path.to_string(),
        })
    }

    /// Runs statements that the checked API refuses (strata), in one transaction.
    pub fn batch(&self, statements: &[String]) -> Result<(), String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        for s in statements {
            tx.execute_batch(s).map_err(|e| format!("{e}: {s}"))?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    /// Runs the statements of a migration and its history record in one transaction.
    pub fn apply(
        &self,
        statements: &[String],
        record: &str,
        params: &[Value],
    ) -> Result<(), String> {
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(|e| e.to_string())?;
        for s in statements {
            tx.execute_batch(s).map_err(|e| format!("{e}: {s}"))?;
        }
        tx.execute(record, params_from_iter(params.iter().map(Param)))
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    /// Runs checked statements with bound values in one transaction: all or nothing.
    pub fn exec_all(&self, statements: &[(&str, &[Value])]) -> Result<(), Fail> {
        for (sql, _) in statements {
            check_sql(sql)?;
        }
        let mut c = self.conn.lock().unwrap();
        let tx = c.transaction().map_err(Self::failure)?;
        for (sql, params) in statements {
            tx.execute(sql, params_from_iter(params.iter().map(Param)))
                .map_err(Self::failure)?;
        }
        tx.commit().map_err(Self::failure)
    }

    fn failure(e: rusqlite::Error) -> Fail {
        let msg = e.to_string().to_lowercase();
        if msg.contains("unique") {
            Fail::new("resource.conflict", "").wrap(e)
        } else if msg.contains("foreign key") {
            Fail::new("input.invalid", "").wrap(e)
        } else {
            Fail::new("system.unavailable", "").wrap(e)
        }
    }
}

impl Db for Sqlite {
    fn select(&self, sql: &str, params: &[Value]) -> Result<Vec<Row>, Fail> {
        check_sql(sql)?;
        let c = self.conn.lock().unwrap();
        let mut st = c.prepare(sql).map_err(Self::failure)?;
        let names: Vec<String> = st.column_names().iter().map(|s| s.to_string()).collect();
        let mut rows = st
            .query(params_from_iter(params.iter().map(Param)))
            .map_err(Self::failure)?;
        let mut out = Vec::new();
        while let Some(r) = rows.next().map_err(Self::failure)? {
            let mut row = Row::new();
            for (i, n) in names.iter().enumerate() {
                let v = match r.get_ref(i).map_err(Self::failure)? {
                    ValueRef::Null => Value::Null,
                    ValueRef::Integer(n) => Value::Int(n),
                    ValueRef::Real(f) => Value::Float(f),
                    ValueRef::Text(t) => Value::Str(String::from_utf8_lossy(t).into_owned()),
                    ValueRef::Blob(b) => Value::Str(String::from_utf8_lossy(b).into_owned()),
                };
                row.insert(n.clone(), v);
            }
            out.push(row);
        }
        Ok(out)
    }

    fn exec(&self, sql: &str, params: &[Value]) -> Result<u64, Fail> {
        check_sql(sql)?;
        let c = self.conn.lock().unwrap();
        c.execute(sql, params_from_iter(params.iter().map(Param)))
            .map(|n| n as u64)
            .map_err(Self::failure)
    }

    fn insert_id(&self, sql: &str, params: &[Value]) -> Result<i64, Fail> {
        check_sql(sql)?;
        let c = self.conn.lock().unwrap();
        c.execute(sql, params_from_iter(params.iter().map(Param)))
            .map_err(Self::failure)?;
        Ok(c.last_insert_rowid())
    }
}

/// Opens a database by driver name: sqlite (a relative path is taken from
/// root), postgres or mysql.
pub fn open(
    root: &Path,
    driver: &str,
    url: &str,
    timeout_ms: u64,
) -> Result<Arc<dyn Database>, String> {
    match driver {
        "sqlite" => Ok(Arc::new(Sqlite::open(root, url, timeout_ms)?)),
        "postgres" => Ok(Arc::new(crate::pg::Postgres::open(url, timeout_ms)?)),
        "mysql" => Ok(Arc::new(crate::my::MySql::open(url, timeout_ms)?)),
        _ => Err(crate::i18n::tf(
            "database %s: the Rust core opens SQLite, PostgreSQL and MySQL only",
            &[&driver],
        )),
    }
}

/// Opens the project database from database.url or the variable named by
/// database.url_env.
pub fn open_project(root: &Path, cfg: &crate::config::Config) -> Result<Arc<dyn Database>, String> {
    let driver = cfg.str("database", "driver");
    let mut url = cfg.str("database", "url").to_string();
    let var = cfg.str("database", "url_env");
    if !var.is_empty() {
        if let Some(v) = crate::vault::var(var) {
            if !v.is_empty() {
                url = v;
            }
        }
    }
    if url.is_empty() {
        return Err(crate::i18n::tf("database: set %s or database.url", &[&var]));
    }
    let timeout = crate::config::duration(cfg.str("database", "statement_timeout")).unwrap_or(5.0);
    open(root, driver, &url, (timeout * 1000.0) as u64)
}
