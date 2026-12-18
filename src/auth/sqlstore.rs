//! Accounts, refresh tokens, revocations and page sessions in the project
//! database: the tables and value forms of the other cores.

use std::sync::Arc;

use super::{
    Account, Accounts, PageSession, PageStore, RefreshError, RefreshRecord, RefreshStore,
    Revocations, Store,
};
use crate::auth::codec::{format_rfc3339, parse_rfc3339};
use crate::repo::{Db, Row};
use crate::value::Value;

/// A timestamp as the SQLite drivers of the other cores write it.
pub fn db_time(ns: i64) -> String {
    let s = format_rfc3339(ns);
    let s = s.trim_end_matches('Z').replacen('T', " ", 1);
    format!("{s} +0000 UTC")
}

/// Reads the timestamp forms found in the tables.
pub fn parse_db_time(s: &str) -> Option<i64> {
    let mut t = s.trim().trim_end_matches(" UTC").replacen(' ', "T", 1);
    if let Some(i) = t.rfind([' ', '+', '-']).filter(|i| *i > 19) {
        let zone = t[i..].trim().to_string();
        t.truncate(i);
        t = t.trim_end().to_string();
        let z = if zone.len() == 5 {
            format!("{}:{}", &zone[..3], &zone[3..])
        } else {
            zone
        };
        t.push_str(if z == "+00:00" { "Z" } else { &z });
    } else if !t.ends_with('Z') {
        t.push('Z');
    }
    parse_rfc3339(&t)
}

fn err(e: crate::gateway::Fail) -> String {
    e.cause.unwrap_or(e.kind)
}

fn text(r: &Row, k: &str) -> String {
    r.get(k).and_then(Value::as_str).unwrap_or("").to_string()
}

fn flag(r: &Row, k: &str) -> bool {
    matches!(r.get(k), Some(Value::Int(n)) if *n != 0) || r.get(k) == Some(&Value::Bool(true))
}

fn time(r: &Row, k: &str) -> i64 {
    r.get(k)
        .and_then(Value::as_str)
        .and_then(parse_db_time)
        .unwrap_or(0)
}

/// The four stores of the authentication service on one database.
pub struct SqlStores {
    db: Arc<dyn Db>,
}

impl SqlStores {
    pub fn new(db: Arc<dyn Db>) -> Arc<SqlStores> {
        Arc::new(SqlStores { db })
    }

    fn account(&self, col: &str, v: &str) -> Store<Option<Account>> {
        let sql = format!(
            "SELECT id, email, password_hash, scopes, disabled FROM accounts WHERE {col} = ?"
        );
        let rows = self.db.select(&sql, &[Value::from(v)]).map_err(err)?;
        Ok(rows.first().map(|r| Account {
            id: text(r, "id"),
            email: text(r, "email"),
            password_hash: text(r, "password_hash"),
            scopes: text(r, "scopes")
                .split_whitespace()
                .map(str::to_string)
                .collect(),
            disabled: flag(r, "disabled"),
        }))
    }
}

impl Accounts for SqlStores {
    fn find_by_email(&self, email: &str) -> Store<Option<Account>> {
        self.account("email", &email.to_lowercase())
    }
    fn find_by_id(&self, id: &str) -> Store<Option<Account>> {
        self.account("id", id)
    }
    fn update_password_hash(&self, id: &str, hash: &str) -> Store<()> {
        self.db
            .exec(
                "UPDATE accounts SET password_hash = ? WHERE id = ?",
                &[Value::from(hash), Value::from(id)],
            )
            .map(|_| ())
            .map_err(err)
    }
    fn create(&self, a: Account) -> Option<Store<()>> {
        let r = self.db.exec(
            "INSERT INTO accounts (id, email, password_hash, scopes, disabled) VALUES (?, ?, ?, ?, ?)",
            &[
                Value::from(a.id.as_str()),
                Value::from(a.email.to_lowercase()),
                Value::from(a.password_hash.as_str()),
                Value::from(a.scopes.join(" ")),
                Value::Bool(a.disabled),
            ],
        );
        Some(match r {
            Ok(_) => Ok(()),
            Err(e) if e.kind == "resource.conflict" => Ok(()),
            Err(e) => Err(err(e)),
        })
    }
}

impl Revocations for SqlStores {
    fn revoke_token(&self, jti: &str, until: i64) -> Store<()> {
        self.db
            .exec(
                if self.db.dialect() == "mysql" {
                    "INSERT INTO seha_revoked_tokens (jti, \"until\") VALUES (?, ?) ON DUPLICATE KEY UPDATE \"until\" = VALUES(\"until\")"
                } else {
                    "INSERT INTO seha_revoked_tokens (jti, until) VALUES (?, ?) ON CONFLICT (jti) DO UPDATE SET until = excluded.until"
                },
                &[Value::from(jti), Value::from(db_time(until))],
            )
            .map(|_| ())
            .map_err(err)
    }
    fn revoke_subject(&self, subject: &str, before: i64) -> Store<()> {
        self.db
            .exec(
                if self.db.dialect() == "mysql" {
                    "INSERT INTO seha_revoked_subjects (subject, revoked_before) VALUES (?, ?) \
                     ON DUPLICATE KEY UPDATE revoked_before = VALUES(revoked_before)"
                } else {
                    "INSERT INTO seha_revoked_subjects (subject, revoked_before) VALUES (?, ?) ON CONFLICT (subject) \
                     DO UPDATE SET revoked_before = excluded.revoked_before"
                },
                &[Value::from(subject), Value::from(db_time(before))],
            )
            .map(|_| ())
            .map_err(err)
    }
    fn check(&self, jti: &str, subject: &str, iat: i64, now: i64) -> Store<bool> {
        let t = self
            .db
            .select(
                "SELECT \"until\" FROM seha_revoked_tokens WHERE jti = ?",
                &[Value::from(jti)],
            )
            .map_err(err)?;
        if t.first().is_some_and(|r| time(r, "until") > now) {
            return Ok(true);
        }
        let s = self
            .db
            .select(
                "SELECT revoked_before FROM seha_revoked_subjects WHERE subject = ?",
                &[Value::from(subject)],
            )
            .map_err(err)?;
        Ok(s.first().is_some_and(|r| iat < time(r, "revoked_before")))
    }
}

impl RefreshStore for SqlStores {
    fn save(&self, rec: RefreshRecord) -> Store<()> {
        self.db
            .exec(
                "INSERT INTO seha_refresh (hash, family, subject, transport, expires_at, family_expires_at, used, revoked) \
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                &[
                    Value::from(rec.hash.as_str()),
                    Value::from(rec.family.as_str()),
                    Value::from(rec.subject.as_str()),
                    Value::from(rec.transport.as_str()),
                    Value::from(db_time(rec.expires_at)),
                    Value::from(db_time(rec.family_expires_at)),
                    Value::Bool(rec.used),
                    Value::Bool(false),
                ],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn consume(&self, hash: &str, now: i64) -> Result<RefreshRecord, RefreshError> {
        let store = |e| RefreshError::Store(err(e));
        let rows = self
            .db
            .select(
                "SELECT family, subject, transport, expires_at, family_expires_at, used, revoked FROM seha_refresh WHERE hash = ?",
                &[Value::from(hash)],
            )
            .map_err(store)?;
        let Some(r) = rows.first() else {
            return Err(RefreshError::Unknown);
        };
        let rec = RefreshRecord {
            hash: hash.to_string(),
            family: text(r, "family"),
            subject: text(r, "subject"),
            transport: text(r, "transport"),
            expires_at: time(r, "expires_at"),
            family_expires_at: time(r, "family_expires_at"),
            used: flag(r, "used"),
        };
        if flag(r, "revoked") {
            return Err(RefreshError::Revoked(rec));
        }
        if now >= rec.expires_at || now >= rec.family_expires_at {
            return Err(RefreshError::Expired(rec));
        }
        let changed = self
            .db
            .exec(
                "UPDATE seha_refresh SET used = ? WHERE hash = ? AND used = ?",
                &[Value::Bool(true), Value::from(hash), Value::Bool(false)],
            )
            .map_err(store)?;
        if changed == 0 {
            self.db
                .exec(
                    "UPDATE seha_refresh SET revoked = ? WHERE family = ?",
                    &[Value::Bool(true), Value::from(rec.family.as_str())],
                )
                .map_err(store)?;
            return Err(RefreshError::Reused(rec));
        }
        let _ = self.db.exec(
            "DELETE FROM seha_refresh WHERE family_expires_at < ?",
            &[Value::from(db_time(now))],
        );
        Ok(RefreshRecord { used: true, ..rec })
    }

    fn revoke_family(&self, family: &str, _now: i64) -> Store<()> {
        self.db
            .exec(
                "UPDATE seha_refresh SET revoked = ? WHERE family = ?",
                &[Value::Bool(true), Value::from(family)],
            )
            .map(|_| ())
            .map_err(err)
    }

    fn revoke_subject(&self, subject: &str) -> Store<()> {
        self.db
            .exec(
                "UPDATE seha_refresh SET revoked = ? WHERE subject = ?",
                &[Value::Bool(true), Value::from(subject)],
            )
            .map(|_| ())
            .map_err(err)
    }
}

impl PageStore for SqlStores {
    fn create(&self, s: PageSession) -> Store<()> {
        self.db
            .exec(
                "INSERT INTO seha_page_sessions (hash, subject, expires_at, absolute_expires_at) VALUES (?, ?, ?, ?)",
                &[
                    Value::from(s.hash.as_str()),
                    Value::from(s.subject.as_str()),
                    Value::from(db_time(s.expires_at)),
                    Value::from(db_time(s.absolute_expires_at)),
                ],
            )
            .map(|_| ())
            .map_err(err)
    }
    fn find(&self, hash: &str) -> Store<Option<PageSession>> {
        let rows = self
            .db
            .select(
                "SELECT subject, expires_at, absolute_expires_at FROM seha_page_sessions WHERE hash = ?",
                &[Value::from(hash)],
            )
            .map_err(err)?;
        Ok(rows.first().map(|r| PageSession {
            hash: hash.to_string(),
            subject: text(r, "subject"),
            expires_at: time(r, "expires_at"),
            absolute_expires_at: time(r, "absolute_expires_at"),
        }))
    }
    fn touch(&self, hash: &str, expires_at: i64) -> Store<()> {
        self.db
            .exec(
                "UPDATE seha_page_sessions SET expires_at = ? WHERE hash = ?",
                &[Value::from(db_time(expires_at)), Value::from(hash)],
            )
            .map(|_| ())
            .map_err(err)
    }
    fn delete(&self, hash: &str) -> Store<()> {
        self.db
            .exec(
                "DELETE FROM seha_page_sessions WHERE hash = ?",
                &[Value::from(hash)],
            )
            .map(|_| ())
            .map_err(err)
    }
    fn delete_subject(&self, subject: &str) -> Store<()> {
        self.db
            .exec(
                "DELETE FROM seha_page_sessions WHERE subject = ?",
                &[Value::from(subject)],
            )
            .map(|_| ())
            .map_err(err)
    }
}
