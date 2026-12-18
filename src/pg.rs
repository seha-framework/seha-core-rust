//! A PostgreSQL database. Values are bound in text form, so that the server
//! converts them to the column types; rows are read back as the repository
//! reads SQLite rows (timestamps and JSON as text).

use std::error::Error;
use std::sync::Mutex;

use bytes::BytesMut;
use postgres::config::SslMode;
use postgres::types::{Format, FromSql, IsNull, ToSql, Type, to_sql_checked};
use postgres::{Client, Config, NoTls};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

use crate::data::{Database, check_sql};
use crate::gateway::Fail;
use crate::repo::{Db, Row, stamp};
use crate::value::Value;

/// The key of the migration lock, shared with the other cores.
const LOCK_KEY: i64 = 0x5E4A_57A7_A000_0001;

type BoxError = Box<dyn Error + Sync + Send>;

pub struct Postgres {
    config: Config,
    tls: Tls,
    timeout_ms: u64,
    conn: Mutex<Client>,
}

/// How the connection is protected, after sslmode as libpq reads it:
/// disable, prefer and require do not check the certificate (as libpq);
/// verify-ca and verify-full check it against the system roots and the host
/// name.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Tls {
    Off,
    Unverified,
    Verified,
}

/// Removes sslmode from the URL, which the driver would refuse for verify-*.
fn split_sslmode(url: &str) -> Result<(String, SslMode, Tls), String> {
    let (base, query) = url.split_once('?').unwrap_or((url, ""));
    let mut mode = "prefer".to_string();
    let rest: Vec<&str> = query
        .split('&')
        .filter(|kv| {
            if let Some(v) = kv.strip_prefix("sslmode=") {
                mode = v.to_string();
                false
            } else {
                !kv.is_empty()
            }
        })
        .collect();
    let (ssl, tls) = match mode.as_str() {
        "disable" => (SslMode::Disable, Tls::Off),
        "allow" | "prefer" => (SslMode::Prefer, Tls::Unverified),
        "require" => (SslMode::Require, Tls::Unverified),
        "verify-ca" | "verify-full" => (SslMode::Require, Tls::Verified),
        _ => return Err(format!("database: unknown sslmode \"{mode}\"")),
    };
    let url = if rest.is_empty() {
        base.to_string()
    } else {
        format!("{base}?{}", rest.join("&"))
    };
    Ok((url, ssl, tls))
}

/// Accepts any certificate but still checks the handshake signatures, as
/// libpq does for sslmode=require.
#[derive(Debug)]
struct Unchecked(WebPkiSupportedAlgorithms);

impl ServerCertVerifier for Unchecked {
    fn verify_server_cert(
        &self,
        _end: &CertificateDer<'_>,
        _inter: &[CertificateDer<'_>],
        _name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.supported_schemes()
    }
}

fn tls_config(tls: Tls) -> Result<ClientConfig, String> {
    // ring lacks post-quantum key exchange; aws-lc-rs would need a C toolchain.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let algs = provider.signature_verification_algorithms;
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider) as Arc<CryptoProvider>)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("database: TLS: {e}"))?;
    if tls == Tls::Unverified {
        return Ok(builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(Unchecked(algs)))
            .with_no_client_auth());
    }
    let mut roots = RootCertStore::empty();
    for c in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(c);
    }
    if roots.is_empty() {
        return Err("database: TLS: no system root certificate found".into());
    }
    Ok(builder.with_root_certificates(roots).with_no_client_auth())
}

impl Postgres {
    /// Connects to a postgres:// URL, over TLS unless sslmode=disable.
    pub fn open(url: &str, timeout_ms: u64) -> Result<Postgres, String> {
        if !url.starts_with("postgres://") && !url.starts_with("postgresql://") {
            return Err(crate::i18n::t("database: invalid PostgreSQL URL"));
        }
        let (url, ssl, tls) = split_sslmode(url)?;
        let mut config: Config = url
            .parse()
            .map_err(|_| crate::i18n::t("database: invalid PostgreSQL URL"))?;
        config.ssl_mode(ssl);
        let conn = connect(&config, tls, timeout_ms)?;
        Ok(Postgres {
            config,
            tls,
            timeout_ms,
            conn: Mutex::new(conn),
        })
    }

    fn client(&self) -> Result<std::sync::MutexGuard<'_, Client>, Fail> {
        let mut c = self.conn.lock().unwrap_or_else(|e| e.into_inner());
        if c.is_closed() {
            *c = connect(&self.config, self.tls, self.timeout_ms)
                .map_err(|e| Fail::new("system.unavailable", "").wrap(e))?;
        }
        Ok(c)
    }
}

fn connect(config: &Config, tls: Tls, timeout_ms: u64) -> Result<Client, String> {
    let mut c = match tls {
        Tls::Off => config.connect(NoTls),
        _ => config.connect(MakeRustlsConnect::new(tls_config(tls)?)),
    }
    .map_err(|e| format!("database: {e}"))?;
    c.batch_execute(&format!("SET statement_timeout = {}", timeout_ms.max(1)))
        .map_err(|e| format!("database: {e}"))?;
    Ok(c)
}

/// Rewrites the `?` placeholders as `$1`, `$2`... outside quotes.
pub fn numbered(sql: &str) -> String {
    let (mut out, mut n, mut quote) = (String::with_capacity(sql.len() + 8), 0, None);
    for c in sql.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '\'' || c == '"' => quote = Some(c),
            None if c == '?' => {
                n += 1;
                out.push_str(&format!("${n}"));
                continue;
            }
            None => {}
        }
        out.push(c);
    }
    out
}

fn failure(e: postgres::Error) -> Fail {
    let code = e.code().map(|c| c.code().to_string()).unwrap_or_default();
    match code.as_str() {
        "23505" => Fail::new("resource.conflict", "").wrap(e),
        "23503" | "23502" | "23514" | "22P02" => Fail::new("input.invalid", "").wrap(e),
        _ => Fail::new("system.unavailable", "").wrap(e),
    }
}

/// A value bound in text form; the server parses it as the column's type.
#[derive(Debug)]
struct Param<'a>(&'a Value);

impl ToSql for Param<'_> {
    fn to_sql(&self, _ty: &Type, out: &mut BytesMut) -> Result<IsNull, BoxError> {
        let text = match self.0 {
            Value::Null => return Ok(IsNull::Yes),
            Value::Bool(b) => if *b { "true" } else { "false" }.to_string(),
            Value::Int(n) => n.to_string(),
            Value::Float(f) => crate::json::format_float(*f),
            Value::Str(s) => match s.strip_suffix(" +0000 UTC") {
                Some(base) => format!("{base}+00:00"),
                None => s.clone(),
            },
            v => crate::json::compact(v),
        };
        out.extend_from_slice(text.as_bytes());
        Ok(IsNull::No)
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }

    fn encode_format(&self, _ty: &Type) -> Format {
        Format::Text
    }

    to_sql_checked!();
}

/// A column value read in the server's binary form.
struct Cell(Value);

impl<'a> FromSql<'a> for Cell {
    fn from_sql(ty: &Type, raw: &'a [u8]) -> Result<Cell, BoxError> {
        let text =
            || -> Result<Value, BoxError> { Ok(Value::Str(std::str::from_utf8(raw)?.to_string())) };
        let v = match *ty {
            Type::BOOL => Value::Bool(raw.first().is_some_and(|b| *b != 0)),
            Type::INT2 => Value::Int(i16::from_be_bytes(raw.try_into()?).into()),
            Type::INT4 => Value::Int(i32::from_be_bytes(raw.try_into()?).into()),
            Type::INT8 => Value::Int(i64::from_be_bytes(raw.try_into()?)),
            Type::FLOAT4 => Value::Float(f32::from_be_bytes(raw.try_into()?).into()),
            Type::FLOAT8 => Value::Float(f64::from_be_bytes(raw.try_into()?)),
            Type::TEXT | Type::VARCHAR | Type::BPCHAR | Type::NAME | Type::JSON | Type::UNKNOWN => {
                text()?
            }
            Type::JSONB => match raw.split_first() {
                Some((1, rest)) => Value::Str(std::str::from_utf8(rest)?.to_string()),
                _ => return Err("unsupported jsonb version".into()),
            },
            Type::UUID => {
                let b: [u8; 16] = raw.try_into()?;
                let h = crate::auth::codec::hex(&b);
                Value::Str(format!(
                    "{}-{}-{}-{}-{}",
                    &h[..8],
                    &h[8..12],
                    &h[12..16],
                    &h[16..20],
                    &h[20..]
                ))
            }
            Type::TIMESTAMPTZ | Type::TIMESTAMP => {
                let micros = i64::from_be_bytes(raw.try_into()?);
                Value::Str(stamp((micros + 946_684_800_000_000) * 1000))
            }
            _ => return Err(format!("unsupported column type {ty}").into()),
        };
        Ok(Cell(v))
    }

    fn from_sql_null(_ty: &Type) -> Result<Cell, BoxError> {
        Ok(Cell(Value::Null))
    }

    fn accepts(_ty: &Type) -> bool {
        true
    }
}

fn params(values: &[Value]) -> Vec<Param<'_>> {
    values.iter().map(Param).collect()
}

fn refs<'a>(p: &'a [Param<'a>]) -> Vec<&'a (dyn ToSql + Sync)> {
    p.iter().map(|x| x as &(dyn ToSql + Sync)).collect()
}

fn rows(found: Vec<postgres::Row>) -> Result<Vec<Row>, Fail> {
    let mut out = Vec::with_capacity(found.len());
    for r in found {
        let mut row = Row::new();
        for (i, c) in r.columns().iter().enumerate() {
            let Cell(v) = r
                .try_get(i)
                .map_err(|e| Fail::new("system.fault", "").wrap(e))?;
            row.insert(c.name().to_string(), v);
        }
        out.push(row);
    }
    Ok(out)
}

impl Db for Postgres {
    fn select(&self, sql: &str, values: &[Value]) -> Result<Vec<Row>, Fail> {
        check_sql(sql)?;
        let p = params(values);
        let found = self
            .client()?
            .query(&numbered(sql), &refs(&p))
            .map_err(failure)?;
        rows(found)
    }

    fn exec(&self, sql: &str, values: &[Value]) -> Result<u64, Fail> {
        check_sql(sql)?;
        let p = params(values);
        self.client()?
            .execute(&numbered(sql), &refs(&p))
            .map_err(failure)
    }

    fn insert_id(&self, sql: &str, values: &[Value]) -> Result<i64, Fail> {
        let sql = format!("{sql} RETURNING \"id\"");
        let found = self.select(&sql, values)?;
        found
            .first()
            .and_then(|r| r.get("id"))
            .and_then(Value::as_int)
            .ok_or_else(|| Fail::new("system.fault", "").wrap("insert returned no id"))
    }

    fn dialect(&self) -> &'static str {
        "postgres"
    }
}

impl Database for Postgres {
    fn driver(&self) -> &'static str {
        "postgres"
    }

    fn name(&self) -> Result<String, String> {
        let rows = self
            .select("SELECT current_database() AS \"name\"", &[])
            .map_err(|e| e.cause.unwrap_or(e.kind))?;
        Ok(rows
            .first()
            .and_then(|r| r.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string())
    }

    fn batch(&self, statements: &[String]) -> Result<(), String> {
        let mut c = self.client().map_err(|e| e.cause.unwrap_or(e.kind))?;
        let mut tx = c.transaction().map_err(|e| e.to_string())?;
        for s in statements {
            tx.batch_execute(s).map_err(|e| format!("{e}: {s}"))?;
        }
        tx.commit().map_err(|e| e.to_string())
    }

    fn apply(&self, statements: &[String], record: &str, values: &[Value]) -> Result<(), String> {
        let mut c = self.client().map_err(|e| e.cause.unwrap_or(e.kind))?;
        let mut tx = c.transaction().map_err(|e| e.to_string())?;
        for s in statements {
            tx.batch_execute(s).map_err(|e| format!("{e}: {s}"))?;
        }
        let p = params(values);
        tx.execute(&numbered(record), &refs(&p))
            .map_err(|e| e.to_string())?;
        tx.commit().map_err(|e| e.to_string())
    }

    fn exec_all(&self, statements: &[(&str, &[Value])]) -> Result<(), Fail> {
        for (sql, _) in statements {
            check_sql(sql)?;
        }
        let mut c = self.client()?;
        let mut tx = c.transaction().map_err(failure)?;
        for (sql, values) in statements {
            let p = params(values);
            tx.execute(&numbered(sql), &refs(&p)).map_err(failure)?;
        }
        tx.commit().map_err(failure)
    }

    fn lock(&self) -> Result<(), String> {
        self.client()
            .map_err(|e| e.cause.unwrap_or(e.kind))?
            .batch_execute(&format!("SELECT pg_advisory_lock({LOCK_KEY})"))
            .map_err(|e| e.to_string())
    }

    fn unlock(&self) {
        if let Ok(mut c) = self.client() {
            let _ = c.batch_execute(&format!("SELECT pg_advisory_unlock({LOCK_KEY})"));
        }
    }
    fn console(
        &self,
        sql: &str,
        values: &[Option<String>],
        timeout: std::time::Duration,
    ) -> Result<crate::data::Grid, String> {
        let mut c = self.client().map_err(|e| e.to_string())?;
        c.simple_query(&format!("SET statement_timeout = {}", timeout.as_millis()))
            .map_err(|e| e.to_string())?;
        let mut out = crate::data::Grid::default();
        if values.is_empty() {
            for m in c.simple_query(sql).map_err(|e| e.to_string())? {
                match m {
                    postgres::SimpleQueryMessage::RowDescription(cols) => {
                        out.cols = cols.iter().map(|c| c.name().to_string()).collect();
                    }
                    postgres::SimpleQueryMessage::Row(r) => {
                        out.rows
                            .push((0..r.len()).map(|i| r.get(i).map(str::to_string)).collect());
                    }
                    postgres::SimpleQueryMessage::CommandComplete(n) => out.affected = n,
                    _ => {}
                }
            }
            if !out.cols.is_empty() {
                out.affected = 0;
            }
            return Ok(out);
        }
        let vals: Vec<Value> = values
            .iter()
            .map(|v| v.as_ref().map_or(Value::Null, |s| Value::Str(s.clone())))
            .collect();
        let p = params(&vals);
        let st = c.prepare(&numbered(sql)).map_err(|e| e.to_string())?;
        if st.columns().is_empty() {
            out.affected = c.execute(&st, &refs(&p)).map_err(|e| e.to_string())?;
            return Ok(out);
        }
        out.cols = st.columns().iter().map(|c| c.name().to_string()).collect();
        for r in c.query(&st, &refs(&p)).map_err(|e| e.to_string())? {
            let mut row = Vec::with_capacity(out.cols.len());
            for i in 0..out.cols.len() {
                let Cell(v) = r.try_get(i).map_err(|e| e.to_string())?;
                row.push(match v {
                    Value::Null => None,
                    Value::Bool(b) => Some(if b { "1" } else { "0" }.to_string()),
                    Value::Int(n) => Some(n.to_string()),
                    Value::Float(f) => Some(f.to_string()),
                    Value::Str(s) => Some(s),
                    other => Some(crate::json::encode(&other)),
                });
            }
            out.rows.push(row);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholders_and_tls() {
        assert_eq!(
            numbered("SELECT \"a?\" FROM t WHERE x = ? AND y = '?' AND z = ?"),
            "SELECT \"a?\" FROM t WHERE x = $1 AND y = '?' AND z = $2"
        );
        assert!(Postgres::open("mysql://x", 1000).is_err());
        assert!(Postgres::open("postgres://u@127.0.0.1:1/db?sslmode=bogus", 1000).is_err());
        let (u, ssl, tls) =
            split_sslmode("postgres://u@h/db?sslmode=verify-full&application_name=x").unwrap();
        assert_eq!(
            (u.as_str(), ssl, tls),
            (
                "postgres://u@h/db?application_name=x",
                SslMode::Require,
                Tls::Verified
            )
        );
        let (u, ssl, tls) = split_sslmode("postgres://u@h/db").unwrap();
        assert_eq!(
            (u.as_str(), ssl, tls),
            ("postgres://u@h/db", SslMode::Prefer, Tls::Unverified)
        );
        assert_eq!(
            split_sslmode("postgres://u@h/db?sslmode=disable")
                .unwrap()
                .2,
            Tls::Off
        );
        assert!(tls_config(Tls::Unverified).is_ok());
        assert!(tls_config(Tls::Verified).is_ok());
    }
}
