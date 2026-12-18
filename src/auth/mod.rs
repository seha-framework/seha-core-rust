//! Authentication: PASETO v4.public access tokens, rotating refresh tokens
//! with families, revocation, CSRF for cookie transport, Argon2id hashing
//! and progressive lockout.

pub mod codec;
pub mod keys;
pub mod paseto;
pub mod password;
pub mod sqlstore;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::config::{Config, Rate};
use crate::gateway::http::Request;
use crate::gateway::support::{Limiter, random};
use crate::gateway::{Authenticator, Call, CsrfGuard, Fail, Kernel, PageSessions, Principal};
use crate::json;
use crate::schema::FieldError;
use crate::value::Value;
use codec::{format_rfc3339, hex, parse_rfc3339, url_decode, url_encode};
use password::{Hasher, Params};

const NS: i64 = 1_000_000_000;
const MAX_TOKEN_LEN: usize = 4096;
const MAX_FOOTER_LEN: usize = 256;
const REFRESH_PREFIX: &str = "seha_rt_";
const MAX_REFRESH_LEN: usize = 64;
pub const REFRESH_COOKIE: &str = "__Host-seha_rt";
pub const CSRF_HEADER: &str = "Seha-CSRF";
const CSRF_NONCE: usize = 16;

/// Lockout: free attempts, longest delay, memory.
const LOCK_FREE: u32 = 5;
const LOCK_MAX: i64 = 15 * 60 * NS;
const LOCK_FORGET: i64 = 3600 * NS;

type Store<T> = Result<T, String>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Account {
    pub id: String,
    pub email: String,
    pub password_hash: String,
    pub scopes: Vec<String>,
    pub disabled: bool,
}

/// Account storage. Emails are stored in lower case.
pub trait Accounts: Send + Sync {
    fn find_by_email(&self, email: &str) -> Store<Option<Account>>;
    fn find_by_id(&self, id: &str) -> Store<Option<Account>>;
    fn update_password_hash(&self, id: &str, hash: &str) -> Store<()>;
    /// Stores accounts created by auth.register; None when the store does
    /// not create accounts (the route is then not served).
    fn create(&self, _a: Account) -> Option<Store<()>> {
        None
    }
}

#[derive(Default)]
pub struct MemoryAccounts {
    by_id: Mutex<BTreeMap<String, Account>>,
}

impl MemoryAccounts {
    pub fn put(&self, mut a: Account) {
        a.email = a.email.to_lowercase();
        lock(&self.by_id).insert(a.id.clone(), a);
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

impl Accounts for MemoryAccounts {
    fn find_by_email(&self, email: &str) -> Store<Option<Account>> {
        Ok(lock(&self.by_id)
            .values()
            .find(|a| a.email == email)
            .cloned())
    }
    fn find_by_id(&self, id: &str) -> Store<Option<Account>> {
        Ok(lock(&self.by_id).get(id).cloned())
    }
    fn update_password_hash(&self, id: &str, hash: &str) -> Store<()> {
        if let Some(a) = lock(&self.by_id).get_mut(id) {
            a.password_hash = hash.to_string();
        }
        Ok(())
    }
    fn create(&self, mut a: Account) -> Option<Store<()>> {
        a.email = a.email.to_lowercase();
        let mut m = lock(&self.by_id);
        if !m.values().any(|x| x.email == a.email) {
            m.insert(a.id.clone(), a);
        }
        Some(Ok(()))
    }
}

/// Revoked access tokens (by jti) and subjects (tokens issued before a time).
pub trait Revocations: Send + Sync {
    fn revoke_token(&self, jti: &str, until: i64) -> Store<()>;
    fn revoke_subject(&self, subject: &str, before: i64) -> Store<()>;
    fn check(&self, jti: &str, subject: &str, issued_at: i64, now: i64) -> Store<bool>;
}

#[derive(Default)]
pub struct MemoryRevocations {
    tokens: Mutex<HashMap<String, i64>>,
    subjects: Mutex<HashMap<String, i64>>,
}

impl Revocations for MemoryRevocations {
    fn revoke_token(&self, jti: &str, until: i64) -> Store<()> {
        lock(&self.tokens).insert(jti.to_string(), until);
        Ok(())
    }
    fn revoke_subject(&self, subject: &str, before: i64) -> Store<()> {
        let mut m = lock(&self.subjects);
        let e = m.entry(subject.to_string()).or_insert(i64::MIN);
        *e = (*e).max(before);
        Ok(())
    }
    fn check(&self, jti: &str, subject: &str, iat: i64, now: i64) -> Store<bool> {
        let mut tokens = lock(&self.tokens);
        if let Some(until) = tokens.get(jti).copied() {
            if until > now {
                return Ok(true);
            }
            tokens.remove(jti);
        }
        Ok(lock(&self.subjects).get(subject).is_some_and(|b| iat < *b))
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RefreshRecord {
    pub hash: String,
    pub family: String,
    pub subject: String,
    /// "cookie" or "body".
    pub transport: String,
    pub expires_at: i64,
    pub family_expires_at: i64,
    pub used: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefreshError {
    Unknown,
    /// Reused: the family is now revoked.
    Reused(RefreshRecord),
    Revoked(RefreshRecord),
    Expired(RefreshRecord),
    Store(String),
}

pub trait RefreshStore: Send + Sync {
    fn save(&self, rec: RefreshRecord) -> Store<()>;
    fn consume(&self, hash: &str, now: i64) -> Result<RefreshRecord, RefreshError>;
    fn revoke_family(&self, family: &str, now: i64) -> Store<()>;
    fn revoke_subject(&self, subject: &str) -> Store<()>;
}

#[derive(Default)]
pub struct MemoryRefresh {
    inner: Mutex<(HashMap<String, RefreshRecord>, HashMap<String, i64>)>,
}

impl RefreshStore for MemoryRefresh {
    fn save(&self, rec: RefreshRecord) -> Store<()> {
        let mut g = lock(&self.inner);
        if g.0.contains_key(&rec.hash) {
            return Err("duplicate refresh hash".into());
        }
        g.0.insert(rec.hash.clone(), rec);
        Ok(())
    }

    fn consume(&self, hash: &str, now: i64) -> Result<RefreshRecord, RefreshError> {
        let mut g = lock(&self.inner);
        let (by_hash, revoked) = &mut *g;
        by_hash.retain(|_, r| now < r.family_expires_at);
        revoked.retain(|_, until| now < *until);
        let Some(rec) = by_hash.get_mut(hash) else {
            return Err(RefreshError::Unknown);
        };
        if revoked.contains_key(&rec.family) {
            return Err(RefreshError::Revoked(rec.clone()));
        }
        if rec.used {
            revoked.insert(rec.family.clone(), rec.family_expires_at);
            return Err(RefreshError::Reused(rec.clone()));
        }
        if now >= rec.expires_at || now >= rec.family_expires_at {
            return Err(RefreshError::Expired(rec.clone()));
        }
        rec.used = true;
        Ok(rec.clone())
    }

    fn revoke_family(&self, family: &str, now: i64) -> Store<()> {
        let mut g = lock(&self.inner);
        let mut until = now + 24 * 3600 * NS;
        for r in g.0.values() {
            if r.family == family {
                until = until.max(r.family_expires_at);
            }
        }
        g.1.insert(family.to_string(), until);
        Ok(())
    }

    fn revoke_subject(&self, subject: &str) -> Store<()> {
        let mut g = lock(&self.inner);
        let fams: Vec<(String, i64)> =
            g.0.values()
                .filter(|r| r.subject == subject)
                .map(|r| (r.family.clone(), r.family_expires_at))
                .collect();
        for (f, u) in fams {
            g.1.insert(f, u);
        }
        Ok(())
    }
}

struct LockState {
    fails: u32,
    until: i64,
    seen: i64,
}

/// Exponential delay after 5 failures for one (account, IP).
struct Lockout {
    m: Mutex<HashMap<String, LockState>>,
    max_keys: usize,
}

impl Lockout {
    fn wait(&self, key: &str, now: i64) -> i64 {
        lock(&self.m)
            .get(key)
            .filter(|s| s.until > now)
            .map_or(0, |s| s.until - now)
    }

    fn fail(&self, key: &str, now: i64) {
        let mut m = lock(&self.m);
        if !m.contains_key(key) {
            if m.len() >= self.max_keys {
                m.retain(|_, v| now - v.seen <= LOCK_FORGET);
            }
            if m.len() >= self.max_keys {
                return;
            }
            m.insert(
                key.to_string(),
                LockState {
                    fails: 0,
                    until: 0,
                    seen: 0,
                },
            );
        }
        let s = m.get_mut(key).expect("inserted");
        if now - s.seen > LOCK_FORGET {
            s.fails = 0;
        }
        s.fails += 1;
        s.seen = now;
        if s.fails >= LOCK_FREE {
            let d = NS << (s.fails - LOCK_FREE).min(10);
            s.until = now + d.min(LOCK_MAX);
        }
    }

    fn reset(&self, key: &str) {
        lock(&self.m).remove(key);
    }
}

/// A signed-in browser session; only the hash of its cookie is stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PageSession {
    pub hash: String,
    pub subject: String,
    pub expires_at: i64,
    pub absolute_expires_at: i64,
}

/// Page sessions; find returns None for an unknown session.
pub trait PageStore: Send + Sync {
    fn create(&self, s: PageSession) -> Store<()>;
    fn find(&self, hash: &str) -> Store<Option<PageSession>>;
    fn touch(&self, hash: &str, expires_at: i64) -> Store<()>;
    fn delete(&self, hash: &str) -> Store<()>;
    fn delete_subject(&self, subject: &str) -> Store<()>;
}

#[derive(Default)]
pub struct MemoryPages {
    m: Mutex<HashMap<String, PageSession>>,
}

impl PageStore for MemoryPages {
    fn create(&self, s: PageSession) -> Store<()> {
        lock(&self.m).insert(s.hash.clone(), s);
        Ok(())
    }

    fn find(&self, hash: &str) -> Store<Option<PageSession>> {
        Ok(lock(&self.m).get(hash).cloned())
    }

    fn touch(&self, hash: &str, expires_at: i64) -> Store<()> {
        if let Some(s) = lock(&self.m).get_mut(hash) {
            s.expires_at = expires_at;
        }
        Ok(())
    }

    fn delete(&self, hash: &str) -> Store<()> {
        lock(&self.m).remove(hash);
        Ok(())
    }

    fn delete_subject(&self, subject: &str) -> Store<()> {
        lock(&self.m).retain(|_, s| s.subject != subject);
        Ok(())
    }
}

/// Storage given to the service; None means in memory.
#[derive(Default)]
pub struct Stores {
    pub revocations: Option<Arc<dyn Revocations>>,
    pub refresh: Option<Arc<dyn RefreshStore>>,
    pub pages: Option<Arc<dyn PageStore>>,
}

pub struct Service {
    ring: keys::Ring,
    hasher: Hasher,
    accounts: Arc<dyn Accounts>,
    revocations: Arc<dyn Revocations>,
    refresh: Arc<dyn RefreshStore>,
    pages: Arc<dyn PageStore>,
    limiter: Limiter,
    lockout: Lockout,
    origins: BTreeSet<String>,
    refresh_key: Vec<u8>,
    csrf_key: Vec<u8>,
    page_key: Vec<u8>,
    issuer: String,
    audience: String,
    access_ttl: i64,
    sliding_ttl: i64,
    absolute_ttl: i64,
    skew: i64,
    account_rate: Option<Rate>,
    clock: Box<dyn Fn() -> Duration + Send + Sync>,
}

fn random_token(n: usize) -> String {
    let mut b = vec![0u8; n];
    random(&mut b);
    url_encode(&b)
}

fn invalid() -> Fail {
    Fail::new("auth.invalid", "")
}

fn rate_fail(retry_ns: i64) -> Fail {
    Fail {
        kind: "rate.exceeded".into(),
        retry_after: (retry_ns.max(0) as u64).div_ceil(NS as u64).max(1),
        ..Fail::default()
    }
}

fn hmac256(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut m = <Hmac<Sha256>>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().to_vec()
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn ns(secs: f64) -> i64 {
    (secs * NS as f64) as i64
}

fn input_str(c: &Call, k: &str) -> String {
    c.input
        .as_ref()
        .and_then(|v| v.get(k))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string()
}

fn obj(fields: Vec<(&str, Value)>) -> Value {
    Value::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

/// Set-Cookie for the refresh token; an empty value deletes it.
fn refresh_cookie(value: &str, max_age: i64) -> String {
    let age = if value.is_empty() {
        "; Max-Age=0".to_string()
    } else if max_age > 0 {
        format!("; Max-Age={max_age}")
    } else {
        String::new()
    };
    format!("{REFRESH_COOKIE}={value}; Path=/{age}; HttpOnly; Secure; SameSite=Strict")
}

impl Service {
    /// Loads the key ring (tokens.key_dir, relative to root) and the
    /// password parameters.
    pub fn new(
        cfg: &Config,
        root: &Path,
        accounts: Arc<dyn Accounts>,
        stores: Stores,
    ) -> Result<Service, String> {
        let dir = Path::new(cfg.str("tokens", "key_dir"));
        let dir = if dir.is_absolute() {
            dir.to_path_buf()
        } else {
            root.join(dir)
        };
        let ring = keys::load(&dir)?;
        let int = |k: &str| u32::try_from(cfg.int("password", k)).unwrap_or(0);
        let hasher = Hasher::new(Params {
            memory_kib: int("memory_kib"),
            iterations: int("iterations"),
            parallelism: int("parallelism"),
            min_length: int("min_length") as usize,
            max_length: int("max_length") as usize,
        })?;
        Ok(Service {
            refresh_key: ring.derive("refresh"),
            csrf_key: ring.derive("csrf"),
            page_key: ring.derive("page-session"),
            ring,
            hasher,
            accounts,
            revocations: stores
                .revocations
                .unwrap_or_else(|| Arc::new(MemoryRevocations::default())),
            refresh: stores
                .refresh
                .unwrap_or_else(|| Arc::new(MemoryRefresh::default())),
            pages: stores
                .pages
                .unwrap_or_else(|| Arc::new(MemoryPages::default())),
            limiter: Limiter::new(100_000),
            lockout: Lockout {
                m: Mutex::new(HashMap::new()),
                max_keys: 100_000,
            },
            origins: cfg.origins.iter().cloned().collect(),
            issuer: cfg.str("tokens", "issuer").to_string(),
            audience: cfg.str("tokens", "audience").to_string(),
            access_ttl: ns(cfg.dur("tokens", "access_ttl")),
            sliding_ttl: ns(cfg.dur("tokens", "refresh_ttl_sliding")),
            absolute_ttl: ns(cfg.dur("tokens", "refresh_ttl_absolute")),
            skew: ns(cfg.dur("tokens", "clock_skew")),
            account_rate: cfg.rate("rate", "auth_account"),
            clock: Box::new(|| {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
            }),
        })
    }

    /// Replaces the clock (tests).
    pub fn with_clock(mut self, clock: Box<dyn Fn() -> Duration + Send + Sync>) -> Service {
        self.clock = clock;
        self
    }

    fn now(&self) -> i64 {
        (self.clock)().as_nanos() as i64
    }

    pub fn hasher(&self) -> &Hasher {
        &self.hasher
    }

    pub fn ring(&self) -> &keys::Ring {
        &self.ring
    }

    /// Attaches the authenticator and CSRF guard, and serves the auth.*
    /// handlers declared by the contract.
    /// The key that signs list cursors.
    pub fn cursor_key(&self) -> Vec<u8> {
        self.ring.derive("page-cursor")
    }

    pub fn register(self: &Arc<Self>, k: &mut Kernel) {
        k.use_authenticator(Box::new(Arc::clone(self)));
        k.use_csrf_guard(Box::new(Arc::clone(self)));
        k.use_page_key(self.ring.derive("page-csrf"));
        k.use_page_sessions(Box::new(Arc::clone(self)));
        let declared: BTreeSet<String> = k
            .contract()
            .routes
            .values()
            .map(|r| r.handler.clone())
            .collect();
        let creates = self.accounts.create(Account::default()).is_some();
        let has = |h: &str| declared.contains(h);
        if has("auth.login") {
            let s = Arc::clone(self);
            k.handle("auth.login", move |c| s.login(c));
        }
        if has("auth.refresh") {
            let s = Arc::clone(self);
            k.handle("auth.refresh", move |c| s.refresh_handler(c));
        }
        if has("auth.logout") {
            let s = Arc::clone(self);
            k.handle("auth.logout", move |c| s.logout(c));
        }
        if has("auth.logout_all") {
            let s = Arc::clone(self);
            k.handle("auth.logout_all", move |c| s.logout_all(c));
        }
        if has("auth.register") && creates {
            let s = Arc::clone(self);
            k.handle("auth.register", move |c| s.register_handler(c));
        }
    }

    fn implicit(&self) -> Vec<u8> {
        format!("seha:{}", self.audience).into_bytes()
    }

    /// Signs an access token; returns it with its expiry.
    pub fn issue_access(&self, sub: &str, scopes: &[String]) -> (String, i64) {
        let now = self.now();
        let exp = now + self.access_ttl;
        let q = |s: &str| json::encode(&Value::from(s));
        let scp = json::encode(&Value::Array(
            scopes.iter().map(|s| Value::from(s.as_str())).collect(),
        ));
        let msg = format!(
            "{{\"iss\":{},\"aud\":{},\"sub\":{},\"iat\":{},\"nbf\":{},\"exp\":{},\"jti\":{},\"scp\":{scp}}}",
            q(&self.issuer),
            q(&self.audience),
            q(sub),
            q(&format_rfc3339(now)),
            q(&format_rfc3339(now)),
            q(&format_rfc3339(exp)),
            q(&random_token(16)),
        );
        let key = self.ring.active();
        let footer = format!("{{\"kid\":{}}}", q(&key.id));
        (
            paseto::sign(
                &key.signing,
                msg.as_bytes(),
                footer.as_bytes(),
                &self.implicit(),
            ),
            exp,
        )
    }

    fn verify_access(&self, token: &str) -> Result<Principal, Fail> {
        if token.len() > MAX_TOKEN_LEN {
            return Err(invalid());
        }
        let f = match paseto::footer(token, MAX_FOOTER_LEN) {
            Ok(Some(f)) => f,
            _ => return Err(invalid()),
        };
        let f = strict_object(&f, &["kid"]).ok_or_else(invalid)?;
        let kid = f.get("kid").and_then(Value::as_str).unwrap_or("");
        let key = self.ring.lookup(kid).ok_or_else(invalid)?;
        let msg = paseto::verify(&key.public, token, &self.implicit()).ok_or_else(invalid)?;
        let c = strict_object(
            &msg,
            &["iss", "aud", "sub", "iat", "nbf", "exp", "jti", "scp"],
        )
        .ok_or_else(invalid)?;
        let s = |k: &str| match c.get(k) {
            None | Some(Value::Null) => Some(String::new()),
            Some(Value::Str(x)) => Some(x.clone()),
            _ => None,
        };
        let (iss, aud, sub, jti) = (s("iss"), s("aud"), s("sub"), s("jti"));
        let (Some(iss), Some(aud), Some(sub), Some(jti)) = (iss, aud, sub, jti) else {
            return Err(invalid());
        };
        let scopes = match c.get("scp") {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|x| x.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or_else(invalid)?,
            _ => return Err(invalid()),
        };
        if iss != self.issuer || aud != self.audience || sub.is_empty() || jti.is_empty() {
            return Err(invalid());
        }
        let time = |k: &str| s(k).and_then(|v| parse_rfc3339(&v));
        let (Some(iat), Some(nbf), Some(exp)) = (time("iat"), time("nbf"), time("exp")) else {
            return Err(invalid());
        };
        let now = self.now();
        if iat > now + self.skew || nbf > now + self.skew || exp - iat > 3600 * NS {
            return Err(invalid());
        }
        if now - self.skew >= exp {
            return Err(Fail::new("auth.expired", ""));
        }
        match self.revocations.check(&jti, &sub, iat, now) {
            Err(e) => return Err(Fail::new("system.unavailable", "").wrap(e)),
            Ok(true) => return Err(Fail::new("auth.revoked", "")),
            Ok(false) => {}
        }
        Ok(Principal {
            subject: sub,
            scopes,
            token_id: jti,
            expires_at: exp / NS,
        })
    }

    fn hash_refresh(&self, tok: &str) -> String {
        hex(&hmac256(&self.refresh_key, &[tok.as_bytes()]))
    }

    fn csrf_mac(&self, nonce: &[u8], refresh: &str) -> Vec<u8> {
        let sum = Sha256::digest(refresh.as_bytes());
        hmac256(&self.csrf_key, &[nonce, &sum])
    }

    fn csrf_token(&self, refresh: &str) -> String {
        let mut nonce = [0u8; CSRF_NONCE];
        random(&mut nonce);
        let mut out = nonce.to_vec();
        out.extend(self.csrf_mac(&nonce, refresh));
        url_encode(&out)
    }

    /// Checks an email and password with the account quota, the lockout and
    /// a constant cost for unknown accounts.
    pub fn check_credentials(&self, ip: &str, email: &str, pass: &str) -> Result<Account, Fail> {
        let now = self.now();
        let email = email.to_lowercase();
        if let Some(rate) = self.account_rate {
            let d = self.limiter.allow(
                &format!("account|{email}"),
                rate.count,
                u64::from(rate.period_s) * NS as u64,
                now as u64,
            );
            if !d.allowed {
                return Err(rate_fail(d.retry_after as i64));
            }
        }
        let lock_key = format!("{email}|{ip}");
        let w = self.lockout.wait(&lock_key, now);
        if w > 0 {
            return Err(rate_fail(w));
        }
        let acct = self.accounts.find_by_email(&email).map_err(Fail::fault)?;
        let Some(acct) = acct.filter(|a| !a.disabled) else {
            self.hasher.dummy(pass);
            self.lockout.fail(&lock_key, now);
            return Err(Fail::new("auth.invalid", "Invalid credentials."));
        };
        let (ok, rehash) = self.hasher.verify(&acct.password_hash, pass);
        if !ok {
            self.lockout.fail(&lock_key, now);
            return Err(Fail::new("auth.invalid", "Invalid credentials."));
        }
        self.lockout.reset(&lock_key);
        if rehash {
            if let Ok(h) = self.hasher.hash(pass) {
                let _ = self.accounts.update_password_hash(&acct.id, &h);
            }
        }
        Ok(acct)
    }

    fn login(&self, c: &mut Call) -> Result<Value, Fail> {
        let mut transport = input_str(c, "transport");
        if transport.is_empty() {
            transport = "cookie".into();
        }
        let acct = self.check_credentials(
            &c.client_ip.to_string(),
            &input_str(c, "email"),
            &input_str(c, "password"),
        )?;
        let family = random_token(16);
        let fexp = self.now() + self.absolute_ttl;
        self.issue(c, &acct, &family, &transport, fexp)
    }

    fn issue(
        &self,
        c: &mut Call,
        acct: &Account,
        family: &str,
        transport: &str,
        family_exp: i64,
    ) -> Result<Value, Fail> {
        let (access, _) = self.issue_access(&acct.id, &acct.scopes);
        let now = self.now();
        let rt = format!("{REFRESH_PREFIX}{}", random_token(32));
        let exp = (now + self.sliding_ttl).min(family_exp);
        self.refresh
            .save(RefreshRecord {
                hash: self.hash_refresh(&rt),
                family: family.to_string(),
                subject: acct.id.clone(),
                transport: transport.to_string(),
                expires_at: exp,
                family_expires_at: family_exp,
                used: false,
            })
            .map_err(Fail::fault)?;
        let mut out = vec![
            ("access_token", Value::from(access)),
            ("token_type", Value::from("Bearer")),
            ("expires_in", Value::Int(self.access_ttl / NS)),
        ];
        if transport == "cookie" {
            c.set_cookie(refresh_cookie(&rt, (exp - now) / NS));
            out.push(("csrf_token", Value::from(self.csrf_token(&rt))));
        } else {
            out.push(("refresh_token", Value::from(rt)));
        }
        Ok(obj(out))
    }

    fn presented(c: &Call, body: &str) -> Result<(String, &'static str), Fail> {
        match (c.cookie(REFRESH_COOKIE), body.is_empty()) {
            (Some(_), false) => Err(Fail::new(
                "request.malformed",
                "A single refresh token is expected.",
            )),
            (Some(ck), true) => Ok((ck, "cookie")),
            (None, false) => Ok((body.to_string(), "body")),
            (None, true) => Ok((String::new(), "")),
        }
    }

    fn refresh_handler(&self, c: &mut Call) -> Result<Value, Fail> {
        let (rt, transport) = Self::presented(c, &input_str(c, "refresh_token"))?;
        if rt.is_empty() {
            return Err(Fail::new("auth.missing", ""));
        }
        if rt.len() > MAX_REFRESH_LEN || !rt.starts_with(REFRESH_PREFIX) {
            return Err(invalid());
        }
        let now = self.now();
        let rec = match self.refresh.consume(&self.hash_refresh(&rt), now) {
            Ok(r) => r,
            Err(RefreshError::Reused(r)) => {
                let _ = self.revocations.revoke_subject(&r.subject, now);
                return Err(Fail::new("auth.revoked", ""));
            }
            Err(RefreshError::Revoked(_)) => return Err(Fail::new("auth.revoked", "")),
            Err(RefreshError::Expired(_)) => return Err(Fail::new("auth.expired", "")),
            Err(_) => return Err(invalid()),
        };
        if rec.transport != transport {
            let _ = self.refresh.revoke_family(&rec.family, now);
            return Err(invalid());
        }
        let acct = self
            .accounts
            .find_by_id(&rec.subject)
            .map_err(Fail::fault)?;
        let Some(acct) = acct.filter(|a| !a.disabled) else {
            let _ = self.refresh.revoke_family(&rec.family, now);
            return Err(Fail::new("auth.revoked", ""));
        };
        self.issue(c, &acct, &rec.family, &rec.transport, rec.family_expires_at)
    }

    fn logout(&self, c: &mut Call) -> Result<Value, Fail> {
        let p = c.principal.clone().ok_or_else(invalid)?;
        let now = self.now();
        self.revocations
            .revoke_token(&p.token_id, p.expires_at * NS + NS)
            .map_err(Fail::fault)?;
        let (rt, transport) = Self::presented(c, &input_str(c, "refresh_token"))?;
        if !rt.is_empty() && rt.len() <= MAX_REFRESH_LEN && rt.starts_with(REFRESH_PREFIX) {
            let rec = match self.refresh.consume(&self.hash_refresh(&rt), now) {
                Ok(r) => Some(r),
                Err(
                    RefreshError::Reused(r) | RefreshError::Revoked(r) | RefreshError::Expired(r),
                ) => Some(r),
                Err(_) => None,
            };
            if let Some(rec) = rec.filter(|r| r.subject == p.subject) {
                self.refresh
                    .revoke_family(&rec.family, now)
                    .map_err(Fail::fault)?;
            }
        }
        if transport == "cookie" {
            c.set_cookie(refresh_cookie("", 0));
        }
        Ok(obj(vec![("revoked", Value::Bool(true))]))
    }

    fn logout_all(&self, c: &mut Call) -> Result<Value, Fail> {
        let sub = c.principal.as_ref().ok_or_else(invalid)?.subject.clone();
        self.revocations
            .revoke_subject(&sub, self.now())
            .map_err(Fail::fault)?;
        self.refresh.revoke_subject(&sub).map_err(Fail::fault)?;
        self.pages.delete_subject(&sub).map_err(Fail::fault)?;
        if c.cookie(REFRESH_COOKIE).is_some() {
            c.set_cookie(refresh_cookie("", 0));
        }
        Ok(obj(vec![("revoked", Value::Bool(true))]))
    }

    fn register_handler(&self, c: &mut Call) -> Result<Value, Fail> {
        let email = input_str(c, "email").to_lowercase();
        let pass = input_str(c, "password");
        if let Some(rate) = self.account_rate {
            let d = self.limiter.allow(
                &format!("register|{email}"),
                rate.count,
                u64::from(rate.period_s) * NS as u64,
                self.now() as u64,
            );
            if !d.allowed {
                return Err(rate_fail(d.retry_after as i64));
            }
        }
        if self.hasher.check_policy(&pass).is_err() {
            return Err(Fail {
                kind: "input.invalid".into(),
                fields: vec![FieldError {
                    path: "/password".into(),
                    rule: "password_policy",
                }],
                ..Fail::default()
            });
        }
        let hash = self.hasher.hash(&pass).map_err(Fail::fault)?;
        if self
            .accounts
            .find_by_email(&email)
            .map_err(Fail::fault)?
            .is_none()
        {
            let a = Account {
                id: new_id(self.now()),
                email: email.clone(),
                password_hash: hash,
                ..Account::default()
            };
            if let Some(Err(e)) = self.accounts.create(a) {
                if !matches!(self.accounts.find_by_email(&email), Ok(Some(_))) {
                    return Err(Fail::fault(e));
                }
            }
        }
        Ok(obj(vec![("accepted", Value::Bool(true))]))
    }
}

/// A UUIDv7.
fn new_id(now_ns: i64) -> String {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&(((now_ns / 1_000_000) as u64) << 16).to_be_bytes());
    random(&mut b[6..]);
    b[6] = (b[6] & 0x0f) | 0x70;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// A JSON object with only the given keys.
fn strict_object(raw: &[u8], allowed: &[&str]) -> Option<BTreeMap<String, Value>> {
    match json::decode(raw).ok()? {
        Value::Object(o) if o.keys().all(|k| allowed.contains(&k.as_str())) => Some(o),
        _ => None,
    }
}

impl Authenticator for Arc<Service> {
    fn authenticate(&self, req: &Request) -> Result<Principal, Fail> {
        let h = req.header_values("authorization");
        match h.as_slice() {
            [] => Err(Fail::new("auth.missing", "")),
            [one] => {
                let Some((scheme, tok)) = one.split_once(' ') else {
                    return Err(invalid());
                };
                if !scheme.eq_ignore_ascii_case("bearer") || tok.is_empty() {
                    return Err(invalid());
                }
                self.verify_access(tok)
            }
            _ => Err(invalid()),
        }
    }
}

impl CsrfGuard for Arc<Service> {
    fn check_csrf(&self, req: &Request, route_id: &str) -> Result<(), Fail> {
        let Some(ck) = req.cookie(REFRESH_COOKIE) else {
            return Ok(());
        };
        let deny = || Fail::new("csrf.invalid", "");
        let origin = req.header("origin").unwrap_or("");
        if origin.is_empty() || !self.origins.contains(origin) {
            return Err(deny());
        }
        if let Some(site) = req.header("sec-fetch-site") {
            if !site.is_empty() && !["same-origin", "same-site", "none"].contains(&site) {
                return Err(deny());
            }
        }
        if route_id == "auth.login" || route_id == "auth.refresh" {
            return Ok(());
        }
        let raw = url_decode(req.header(CSRF_HEADER).unwrap_or(""))
            .filter(|r| r.len() == CSRF_NONCE + 32)
            .ok_or_else(deny)?;
        if !ct_eq(&raw[CSRF_NONCE..], &self.csrf_mac(&raw[..CSRF_NONCE], &ck)) {
            return Err(deny());
        }
        Ok(())
    }
}

impl Service {
    fn hash_page(&self, value: &str) -> String {
        hex(&hmac256(&self.page_key, &[value.as_bytes()]))
    }
}

impl PageSessions for Arc<Service> {
    fn verify(&self, ip: &str, email: &str, password: &str) -> Result<String, Fail> {
        self.check_credentials(ip, email, password).map(|a| a.id)
    }

    fn open(&self, subject: &str) -> Result<String, String> {
        let now = self.now();
        let value = random_token(32);
        let abs = now + self.absolute_ttl;
        self.pages.create(PageSession {
            hash: self.hash_page(&value),
            subject: subject.to_string(),
            expires_at: (now + self.sliding_ttl).min(abs),
            absolute_expires_at: abs,
        })?;
        Ok(value)
    }

    fn lookup(&self, value: &str) -> Result<Option<Principal>, String> {
        let b64 = |b: u8| b.is_ascii_alphanumeric() || b == b'-' || b == b'_';
        if value.len() != 43 || !value.bytes().all(b64) {
            return Ok(None);
        }
        let hash = self.hash_page(value);
        let Some(ps) = self.pages.find(&hash)? else {
            return Ok(None);
        };
        let now = self.now();
        if now >= ps.expires_at || now >= ps.absolute_expires_at {
            self.pages.delete(&hash)?;
            return Ok(None);
        }
        let acct = match self.accounts.find_by_id(&ps.subject)? {
            Some(a) if !a.disabled => a,
            _ => {
                self.pages.delete(&hash)?;
                return Ok(None);
            }
        };
        if ps.expires_at - now < self.sliding_ttl / 2 {
            self.pages
                .touch(&hash, (now + self.sliding_ttl).min(ps.absolute_expires_at))?;
        }
        Ok(Some(Principal {
            subject: acct.id,
            scopes: acct.scopes,
            token_id: String::new(),
            expires_at: ps.absolute_expires_at.div_euclid(NS),
        }))
    }

    fn close(&self, value: &str) -> Result<(), String> {
        self.pages.delete(&self.hash_page(value))
    }
}
