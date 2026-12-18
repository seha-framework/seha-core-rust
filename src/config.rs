//! Project configuration: config/base.toml merged with config/env/<env>.toml.
//! Unknown keys, wrong types and unsafe values refuse the start.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::path::Path;

use crate::i18n::{t, tf};
use crate::toml;
use crate::value::Value;

pub const MIN_ARGON_MEMORY_KIB: i64 = 65536;
pub const MIN_ARGON_ITERATIONS: i64 = 3;
pub const ENVS: [&str; 3] = ["local", "test", "prod"];

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Str,
    Int,
    Bool,
    List,
    Dur,
    Size,
    Rate,
}

fn shape(section: &str, key: &str) -> Option<Option<Kind>> {
    use Kind::*;
    let keys: &[(&str, Kind)] = match section {
        "server" => &[
            ("host", Str),
            ("port", Int),
            ("body_limit", Size),
            ("json_max_depth", Int),
            ("read_timeout", Dur),
            ("write_timeout", Dur),
            ("debug", Bool),
        ],
        "cors" => &[("origins", List)],
        "security" => &[
            ("trusted_proxies", List),
            ("hsts", Bool),
            ("hsts_preload", Bool),
        ],
        "tokens" => &[
            ("format", Str),
            ("issuer", Str),
            ("audience", Str),
            ("key_dir", Str),
            ("access_ttl", Dur),
            ("refresh_ttl_sliding", Dur),
            ("refresh_ttl_absolute", Dur),
            ("clock_skew", Dur),
        ],
        "password" => &[
            ("algorithm", Str),
            ("memory_kib", Int),
            ("iterations", Int),
            ("parallelism", Int),
            ("min_length", Int),
            ("max_length", Int),
        ],
        "rate" => &[
            ("global", Rate),
            ("auth", Rate),
            ("auth_account", Rate),
            ("authenticated", Rate),
        ],
        "database" => &[
            ("driver", Str),
            ("url", Str),
            ("url_env", Str),
            ("read_urls_env", Str),
            ("statement_timeout", Dur),
            ("pool_min", Int),
            ("pool_max", Int),
            ("pool_idle", Dur),
            ("pool_lifetime", Dur),
        ],
        "log" => &[("format", Str), ("level", Str)],
        _ => return None,
    };
    Some(keys.iter().find(|(k, _)| *k == key).map(|(_, t)| *t))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

/// A quota "N/unit/scope", e.g. "30/min/user".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rate {
    pub count: u32,
    pub period_s: u32,
    pub scope: Scope,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Ip,
    User,
    Account,
}

impl Scope {
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Ip => "ip",
            Scope::User => "user",
            Scope::Account => "account",
        }
    }
}

impl Rate {
    pub fn parse(s: &str) -> Result<Rate, String> {
        let p: Vec<&str> = s.split('/').collect();
        if p.len() != 3 {
            return Err(tf("quota \"%s\": N/unit/scope expected", &[&s]));
        }
        let n_ok = !p[0].is_empty()
            && p[0].len() <= 7
            && p[0].bytes().all(|b| b.is_ascii_digit())
            && !p[0].starts_with('0');
        let count = p[0].parse::<u32>().ok().filter(|n| n_ok && *n <= 1_000_000);
        let Some(count) = count else {
            return Err(tf("quota \"%s\": invalid number", &[&s]));
        };
        let period_s = match p[1] {
            "s" => 1,
            "min" => 60,
            "h" => 3600,
            "d" => 86400,
            _ => return Err(tf("quota \"%s\": unit among s, min, h, d", &[&s])),
        };
        let scope = match p[2] {
            "ip" => Scope::Ip,
            "user" => Scope::User,
            "account" => Scope::Account,
            _ => return Err(tf("quota \"%s\": scope among ip, user, account", &[&s])),
        };
        Ok(Rate {
            count,
            period_s,
            scope,
        })
    }
}

impl fmt::Display for Rate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let unit = match self.period_s {
            1 => "s",
            60 => "min",
            3600 => "h",
            _ => "d",
        };
        write!(f, "{}/{}/{}", self.count, unit, self.scope.as_str())
    }
}

/// Parses a Go-style duration (and "Nd" for days) into seconds.
pub fn duration(s: &str) -> Result<f64, String> {
    let bad = || tf("invalid duration \"%s\"", &[&s]);
    if let Some(d) = s.strip_suffix('d') {
        if !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()) {
            let n: u64 = d.parse().map_err(|_| bad())?;
            if n > 3650 {
                return Err(bad());
            }
            return Ok(n as f64 * 86400.0);
        }
    }
    if s == "0" {
        return Ok(0.0);
    }
    let b = s.as_bytes();
    let mut i = 0;
    let mut total = 0.0;
    if b.is_empty() {
        return Err(bad());
    }
    while i < b.len() {
        let start = i;
        while i < b.len() && (b[i].is_ascii_digit() || b[i] == b'.') {
            i += 1;
        }
        let num = &s[start..i];
        if num.is_empty() || num == "." || num.matches('.').count() > 1 {
            return Err(bad());
        }
        let v: f64 = num.parse().map_err(|_| bad())?;
        let rest = &s[i..];
        let (unit, mult) = [
            ("ns", 1e-9),
            ("us", 1e-6),
            ("µs", 1e-6),
            ("ms", 1e-3),
            ("s", 1.0),
            ("m", 60.0),
            ("h", 3600.0),
        ]
        .into_iter()
        .find(|(u, _)| rest.starts_with(u) && !(*u == "m" && rest.starts_with("ms")))
        .ok_or_else(bad)?;
        i += unit.len();
        total += v * mult;
    }
    Ok(total)
}

pub fn size(s: &str) -> Result<u64, String> {
    let bad = || tf("invalid size \"%s\" (1 B to 64 MiB)", &[&s]);
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let (num, unit) = s.split_at(digits);
    let mult: u64 = match unit {
        "" | "B" => 1,
        "KiB" => 1 << 10,
        "MiB" => 1 << 20,
        _ => return Err(bad()),
    };
    let n: u64 = num.parse().map_err(|_| bad())?;
    if n == 0 || n > (64 << 20) / mult {
        return Err(bad());
    }
    Ok(n * mult)
}

/// An address range "address/bits".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub bits: u8,
}

impl Cidr {
    pub fn parse(p: &str) -> Option<Cidr> {
        let (a, b) = p.split_once('/')?;
        if b.is_empty() || !b.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        let addr: IpAddr = a.parse().ok()?;
        let bits: u8 = b.parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        (bits <= max).then_some(Cidr { addr, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        fn prefix(a: &[u8], b: &[u8], bits: u8) -> bool {
            let full = (bits / 8) as usize;
            if a[..full] != b[..full] {
                return false;
            }
            let rem = bits % 8;
            rem == 0 || (a[full] ^ b[full]) >> (8 - rem) == 0
        }
        match (self.addr, ip) {
            (IpAddr::V4(n), IpAddr::V4(i)) => prefix(&n.octets(), &i.octets(), self.bits),
            (IpAddr::V6(n), IpAddr::V6(i)) => prefix(&n.octets(), &i.octets(), self.bits),
            (IpAddr::V6(n), IpAddr::V4(i)) => {
                prefix(&n.octets(), &i.to_ipv6_mapped().octets(), self.bits)
            }
            _ => false,
        }
    }
}

/// Checks one CORS origin; returns the reason it is refused.
pub fn check_origin(o: &str, env: &str) -> Option<String> {
    if o.contains(['*', '?', '[', ']']) && !o.contains("://[") || o.contains(['*', '?']) {
        return Some(tf("\"%s\": wildcard forbidden", &[&o]));
    }
    let shape = || tf("\"%s\": origin expected as scheme://host[:port]", &[&o]);
    let Some((scheme, rest)) = o.split_once("://") else {
        return Some(shape());
    };
    let netloc = rest.strip_suffix('/').unwrap_or(rest);
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+-.".contains(&b))
        || netloc.is_empty()
        || netloc.contains(['/', '@', '#'])
    {
        return Some(shape());
    }
    let (host, port) = if let Some(v6) = netloc.strip_prefix('[') {
        let Some((h, p)) = v6.split_once(']') else {
            return Some(shape());
        };
        let port = match p.strip_prefix(':') {
            Some(port) => Some(port),
            None if p.is_empty() => None,
            None => return Some(shape()),
        };
        if h.parse::<std::net::Ipv6Addr>().is_err() {
            return Some(shape());
        }
        (h, port)
    } else {
        match netloc.rsplit_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (netloc, None),
        }
    };
    let bad_port = |p: &str| {
        p.is_empty()
            || !p.bytes().all(|b| b.is_ascii_digit())
            || p.parse::<u32>().map_or(true, |n| n > 65535)
    };
    if host.is_empty() || port.is_some_and(bad_port) {
        return Some(shape());
    }
    let scheme_l = scheme.to_ascii_lowercase();
    if scheme_l == "http" && env == "prod" {
        return Some(tf("\"%s\": http forbidden in prod", &[&o]));
    }
    if scheme_l != "http" && scheme_l != "https" {
        return Some(tf("\"%s\": http or https scheme expected", &[&o]));
    }
    if scheme != scheme_l {
        return Some(tf("\"%s\": non-canonical form", &[&o]));
    }
    None
}

/// A configuration value after conversion.
#[derive(Debug, Clone, PartialEq)]
pub enum Setting {
    Str(String),
    Int(i64),
    Bool(bool),
    List(Vec<String>),
    Dur(f64),
    Size(u64),
    Rate(Rate),
}

#[derive(Debug, Clone)]
pub struct Config {
    pub env: String,
    values: BTreeMap<String, BTreeMap<String, Setting>>,
    pub origins: Vec<String>,
    pub proxies: Vec<Cidr>,
}

fn merge(dst: &mut BTreeMap<String, Value>, src: BTreeMap<String, Value>) {
    for (k, v) in src {
        match (dst.get_mut(&k), v) {
            (Some(Value::Object(d)), Value::Object(s)) => merge(d, s),
            (_, v) => {
                dst.insert(k, v);
            }
        }
    }
}

fn convert(kind: Kind, v: &Value) -> Result<Setting, String> {
    Ok(match (kind, v) {
        (Kind::Str, Value::Str(s)) => Setting::Str(s.clone()),
        (Kind::Str, _) => return Err(t("string expected")),
        (Kind::Int, Value::Int(n)) => Setting::Int(*n),
        (Kind::Int, _) => return Err(t("integer expected")),
        (Kind::Bool, Value::Bool(b)) => Setting::Bool(*b),
        (Kind::Bool, _) => return Err(t("boolean expected")),
        (Kind::List, Value::Array(a)) if a.iter().all(|x| x.as_str().is_some()) => Setting::List(
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect(),
        ),
        (Kind::List, _) => return Err(t("list of strings expected")),
        (Kind::Dur, Value::Str(s)) => Setting::Dur(duration(s)?),
        (Kind::Size, Value::Str(s)) => Setting::Size(size(s)?),
        (Kind::Rate, Value::Str(s)) => Setting::Rate(Rate::parse(s)?),
        (Kind::Dur, _) => return Err(t("duration expected")),
        (Kind::Size, _) => return Err(t("size expected")),
        (Kind::Rate, _) => return Err(t("rate expected")),
    })
}

impl Config {
    pub fn load(root: &Path, env: &str) -> Result<Config, Error> {
        if !ENVS.contains(&env) {
            return Err(Error(if env.is_empty() {
                t("SEHA_ENV is not set (local, test or prod): start refused")
            } else {
                tf("SEHA_ENV=\"%s\" is unknown (local, test or prod)", &[&env])
            }));
        }
        let read = |p: &Path| toml::load(p).map_err(|e| Error(e.0));
        let Value::Object(mut merged) = read(&root.join("config/base.toml"))? else {
            unreachable!("TOML documents are tables")
        };
        let over = root.join("config/env").join(format!("{env}.toml"));
        if over.is_file() {
            if let Value::Object(o) = read(&over)? {
                merge(&mut merged, o);
            }
        }
        let mut errs = Vec::new();
        let mut values: BTreeMap<String, BTreeMap<String, Setting>> = BTreeMap::new();
        for (section, table) in &merged {
            if shape(section, "").is_none() {
                errs.push(tf("unknown key: %s", &[section]));
                continue;
            }
            let Value::Object(table) = table else {
                errs.push(tf("%s: table expected", &[section]));
                continue;
            };
            for (k, v) in table {
                match shape(section, k).flatten() {
                    None => errs.push(tf("unknown key: %s.%s", &[section, k])),
                    Some(kind) => match convert(kind, v) {
                        Ok(s) => {
                            values
                                .entry(section.clone())
                                .or_default()
                                .insert(k.clone(), s);
                        }
                        Err(e) => errs.push(format!("{section}.{k}: {e}")),
                    },
                }
            }
        }
        if !errs.is_empty() {
            return Err(Error(t("configuration: ") + &errs.join("; ")));
        }
        let mut c = Config {
            env: env.to_string(),
            values,
            origins: Vec::new(),
            proxies: Vec::new(),
        };
        c.origins = c
            .list("cors", "origins")
            .iter()
            .map(|o| o.trim_end_matches('/').to_string())
            .collect();
        c.proxies = c
            .list("security", "trusted_proxies")
            .iter()
            .filter_map(|p| Cidr::parse(p))
            .collect();
        c.validate()?;
        Ok(c)
    }

    pub fn get(&self, section: &str, key: &str) -> Option<&Setting> {
        self.values.get(section).and_then(|s| s.get(key))
    }

    pub fn str(&self, section: &str, key: &str) -> &str {
        match self.get(section, key) {
            Some(Setting::Str(s)) => s,
            _ => "",
        }
    }

    pub fn int(&self, section: &str, key: &str) -> i64 {
        match self.get(section, key) {
            Some(Setting::Int(n)) => *n,
            _ => 0,
        }
    }

    pub fn bool(&self, section: &str, key: &str) -> bool {
        matches!(self.get(section, key), Some(Setting::Bool(true)))
    }

    pub fn list(&self, section: &str, key: &str) -> &[String] {
        match self.get(section, key) {
            Some(Setting::List(l)) => l,
            _ => &[],
        }
    }

    /// Seconds; 0 when absent.
    pub fn dur(&self, section: &str, key: &str) -> f64 {
        match self.get(section, key) {
            Some(Setting::Dur(d)) => *d,
            _ => 0.0,
        }
    }

    pub fn size(&self, section: &str, key: &str) -> Option<u64> {
        match self.get(section, key) {
            Some(Setting::Size(n)) => Some(*n),
            _ => None,
        }
    }

    pub fn rate(&self, section: &str, key: &str) -> Option<Rate> {
        match self.get(section, key) {
            Some(Setting::Rate(r)) => Some(*r),
            _ => None,
        }
    }

    fn validate(&self) -> Result<(), Error> {
        let mut e: Vec<String> = Vec::new();
        if self.str("server", "host").parse::<IpAddr>().is_err() {
            e.push(t("server.host: IP address expected"));
        }
        let port = self.int("server", "port");
        if !(1..=65535).contains(&port) {
            e.push(tf("server.port %d out of range", &[&port]));
        }
        if self.size("server", "body_limit").is_none() {
            e.push(t("server.body_limit is required"));
        }
        if !(1..=64).contains(&self.int("server", "json_max_depth")) {
            e.push(t("server.json_max_depth: 1 to 64"));
        }
        if self.dur("server", "read_timeout") == 0.0 || self.dur("server", "write_timeout") == 0.0 {
            e.push(t(
                "server.read_timeout and server.write_timeout are required",
            ));
        }
        for o in self.list("cors", "origins") {
            if let Some(err) = check_origin(o, &self.env) {
                e.push(t("cors.origins: ") + &err);
            }
        }
        for p in self.list("security", "trusted_proxies") {
            if Cidr::parse(p).is_none() {
                e.push(tf("security.trusted_proxies \"%s\": CIDR expected", &[p]));
            }
        }
        if self.str("tokens", "format") != "paseto.v4.public" {
            e.push(t("tokens.format: only paseto.v4.public is supported"));
        }
        let ttl = self.dur("tokens", "access_ttl");
        if !(ttl > 0.0 && ttl <= 3600.0) {
            e.push(t("tokens.access_ttl: between 1 s and 1 h"));
        }
        for k in ["issuer", "audience"] {
            let s = self.str("tokens", k);
            if s.is_empty() || s.len() > 255 {
                e.push(tf("tokens.%s is required (255 characters max)", &[&k]));
            }
        }
        if self.str("tokens", "key_dir").is_empty() {
            e.push(t("tokens.key_dir is required"));
        }
        let sl = self.dur("tokens", "refresh_ttl_sliding");
        if sl <= 0.0 || self.dur("tokens", "refresh_ttl_absolute") < sl {
            e.push(t(
                "tokens.refresh_ttl_sliding is required and <= refresh_ttl_absolute",
            ));
        }
        if self.str("password", "algorithm") != "argon2id" {
            e.push(t("password.algorithm: only argon2id is accepted"));
        }
        if self.env != "test"
            && (self.int("password", "memory_kib") < MIN_ARGON_MEMORY_KIB
                || self.int("password", "iterations") < MIN_ARGON_ITERATIONS)
        {
            e.push(tf(
                "password: Argon2id below the minimum (m >= %d KiB, t >= %d) outside the test environment",
                &[&MIN_ARGON_MEMORY_KIB, &MIN_ARGON_ITERATIONS],
            ));
        }
        if !(1..=255).contains(&self.int("password", "parallelism")) {
            e.push(t("password.parallelism: 1 to 255"));
        }
        let (mn, mx) = (
            self.int("password", "min_length"),
            self.int("password", "max_length"),
        );
        if mn < 12 || mx > 128 || mn > mx {
            e.push(t("password: lengths between 12 and 128"));
        }
        if self.rate("rate", "global").is_none() || self.rate("rate", "auth").is_none() {
            e.push(t("rate.global and rate.auth are required"));
        }
        if self.get("database", "url").is_some() && self.env == "prod" {
            e.push(t("database.url is forbidden in prod: use database.url_env"));
        }
        let level = self.str("log", "level");
        if !["debug", "info", "warn", "error"].contains(&level) {
            e.push(t("log.level is unknown"));
        }
        if self.env == "prod" {
            if self.bool("server", "debug") {
                e.push(t("server.debug is forbidden in prod"));
            }
            if !self.bool("security", "hsts") {
                e.push(t("security.hsts is required in prod"));
            }
            if level == "debug" {
                e.push(t("log.level=debug is forbidden in prod"));
            }
        }
        if e.is_empty() {
            return Ok(());
        }
        Err(Error(tf(
            "configuration (%s): %s",
            &[&self.env, &e.join("; ")],
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn units() {
        assert_eq!(duration("1h30m").unwrap(), 5400.0);
        assert_eq!(duration("250ms").unwrap(), 0.25);
        assert_eq!(duration("14d").unwrap(), 14.0 * 86400.0);
        assert!(duration("5").is_err());
        assert!(duration("1x").is_err());
        assert!(duration("3651d").is_err());
        assert_eq!(size("1MiB").unwrap(), 1 << 20);
        assert_eq!(size("512").unwrap(), 512);
        assert!(size("0B").is_err());
        assert!(size("65MiB").is_err());
        assert_eq!(
            Rate::parse("30/min/user").unwrap().to_string(),
            "30/min/user"
        );
        for bad in ["0/s/ip", "1/w/ip", "1/s/all", "1/s", "01/s/ip"] {
            assert!(Rate::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn origins_and_proxies() {
        assert_eq!(check_origin("https://app.example.com", "prod"), None);
        assert_eq!(check_origin("http://localhost:5173", "local"), None);
        assert_eq!(check_origin("http://[::1]:8080", "local"), None);
        for bad in [
            "*",
            "https://*.x.fr",
            "https://a.fr/app",
            "http://a.fr",
            "ftp://a.fr",
            "HTTPS://a.fr",
            "https://u@a.fr",
            "a.fr",
        ] {
            assert!(check_origin(bad, "prod").is_some(), "{bad}");
        }
        let c = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(c.contains("10.2.3.4".parse().unwrap()));
        assert!(!c.contains("11.0.0.1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0").is_none());
        assert!(Cidr::parse("10.0.0.0/33").is_none());
    }
}
