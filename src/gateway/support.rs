//! Trace ids, dates, client address, logging and the rate limiter.

use std::collections::HashMap;
use std::io::Write;
use std::net::IpAddr;
use std::sync::{LazyLock, Mutex};

use regex::Regex;

use crate::config::Cidr;
use crate::json;
use crate::value::Value;

/// Fills buf from the system random source; there is no fallback.
pub fn random(buf: &mut [u8]) {
    if getrandom::fill(buf).is_err() {
        panic!("seha: random source unavailable");
    }
}

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// A ULID: 48 bits of milliseconds, then 80 random bits.
pub fn new_trace(now_ms: u64) -> String {
    let mut r = [0u8; 10];
    random(&mut r);
    let mut v = (u128::from(now_ms) & 0xffff_ffff_ffff) << 80;
    for (i, b) in r.iter().enumerate() {
        v |= u128::from(*b) << (72 - 8 * i);
    }
    let mut out = [0u8; 26];
    for c in out.iter_mut().rev() {
        *c = CROCKFORD[(v & 31) as usize];
        v >>= 5;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// IMF-fixdate, as in the Date header.
pub fn http_date(secs: i64) -> String {
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil(days);
    format!(
        "{}, {d:02} {} {y} {:02}:{:02}:{:02} GMT",
        DAYS[days.rem_euclid(7) as usize],
        MONTHS[m as usize - 1],
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// RFC 3339 in UTC with milliseconds.
pub fn rfc3339(ms: u64) -> String {
    let secs = (ms / 1000) as i64;
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = civil(days);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60,
        ms % 1000
    )
}

fn trusted(a: IpAddr, proxies: &[Cidr]) -> bool {
    proxies.iter().any(|p| p.contains(a))
}

/// The TCP peer is authoritative unless it is a trusted proxy; then
/// X-Forwarded-For is read from right to left up to the first untrusted
/// address.
pub fn client_ip(peer: IpAddr, forwarded: &[&str], proxies: &[Cidr]) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted(peer, proxies) {
        return peer;
    }
    let joined = forwarded.join(",");
    let mut last = peer;
    for hop in joined.split(',').rev() {
        let Ok(a) = hop.trim().parse::<IpAddr>() else {
            return last;
        };
        let a = a.to_canonical();
        if !trusted(a, proxies) {
            return a;
        }
        last = a;
    }
    last
}

static SECRET_KEY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)pass|secret|token|key|auth|cookie|session|card|iban|ssn|csrf")
        .expect("static regex")
});

/// JSON lines on standard output; values under secret-looking keys are
/// hidden.
pub struct Logger {
    level: u8,
    out: Mutex<Box<dyn Write + Send>>,
}

pub const DEBUG: u8 = 0;
pub const INFO: u8 = 1;
pub const WARN: u8 = 2;
pub const ERROR: u8 = 3;

impl Logger {
    pub fn new(level: &str, out: Box<dyn Write + Send>) -> Logger {
        let level = match level {
            "debug" => DEBUG,
            "warn" => WARN,
            "error" => ERROR,
            _ => INFO,
        };
        Logger {
            level,
            out: Mutex::new(out),
        }
    }

    pub fn log(&self, level: u8, msg: &str, attrs: &[(&str, Value)]) {
        if level < self.level {
            return;
        }
        let name = ["DEBUG", "INFO", "WARN", "ERROR"][level as usize];
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis() as u64);
        let mut line = format!(
            "{{\"time\":{},\"level\":\"{name}\",\"msg\":{}",
            json::quote(&rfc3339(now)),
            json::encode(&Value::from(msg))
        );
        for (k, v) in attrs {
            line.push(',');
            line.push_str(&json::encode(&Value::from(*k)));
            line.push(':');
            if SECRET_KEY.is_match(k) {
                line.push_str("\"[secret]\"");
            } else {
                line.push_str(&json::encode(v));
            }
        }
        line.push_str("}\n");
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        let _ = out.write_all(line.as_bytes());
        let _ = out.flush();
    }
}

/// The outcome of Limiter::allow; durations in nanoseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision {
    pub allowed: bool,
    pub remaining: u64,
    pub retry_after: u64,
    pub reset: u64,
}

/// GCRA limiter: one theoretical arrival time per key, bounded key count.
pub struct Limiter {
    tat: Mutex<HashMap<String, u64>>,
    max_keys: usize,
}

impl Limiter {
    pub fn new(max_keys: usize) -> Limiter {
        Limiter {
            tat: Mutex::new(HashMap::new()),
            max_keys,
        }
    }

    /// Consumes one unit of a count-per-period quota; times in nanoseconds.
    pub fn allow(&self, key: &str, count: u32, period: u64, now: u64) -> Decision {
        let interval = period / u64::from(count.max(1));
        let mut map = self.tat.lock().unwrap_or_else(|e| e.into_inner());
        let known = map.get(key).copied();
        if known.is_none() && map.len() >= self.max_keys {
            map.retain(|_, t| *t > now);
            if map.len() >= self.max_keys {
                return Decision {
                    allowed: false,
                    remaining: 0,
                    retry_after: 1_000_000_000,
                    reset: 0,
                };
            }
        }
        let tat = known.unwrap_or(0).max(now);
        let next = tat + interval;
        if next - now > period {
            return Decision {
                allowed: false,
                remaining: 0,
                retry_after: next - now - period,
                reset: tat - now,
            };
        }
        map.insert(key.to_string(), next);
        let used = next - now;
        Decision {
            allowed: true,
            remaining: (period - used) / interval.max(1),
            retry_after: 0,
            reset: used,
        }
    }

    /// Drops keys whose quota is fully replenished.
    pub fn sweep(&self, now: u64) {
        let mut map = self.tat.lock().unwrap_or_else(|e| e.into_inner());
        map.retain(|_, t| *t > now);
    }

    pub fn len(&self) -> usize {
        self.tat.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_traces() {
        assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(http_date(1_797_379_200), "Wed, 16 Dec 2026 00:00:00 GMT");
        assert_eq!(rfc3339(951_782_400_123), "2000-02-29T00:00:00.123Z");
        let t = new_trace(1);
        assert_eq!(t.len(), 26);
        assert!(t.starts_with("000000000"));
    }

    #[test]
    fn limiter() {
        let l = Limiter::new(2);
        let d = l.allow("a", 2, 1000, 10_000);
        assert_eq!((d.allowed, d.remaining, d.reset), (true, 1, 500));
        assert!(l.allow("a", 2, 1000, 10_000).allowed);
        let d = l.allow("a", 2, 1000, 10_000);
        assert_eq!((d.allowed, d.retry_after), (false, 500));
        assert!(l.allow("b", 2, 1000, 10_000).allowed);
        assert!(!l.allow("c", 2, 1000, 10_000).allowed);
        assert!(l.allow("c", 2, 1000, 20_000).allowed);
        l.sweep(30_000);
        assert!(l.is_empty());
    }

    #[test]
    fn client_address() {
        let proxies = vec![Cidr::parse("10.0.0.0/8").unwrap()];
        let peer: IpAddr = "10.0.0.1".parse().unwrap();
        assert_eq!(
            client_ip(peer, &["1.2.3.4, 10.0.0.2"], &proxies).to_string(),
            "1.2.3.4"
        );
        assert_eq!(
            client_ip("5.6.7.8".parse().unwrap(), &["1.2.3.4"], &proxies).to_string(),
            "5.6.7.8"
        );
        assert_eq!(client_ip(peer, &["x"], &proxies), peer);
    }
}
