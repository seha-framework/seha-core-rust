//! Argon2id in the PHC string format the other cores use.

use argon2::{Algorithm, Argon2, Params as AParams, Version};

use super::codec::{raw_std_decode, raw_std_encode};
use crate::i18n::{t, tf};

const SALT_LEN: usize = 16;
const KEY_LEN: usize = 32;
const MAX_MEMORY_KIB: u32 = 1 << 21;
const MAX_ITERATIONS: u32 = 16;
const MAX_PARALLEL: u32 = 16;

#[derive(Debug, Clone, Copy)]
pub struct Params {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub min_length: usize,
    pub max_length: usize,
}

pub struct Hasher {
    p: Params,
    dummy: String,
}

struct Decoded {
    m: u32,
    t: u32,
    p: u32,
    salt: Vec<u8>,
    key: Vec<u8>,
}

fn derive(pw: &[u8], salt: &[u8], m: u32, t: u32, p: u32, len: usize) -> Option<Vec<u8>> {
    let params = AParams::new(m.max(8 * p), t, p, Some(len)).ok()?;
    let mut out = vec![0u8; len];
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pw, salt, &mut out)
        .ok()?;
    Some(out)
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn parse(enc: &str) -> Option<Decoded> {
    let parts: Vec<&str> = enc.split('$').collect();
    if parts.len() != 6 || !parts[0].is_empty() || parts[1] != "argon2id" || parts[2] != "v=19" {
        return None;
    }
    let (mut m, mut t, mut p) = (0, 0, 0);
    for kv in parts[3].split(',') {
        let (k, v) = kv.split_once('=')?;
        if v.is_empty() || !v.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let n: u32 = v.parse().ok()?;
        match k {
            "m" => m = n,
            "t" => t = n,
            "p" if n <= 255 => p = n,
            _ => return None,
        }
    }
    if !(8..=MAX_MEMORY_KIB).contains(&m)
        || !(1..=MAX_ITERATIONS).contains(&t)
        || !(1..=MAX_PARALLEL).contains(&p)
    {
        return None;
    }
    let salt = raw_std_decode(parts[4]).filter(|s| (8..=64).contains(&s.len()))?;
    let key = raw_std_decode(parts[5]).filter(|k| (16..=64).contains(&k.len()))?;
    Some(Decoded { m, t, p, salt, key })
}

impl Hasher {
    pub fn new(p: Params) -> Result<Hasher, String> {
        if p.memory_kib == 0 || p.iterations == 0 || p.parallelism == 0 {
            return Err("incomplete Argon2id parameters".into());
        }
        let mut h = Hasher {
            p,
            dummy: String::new(),
        };
        h.dummy = h.hash_raw(&[0u8; 24])?;
        Ok(h)
    }

    /// Ok when the password fits the length policy.
    pub fn check_policy(&self, pw: &str) -> Result<(), String> {
        let n = pw.chars().count();
        if n < self.p.min_length || n > self.p.max_length {
            return Err(tf(
                "%w: %d to %d characters",
                &[
                    &t("password outside the policy"),
                    &self.p.min_length,
                    &self.p.max_length,
                ],
            ));
        }
        Ok(())
    }

    pub fn hash(&self, pw: &str) -> Result<String, String> {
        self.check_policy(pw)?;
        self.hash_raw(pw.as_bytes())
    }

    fn hash_raw(&self, pw: &[u8]) -> Result<String, String> {
        let mut salt = [0u8; SALT_LEN];
        crate::gateway::support::random(&mut salt);
        let p = &self.p;
        let key = derive(
            pw,
            &salt,
            p.memory_kib,
            p.iterations,
            p.parallelism,
            KEY_LEN,
        )
        .ok_or("invalid Argon2id parameters")?;
        Ok(format!(
            "$argon2id$v=19$m={},t={},p={}${}${}",
            p.memory_kib,
            p.iterations,
            p.parallelism,
            raw_std_encode(&salt),
            raw_std_encode(&key)
        ))
    }

    /// (matches, needs rehash). Unknown or malformed hashes cost the same
    /// time as a real check.
    pub fn verify(&self, enc: &str, pw: &str) -> (bool, bool) {
        if pw.chars().count() > self.p.max_length {
            self.dummy(pw);
            return (false, false);
        }
        let Some(d) = parse(enc) else {
            self.dummy(pw);
            return (false, false);
        };
        let ok = derive(pw.as_bytes(), &d.salt, d.m, d.t, d.p, d.key.len())
            .is_some_and(|got| ct_eq(&got, &d.key));
        if !ok {
            return (false, false);
        }
        let p = &self.p;
        let rehash = d.m < p.memory_kib
            || d.t < p.iterations
            || d.p != p.parallelism
            || d.key.len() != KEY_LEN;
        (true, rehash)
    }

    /// Spends the time of one verification.
    pub fn dummy(&self, pw: &str) {
        let max = 4 * self.p.max_length;
        let cut = pw.len().min(max);
        if let Some(d) = parse(&self.dummy) {
            let _ = derive(&pw.as_bytes()[..cut], &d.salt, d.m, d.t, d.p, d.key.len());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hash_and_verify() {
        let h = Hasher::new(Params {
            memory_kib: 64,
            iterations: 1,
            parallelism: 1,
            min_length: 4,
            max_length: 16,
        })
        .unwrap();
        let enc = h.hash("correct horse").unwrap();
        assert!(enc.starts_with("$argon2id$v=19$m=64,t=1,p=1$"));
        assert_eq!(h.verify(&enc, "correct horse"), (true, false));
        assert_eq!(h.verify(&enc, "wrong"), (false, false));
        assert!(h.hash("abc").is_err());
        // Written by libsodium (PHP core): m=64 KiB, t=1, p=1.
        let other = "$argon2id$v=19$m=64,t=1,p=1$c2FsdHNhbHRzYWx0c2FsdA$Wb9DOLKUgwlL5fjad9tfCPU0SBAo0PEY/evJRhwtUR0";
        assert_eq!(h.verify(other, "password"), (true, false));
        assert_eq!(
            h.verify("$argon2i$v=19$m=64,t=1,p=1$c2FsdA$c2FsdA", "x"),
            (false, false)
        );
    }
}
