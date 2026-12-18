//! Project secrets encrypted at rest in config/vault.sealed
//! (XChaCha20-Poly1305, 256-bit key), in the format the other cores read. The
//! key comes from SEHA_VAULT_KEY or, in the local environment only, from
//! var/vault.key.
//!
//! The process environment is not modified: `var` reads the environment, then
//! the secrets loaded by `apply`, and `secrets` hands them to child processes.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, RwLock};

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use regex::Regex;

use crate::auth::codec::{raw_std_decode, std_decode, std_encode, url_decode, url_encode};
use crate::value::Value;

pub const KEY_ENV: &str = "SEHA_VAULT_KEY";
pub const FILE: &str = "config/vault.sealed";
pub const LOCAL_KEY_FILE: &str = "var/vault.key";
const HEADER: &str = "SEHA-VAULT v1\n";

static NAME: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[A-Z][A-Z0-9_]{0,63}$").unwrap());
static LOADED: RwLock<BTreeMap<String, String>> = RwLock::new(BTreeMap::new());

/// A 256-bit vault key; Debug hides it.
#[derive(Clone, PartialEq, Eq)]
pub struct Key([u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("[secret]")
    }
}

impl Key {
    pub fn new() -> Key {
        let mut k = [0u8; 32];
        crate::gateway::support::random(&mut k);
        Key(k)
    }

    /// The form expected by SEHA_VAULT_KEY.
    pub fn encode(&self) -> String {
        url_encode(&self.0)
    }

    /// Decodes a base64 key (standard or URL alphabet, padded or not).
    pub fn parse(s: &str) -> Result<Key, String> {
        let s = s.trim();
        let tries = [
            url_decode(s),
            url_decode(s.trim_end_matches('=')),
            raw_std_decode(s.trim_end_matches('=')),
            std_decode(s),
        ];
        for b in tries.into_iter().flatten() {
            if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
                return Ok(Key(k));
            }
        }
        Err("vault: key must be 32 bytes in base64".into())
    }
}

impl Default for Key {
    fn default() -> Key {
        Key::new()
    }
}

/// Where a key was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Env,
    File,
}

pub fn valid_name(n: &str) -> bool {
    NAME.is_match(n)
}

pub fn no_key() -> String {
    format!("vault: no key (set {KEY_ENV})")
}

pub fn no_vault() -> String {
    "vault: no config/vault.sealed".to_string()
}

/// Finds the key. The key file is only honoured when local is true, and only
/// if no other user can read it.
pub fn find_key(root: &Path, local: bool) -> Result<(Key, Source), String> {
    if let Ok(v) = std::env::var(KEY_ENV) {
        if !v.is_empty() {
            return Key::parse(&v).map(|k| (k, Source::Env));
        }
    }
    if !local {
        return Err(no_key());
    }
    let p = root.join(LOCAL_KEY_FILE);
    let m = match std::fs::symlink_metadata(&p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(no_key()),
        Err(e) => return Err(e.to_string()),
        Ok(m) => m,
    };
    use std::os::unix::fs::PermissionsExt;
    if !m.is_file() || m.permissions().mode() & 0o077 != 0 {
        return Err(format!(
            "vault: {LOCAL_KEY_FILE} must be a regular file with mode 0400 or 0600"
        ));
    }
    let raw = std::fs::read_to_string(&p).map_err(|e| e.to_string())?;
    Key::parse(&raw).map(|k| (k, Source::File))
}

/// Stores k in var/vault.key with mode 0400.
pub fn write_key_file(root: &Path, k: &Key) -> Result<(), String> {
    let p = root.join(LOCAL_KEY_FILE);
    let dir = p.parent().unwrap_or(root);
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).ok();
    write_atomic(&p, format!("{}\n", k.encode()).as_bytes(), 0o400)
}

pub fn exists(root: &Path) -> bool {
    std::fs::symlink_metadata(root.join(FILE)).is_ok()
}

/// Decrypts the sealed file.
pub fn open(root: &Path, k: &Key) -> Result<BTreeMap<String, String>, String> {
    let raw = match std::fs::read(root.join(FILE)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(no_vault()),
        Err(e) => return Err(e.to_string()),
        Ok(r) => r,
    };
    decrypt(&raw, k)
}

fn decrypt(raw: &[u8], k: &Key) -> Result<BTreeMap<String, String>, String> {
    let unknown = || "vault: unknown file format".to_string();
    let body = raw.strip_prefix(HEADER.as_bytes()).ok_or_else(unknown)?;
    let body = std::str::from_utf8(body).map_err(|_| unknown())?.trim();
    let blob = std_decode(body).ok_or_else(unknown)?;
    let bad = || "vault: wrong key or altered file".to_string();
    if blob.len() < 24 + 16 {
        return Err(bad());
    }
    let aead = XChaCha20Poly1305::new((&k.0).into());
    let plain = aead
        .decrypt(
            XNonce::from_slice(&blob[..24]),
            Payload {
                msg: &blob[24..],
                aad: HEADER.as_bytes(),
            },
        )
        .map_err(|_| bad())?;
    let corrupt = || "vault: corrupt content".to_string();
    let v = crate::json::decode(&plain).map_err(|_| corrupt())?;
    let mut out = BTreeMap::new();
    for (n, v) in v.as_object().ok_or_else(corrupt)? {
        if !valid_name(n) {
            return Err(format!("vault: invalid name {}", crate::json::quote(n)));
        }
        out.insert(n.clone(), v.as_str().ok_or_else(corrupt)?.to_string());
    }
    Ok(out)
}

/// Encrypts m and replaces the sealed file atomically.
pub fn seal(root: &Path, k: &Key, m: &BTreeMap<String, String>) -> Result<(), String> {
    for n in m.keys() {
        if !valid_name(n) {
            return Err(format!(
                "vault: invalid name {} (A-Z, 0-9, _)",
                crate::json::quote(n)
            ));
        }
    }
    let plain = crate::json::compact(&Value::Object(
        m.iter()
            .map(|(n, v)| (n.clone(), Value::Str(v.clone())))
            .collect(),
    ));
    let mut nonce = [0u8; 24];
    crate::gateway::support::random(&mut nonce);
    let aead = XChaCha20Poly1305::new((&k.0).into());
    let sealed = aead
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain.as_bytes(),
                aad: HEADER.as_bytes(),
            },
        )
        .map_err(|_| "vault: encryption failed".to_string())?;
    let mut blob = nonce.to_vec();
    blob.extend(sealed);
    let p = root.join(FILE);
    std::fs::create_dir_all(p.parent().unwrap_or(root)).map_err(|e| e.to_string())?;
    write_atomic(
        &p,
        format!("{HEADER}{}\n", std_encode(&blob)).as_bytes(),
        0o400,
    )
}

/// Loads the vault entries for `var` and `secrets`, without overriding a
/// variable that is already set. A project without a sealed file is left
/// alone; a sealed file without a usable key is an error. Returns the names
/// taken from the vault.
pub fn apply(root: &Path, local: bool) -> Result<Vec<String>, String> {
    if !exists(root) {
        return Ok(Vec::new());
    }
    let (k, _) = find_key(root, local)?;
    let m = open(root, &k)?;
    let mut loaded = LOADED.write().unwrap_or_else(|e| e.into_inner());
    let mut set = Vec::new();
    for (n, v) in m {
        if std::env::var_os(&n).is_some() {
            continue;
        }
        set.push(n.clone());
        loaded.insert(n, v);
    }
    Ok(set)
}

/// An environment variable, or the vault secret of that name.
pub fn var(name: &str) -> Option<String> {
    match std::env::var(name) {
        Ok(v) => Some(v),
        Err(_) => LOADED
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
            .cloned(),
    }
}

/// The secrets loaded by `apply`, to pass to a child process.
pub fn secrets() -> BTreeMap<String, String> {
    LOADED.read().unwrap_or_else(|e| e.into_inner()).clone()
}

fn write_atomic(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut suffix = [0u8; 8];
    crate::gateway::support::random(&mut suffix);
    let tmp: PathBuf = dir.join(format!(".vault-{}", crate::auth::codec::hex(&suffix)));
    let r = (|| {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(data)?;
        f.set_permissions(std::fs::Permissions::from_mode(mode))?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, path)
    })();
    if r.is_err() {
        std::fs::remove_file(&tmp).ok();
    }
    r.map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_and_wrong_key() {
        let root = std::env::temp_dir().join(format!("seha-vault-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let k = Key::new();
        let m = BTreeMap::from([("API_TOKEN".to_string(), "s3<cr>et".to_string())]);
        seal(&root, &k, &m).unwrap();
        assert_eq!(open(&root, &k).unwrap(), m);
        assert!(open(&root, &Key::new()).unwrap_err().contains("wrong key"));
        assert_eq!(Key::parse(&k.encode()).unwrap(), k);
        assert!(seal(&root, &k, &BTreeMap::from([("bad".into(), "x".into())])).is_err());
        assert_eq!(format!("{k:?}"), "[secret]");
        std::fs::remove_dir_all(&root).ok();
    }
}
