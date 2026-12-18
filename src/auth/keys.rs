//! The key ring under tokens.key_dir: secret.key (32 hex bytes) and
//! signing/<kid>.pem (Ed25519, PKCS#8), the layout every core reads.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use ed25519_dalek::{SigningKey, VerifyingKey};
use hmac::{Hmac, Mac};
use regex::Regex;
use sha2::Sha256;

use super::codec::{hex, std_decode, std_encode, unhex};
use crate::i18n::{t, tf};

/// How long a replaced key still verifies tokens: 2 hours.
pub const RETAIN_SECS: i64 = 7200;

static KID: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$").expect("static regex"));

const PKCS8_V1: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];
const PKCS8_V2: [u8; 16] = [
    0x30, 0x51, 0x02, 0x01, 0x01, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
];

pub fn no_key() -> String {
    t("no signing key: run \"./lode keys:rotate\"")
}

pub struct Key {
    pub id: String,
    pub signing: SigningKey,
    pub public: VerifyingKey,
    /// Seconds since the epoch, from the kid.
    pub created: i64,
}

pub struct Ring {
    /// Oldest first.
    keys: Vec<Key>,
    by_id: BTreeMap<String, usize>,
    secret: Vec<u8>,
}

impl std::fmt::Debug for Ring {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ring").field("keys", &self.ids()).finish()
    }
}

impl Ring {
    pub fn active(&self) -> &Key {
        self.keys.last().expect("a ring has at least one key")
    }

    pub fn lookup(&self, kid: &str) -> Option<&Key> {
        self.by_id.get(kid).map(|i| &self.keys[*i])
    }

    /// HMAC-SHA256(secret, "seha/" + label).
    pub fn derive(&self, label: &str) -> Vec<u8> {
        let mut m = <Hmac<Sha256>>::new_from_slice(&self.secret).expect("any key length");
        m.update(format!("seha/{label}").as_bytes());
        m.finalize().into_bytes().to_vec()
    }

    pub fn ids(&self) -> Vec<String> {
        self.keys.iter().map(|k| k.id.clone()).collect()
    }
}

enum Check {
    Missing,
    Bad(String),
}

fn check_private(p: &Path, dir: bool) -> Result<(), Check> {
    let shown = p.display().to_string();
    let meta = std::fs::symlink_metadata(p).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            Check::Missing
        } else {
            Check::Bad(e.to_string())
        }
    })?;
    if meta.file_type().is_symlink() {
        return Err(Check::Bad(tf("%s: symbolic link refused", &[&shown])));
    }
    if meta.is_dir() != dir {
        return Err(Check::Bad(tf("%s: unexpected file type", &[&shown])));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let perm = meta.permissions().mode() & 0o777;
        if perm & 0o077 != 0 {
            let want = if dir { "700" } else { "600" };
            let msg = t("%s: permissions %o too open (expected %o)")
                .replacen("%s", &shown, 1)
                .replacen("%o", &format!("{perm:o}"), 1)
                .replacen("%o", want, 1);
            return Err(Check::Bad(msg));
        }
    }
    Ok(())
}

fn required(p: &Path, dir: bool) -> Result<(), String> {
    match check_private(p, dir) {
        Ok(()) => Ok(()),
        Err(Check::Missing) => Err(no_key()),
        Err(Check::Bad(e)) => Err(e),
    }
}

/// Reads and checks the ring.
pub fn load(dir: &Path) -> Result<Ring, String> {
    required(dir, true)?;
    required(&dir.join("signing"), true)?;
    let secret_path = dir.join("secret.key");
    required(&secret_path, false)?;
    let raw = std::fs::read_to_string(&secret_path).map_err(|e| e.to_string())?;
    let secret = unhex(raw.trim()).filter(|s| s.len() == 32).ok_or_else(|| {
        tf(
            "%s: 32 hexadecimal bytes expected",
            &[&secret_path.display()],
        )
    })?;
    let mut names: Vec<String> = std::fs::read_dir(dir.join("signing"))
        .map_err(|e| e.to_string())?
        .map(|e| e.map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    names.sort();
    let mut keys = Vec::new();
    for name in names {
        let kid = name
            .strip_suffix(".pem")
            .filter(|k| KID.is_match(k))
            .ok_or_else(|| tf("signing/%s: unexpected file name", &[&name]))?;
        keys.push(read_key(&dir.join("signing").join(&name), kid)?);
    }
    if keys.is_empty() {
        return Err(no_key());
    }
    keys.sort_by(|a, b| a.id.cmp(&b.id));
    let by_id = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (k.id.clone(), i))
        .collect();
    Ok(Ring {
        keys,
        by_id,
        secret,
    })
}

fn pem_body(raw: &str) -> Option<Vec<u8>> {
    let start = raw.find("-----BEGIN PRIVATE KEY-----\n")?;
    let rest = &raw[start + 28..];
    let end = rest.find("-----END PRIVATE KEY-----")?;
    let tail = &rest[end + 25..];
    if !tail.trim().is_empty() {
        return None;
    }
    let b64: String = rest[..end].split_whitespace().collect();
    std_decode(&b64)
}

fn read_key(p: &Path, kid: &str) -> Result<Key, String> {
    let shown = p.display().to_string();
    match check_private(p, false) {
        Ok(()) => {}
        Err(Check::Missing) => return Err(tf("%s: unexpected file type", &[&shown])),
        Err(Check::Bad(e)) => return Err(e),
    }
    let raw = std::fs::read_to_string(p).map_err(|e| e.to_string())?;
    let der = pem_body(&raw).ok_or_else(|| tf("%s: PKCS#8 PEM expected", &[&shown]))?;
    let seed: [u8; 32] = if der.len() == 48 && der[..16] == PKCS8_V1 {
        der[16..].try_into().expect("32 bytes")
    } else if der.len() == 83 && der[..16] == PKCS8_V2 && der[48..51] == [0x81, 0x21, 0x00] {
        der[16..48].try_into().expect("32 bytes")
    } else {
        return Err(tf("%s: Ed25519 key expected", &[&shown]));
    };
    let signing = SigningKey::from_bytes(&seed);
    let public = signing.verifying_key();
    if der.len() == 83 && der[51..] != public.to_bytes() {
        return Err(tf("%s: Ed25519 key expected", &[&shown]));
    }
    let created = parse_kid_time(kid).unwrap_or(0);
    Ok(Key {
        id: kid.to_string(),
        signing,
        public,
        created,
    })
}

fn parse_kid_time(kid: &str) -> Option<i64> {
    let s = format!(
        "{}-{}-{}T{}:{}:{}Z",
        kid.get(0..4)?,
        kid.get(4..6)?,
        kid.get(6..8)?,
        kid.get(9..11)?,
        kid.get(11..13)?,
        kid.get(13..15)?
    );
    super::codec::parse_rfc3339(&s).map(|ns| ns / 1_000_000_000)
}

fn kid_stamp(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (y, m, d) = crate::gateway::support::civil(days);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn write_private(p: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    o.open(p)?.write_all(data)
}

fn make_private_dir(p: &Path) -> std::io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        b.mode(0o700);
    }
    b.create(p)
}

/// Adds a signing key (and the secret on first use), then removes keys
/// whose successor is older than RETAIN_SECS. Returns the new kid and the
/// removed ones.
pub fn rotate(dir: &Path, now_secs: i64) -> Result<(String, Vec<String>), String> {
    let io = |e: std::io::Error| e.to_string();
    for d in [dir.to_path_buf(), dir.join("signing")] {
        make_private_dir(&d).map_err(io)?;
        required(&d, true)?;
    }
    let secret_path = dir.join("secret.key");
    if std::fs::symlink_metadata(&secret_path).is_err() {
        let mut s = [0u8; 32];
        crate::gateway::support::random(&mut s);
        write_private(&secret_path, format!("{}\n", hex(&s)).as_bytes()).map_err(io)?;
    }
    let mut stamp = now_secs;
    if let Ok(prev) = load(dir) {
        let last = prev.active().created;
        if stamp <= last {
            stamp = last + 1;
        }
    }
    let mut seed = [0u8; 32];
    crate::gateway::support::random(&mut seed);
    let mut der = PKCS8_V1.to_vec();
    der.extend_from_slice(&seed);
    let b64 = std_encode(&der);
    let mut pem = "-----BEGIN PRIVATE KEY-----\n".to_string();
    for line in b64.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END PRIVATE KEY-----\n");
    let mut suffix = [0u8; 4];
    crate::gateway::support::random(&mut suffix);
    let kid = format!("{}-{}", kid_stamp(stamp), hex(&suffix));
    write_private(
        &dir.join("signing").join(format!("{kid}.pem")),
        pem.as_bytes(),
    )
    .map_err(io)?;
    let ring = load(dir)?;
    let mut removed = Vec::new();
    for w in ring.keys.windows(2) {
        if now_secs - w[1].created > RETAIN_SECS {
            std::fs::remove_file(dir.join("signing").join(format!("{}.pem", w[0].id)))
                .map_err(io)?;
            removed.push(w[0].id.clone());
        }
    }
    Ok((kid, removed))
}
