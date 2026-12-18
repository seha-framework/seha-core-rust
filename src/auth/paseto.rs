//! PASETO v4.public: Ed25519 over the pre-authentication encoding.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use super::codec::{url_decode, url_encode};

const HEADER: &str = "v4.public.";
const SIG: usize = 64;

fn pae(pieces: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&((pieces.len() as u64) & !(1 << 63)).to_le_bytes());
    for p in pieces {
        out.extend_from_slice(&((p.len() as u64) & !(1 << 63)).to_le_bytes());
        out.extend_from_slice(p);
    }
    out
}

pub fn sign(sk: &SigningKey, message: &[u8], footer: &[u8], implicit: &[u8]) -> String {
    let sig = sk.sign(&pae(&[HEADER.as_bytes(), message, footer, implicit]));
    let mut body = message.to_vec();
    body.extend_from_slice(&sig.to_bytes());
    let mut tok = format!("{HEADER}{}", url_encode(&body));
    if !footer.is_empty() {
        tok.push('.');
        tok.push_str(&url_encode(footer));
    }
    tok
}

/// The footer before verification, bounded to max bytes; None for a token
/// without one. Err for a malformed token.
/// A token that is not well formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed;

pub fn footer(token: &str, max: usize) -> Result<Option<Vec<u8>>, Malformed> {
    let rest = token.strip_prefix(HEADER).ok_or(Malformed)?;
    let parts: Vec<&str> = rest.split('.').collect();
    match parts.len() {
        1 => Ok(None),
        2 => {
            if parts[1].len() > (max * 8).div_ceil(6) {
                return Err(Malformed);
            }
            match url_decode(parts[1]) {
                Some(f) if !f.is_empty() => Ok(Some(f)),
                _ => Err(Malformed),
            }
        }
        _ => Err(Malformed),
    }
}

/// The signed message, once the signature checks.
pub fn verify(pk: &VerifyingKey, token: &str, implicit: &[u8]) -> Option<Vec<u8>> {
    let rest = token.strip_prefix(HEADER)?;
    let parts: Vec<&str> = rest.split('.').collect();
    if parts.len() > 2 {
        return None;
    }
    let body = url_decode(parts[0]).filter(|b| b.len() >= SIG)?;
    let footer = match parts.get(1) {
        Some(f) => url_decode(f).filter(|f| !f.is_empty())?,
        None => Vec::new(),
    };
    let (msg, sig) = body.split_at(body.len() - SIG);
    let sig = Signature::from_slice(sig).ok()?;
    pk.verify(&pae(&[HEADER.as_bytes(), msg, &footer, implicit]), &sig)
        .ok()?;
    Some(msg.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::codec::unhex;

    const SECRET: &str = "b4cbfb43df4ce210727d953e4a713307fa19bb7d9f85041438d9e11b942a37741eb9dbbbbc047c03fd70604e0071f0987e16b28b757225c11f00415d0e20b1a2";
    const MSG: &str = r#"{"data":"this is a signed message","exp":"2022-01-01T00:00:00+00:00"}"#;
    const TOKEN: &str = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9bg_XBBzds8lTZShVlwwKSgeKpLT3yukTw6JUz3W4h_ExsQV-P0V54zemZDcAxFaSeef1QlXEFtkqxT1ciiQEDA";
    // v4.public test vector 4-S-2: footer, no implicit assertion.
    const FOOTER: &str = r#"{"kid":"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN"}"#;
    const TOKEN2: &str = "v4.public.eyJkYXRhIjoidGhpcyBpcyBhIHNpZ25lZCBtZXNzYWdlIiwiZXhwIjoiMjAyMi0wMS0wMVQwMDowMDowMCswMDowMCJ9v3Jt8mx_TdM2ceTGoqwrh4yDFn0XsHvvV_D0DtwQxVrJEBMl0F2caAdgnpKlt4p7xBnx1HcO-SPo8FPp214HDw.eyJraWQiOiJ6VmhNaVBCUDlmUmYyc25FY1Q3Z0ZUaW9lQTlDT2NOeTlEZmdMMVc2MGhhTiJ9";

    #[test]
    fn official_vectors() {
        let raw = unhex(SECRET).unwrap();
        let sk = SigningKey::from_bytes(&raw[..32].try_into().unwrap());
        assert_eq!(sk.verifying_key().to_bytes()[..], raw[32..]);
        assert_eq!(sign(&sk, MSG.as_bytes(), b"", b""), TOKEN);
        assert_eq!(sign(&sk, MSG.as_bytes(), FOOTER.as_bytes(), b""), TOKEN2);
        let pk = sk.verifying_key();
        assert_eq!(verify(&pk, TOKEN, b"").as_deref(), Some(MSG.as_bytes()));
        assert_eq!(footer(TOKEN2, 256), Ok(Some(FOOTER.as_bytes().to_vec())));
        assert_eq!(verify(&pk, TOKEN2, b"").as_deref(), Some(MSG.as_bytes()));
        assert_eq!(verify(&pk, TOKEN2, b"other"), None);
        let mut bad = TOKEN.to_string();
        bad.replace_range(20..21, "A");
        assert_eq!(verify(&pk, &bad, b""), None);
        assert_eq!(verify(&pk, &TOKEN.replace("v4", "v3"), b""), None);
        assert_eq!(footer(TOKEN2, 8), Err(Malformed));
    }
}
