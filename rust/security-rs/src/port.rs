//! The Rust port of `internal/security/`.
//!
//! Behaviour matches the Go original byte for byte: error strings, base64 alphabet
//! (standard, padded) and the nonce-prefixed AES-256-GCM layout.

#![forbid(unsafe_code)]

use aes_gcm::aead::{Aead, AeadCore, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};
use std::net::{IpAddr, Ipv6Addr};

const ERR_EMPTY_PLAIN_TEXT: &str = "plaintext cannot be empty";
const ERR_EMPTY_CIPHER_TEXT: &str = "ciphertext cannot be empty";
const ERR_DECRYPTION: &str = "decryption failed";
const SEALED_PREFIX: &str = "enc:v1:";
const NONCE_LEN: usize = 12;

fn env_key() -> String {
    std::env::var("ENCRYPTION_KEY").unwrap_or_default()
}

/// The AES-256 key: SHA-256 of `ENCRYPTION_KEY`, as `getEncryptionKey` does.
fn cipher(key: &str) -> Result<Aes256Gcm, String> {
    if key.is_empty() {
        return Err("ENCRYPTION_KEY is empty; keyStr must not be empty".to_string());
    }
    let digest = Sha256::digest(key.as_bytes());
    Aes256Gcm::new_from_slice(&digest).map_err(|e| e.to_string())
}

/// Port of `Encrypt` (`internal/security/crypt.go:34`).
pub fn encrypt(plain_text: String) -> Result<String, String> {
    encrypt_with(&env_key(), &plain_text)
}

fn encrypt_with(key: &str, plain_text: &str) -> Result<String, String> {
    if plain_text.is_empty() {
        return Err(ERR_EMPTY_PLAIN_TEXT.to_string());
    }
    let gcm = cipher(key)?;
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    let sealed = gcm
        .encrypt(&nonce, plain_text.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut out = nonce.to_vec();
    out.extend_from_slice(&sealed);
    Ok(STANDARD.encode(out))
}

/// Port of `Decrypt` (`internal/security/crypt.go:63`).
pub fn decrypt(cipher_text_str: String) -> Result<String, String> {
    decrypt_with(&env_key(), &cipher_text_str)
}

fn decrypt_with(key: &str, cipher_text_str: &str) -> Result<String, String> {
    if cipher_text_str.is_empty() {
        return Err(ERR_EMPTY_CIPHER_TEXT.to_string());
    }
    let raw = STANDARD
        .decode(cipher_text_str.as_bytes())
        .map_err(|_| ERR_DECRYPTION.to_string())?;
    let gcm = cipher(key)?;
    if raw.len() < NONCE_LEN {
        return Err(ERR_DECRYPTION.to_string());
    }
    let (nonce, body) = raw.split_at(NONCE_LEN);
    let plain = gcm
        .decrypt(Nonce::from_slice(nonce), body)
        .map_err(|_| ERR_DECRYPTION.to_string())?;
    // Go returns the bytes as a string unchecked; a lossy conversion keeps valid UTF-8 identical.
    Ok(String::from_utf8_lossy(&plain).into_owned())
}

/// Port of `IsSealed` (`internal/security/crypt.go:106`).
pub fn is_sealed(stored: String) -> Result<bool, String> {
    Ok(stored.starts_with(SEALED_PREFIX))
}

/// Port of `MaskEmail` (`internal/security/redact.go:6`).
pub fn mask_email(email: String) -> Result<String, String> {
    let parts: Vec<&str> = email.split('@').collect();
    if parts.len() != 2 {
        return Ok("[invalid-email]".to_string());
    }
    let local = parts[0].as_bytes();
    if local.len() <= 2 {
        return Ok(format!("*@{}", parts[1]));
    }
    // Go slices the first two bytes, not characters; keep that, lossily for a split rune.
    Ok(format!(
        "{}****@{}",
        String::from_utf8_lossy(&local[..2]),
        parts[1]
    ))
}

/// Port of `SealSecret` (`internal/security/crypt.go:111`): encrypt a secret for
/// storage. Without `ENCRYPTION_KEY` (development only) the value is kept as is;
/// an encryption failure stores nothing, as in Go.
pub fn seal_secret(plain: &str) -> String {
    seal_with(&env_key(), plain)
}

fn seal_with(key: &str, plain: &str) -> String {
    if plain.is_empty() || key.is_empty() {
        return plain.to_string();
    }
    match encrypt_with(key, plain) {
        Ok(enc) => format!("{SEALED_PREFIX}{enc}"),
        Err(_) => String::new(),
    }
}

/// Port of `OpenSecret` (`internal/security/crypt.go:125`): legacy plaintext passes
/// through; a sealed value that cannot be decrypted yields "" so callers fail closed.
pub fn open_secret(stored: &str) -> String {
    open_with(&env_key(), stored)
}

fn open_with(key: &str, stored: &str) -> String {
    match stored.strip_prefix(SEALED_PREFIX) {
        None => stored.to_string(),
        Some(enc) => decrypt_with(key, enc).unwrap_or_default(),
    }
}

/// Ranges that pass "global unicast" but must never be reached by user-controlled
/// requests (`blockedPrefixes` in `internal/security/ssrf.go`).
const BLOCKED_V4: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 88, 99, 0], 24),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([240, 0, 0, 0], 4),
    // IsPrivate
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
];
const BLOCKED_V6: &[([u16; 8], u8)] = &[
    ([0x64, 0xff9b, 0, 0, 0, 0, 0, 0], 96),
    ([0x64, 0xff9b, 1, 0, 0, 0, 0, 0], 48),
    ([0x100, 0, 0, 0, 0, 0, 0, 0], 64),
    ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),
    ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32),
    ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16),
    ([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
    ([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),
];

fn in_prefix(addr: u128, net: u128, len: u8, width: u32) -> bool {
    let shift = width - u32::from(len);
    len == 0 || (addr >> shift) == (net >> shift)
}

/// Global unicast outside every special-purpose range (Go's `isPublicAddr`).
fn is_public_addr(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            // Go's IsGlobalUnicast excludes unspecified, loopback, multicast,
            // link-local and the limited broadcast address.
            if v4.is_unspecified()
                || v4.is_loopback()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
            {
                return false;
            }
            let a = u128::from(u32::from(v4));
            !BLOCKED_V4
                .iter()
                .any(|(net, len)| in_prefix(a, u128::from(u32::from_be_bytes(*net)), *len, 32))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            if v6.is_unspecified()
                || v6.is_loopback()
                || v6.is_multicast()
                || (seg0 & 0xffc0) == 0xfe80
            {
                return false;
            }
            let a = u128::from(v6);
            !BLOCKED_V6
                .iter()
                .any(|(net, len)| in_prefix(a, u128::from(Ipv6Addr::from(*net)), *len, 128))
        }
    }
}

/// Port of `IsIPSafe` (`internal/security/ssrf.go:36`): deny by default; only public
/// addresses pass, unless `TEST_MODE=1`.
pub fn is_ip_safe(ip: IpAddr) -> bool {
    is_public_addr(ip) || std::env::var("TEST_MODE").as_deref() == Ok("1")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_addresses_match_go_table() {
        // The non-TEST_MODE rows of internal/security/ssrf_test.go.
        let cases = [
            ("8.8.8.8", true),
            ("1.1.1.1", true),
            ("2606:4700:4700::1111", true),
            ("127.0.0.1", false),
            ("10.0.0.1", false),
            ("192.168.1.1", false),
            ("172.16.0.1", false),
            ("169.254.0.1", false),
            ("::1", false),
            ("0.0.0.0", false),
            ("100.64.0.1", false),
            ("100.115.58.99", false),
            ("198.18.0.1", false),
            ("192.0.0.8", false),
            ("240.0.0.1", false),
            ("255.255.255.255", false),
            ("224.0.0.1", false),
            ("ff02::1", false),
            ("fd00::1", false),
            ("fe80::1", false),
            ("64:ff9b::a00:1", false),
            ("2002:a00:1::", false),
            ("2001:db8::1", false),
            ("::ffff:127.0.0.1", false),
            ("::ffff:100.64.0.1", false),
            ("::ffff:8.8.8.8", true),
            ("100.128.0.1", true),
        ];
        for (ip, want) in cases {
            assert_eq!(is_public_addr(ip.parse().expect("test ip")), want, "{ip}");
        }
    }

    const KEY: &str = "rust-anything-recording-key";

    #[test]
    fn seal_round_trip_and_format() {
        let sealed = seal_with(KEY, "https://hooks.example.com/x");
        assert!(sealed.starts_with(SEALED_PREFIX));
        assert_eq!(open_with(KEY, &sealed), "https://hooks.example.com/x");
        assert_eq!(open_with("another-key", &sealed), "");
        assert_eq!(open_with(KEY, "plain-legacy"), "plain-legacy");
        assert_eq!(open_with(KEY, "enc:v1:garbage"), "");
        assert_eq!(seal_with("", "x"), "x");
        // Nonce (12) + plaintext + tag (16), standard base64: the Go layout.
        let raw = STANDARD
            .decode(&sealed[SEALED_PREFIX.len()..])
            .expect("base64");
        assert_eq!(raw.len(), 12 + "https://hooks.example.com/x".len() + 16);
        assert!(encrypt_with(KEY, "").is_err());
        assert_eq!(seal_with(KEY, ""), "");
    }
}
