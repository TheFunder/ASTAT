//! Security primitives for ASTAT v7.0.0:
//! - Secret redaction (`redact_sensitive`)
//! - Cross-platform encrypted backups (`BackupCrypto`, `ASTATBAK1`, byte-compatible with Android/Kotlin)
//! - RFC 8032 Ed25519 manifest verifier & GitHub release update checker (`Ed25519Verifier`)
//! - Fail-closed SHA-256 asset manifest verifier (`AssetIntegrity`)
//! - Russian error humanizer (`ErrorHumanizer`)
//! - External VPN / Zapret / WinDivert conflict guard (`ExternalConflictGuard`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use ed25519_dalek::{Signature, VerifyingKey};
use hmac::Hmac;
use pbkdf2::pbkdf2;
use rand::Rng;
use regex::Regex;
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

use crate::dpapi::secure_zero;
use crate::model::{APP_VERSION, RunningAppEntry};

// =========================================================================
// Secret redaction
// =========================================================================

static URI_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(vless|vmess|hysteria2|hysteria|hy2|aetheria|vkturn|turn|trojan|ssr|ss|ssconf|tuic|wireguard|wg|awg|anytls|socks5|socks4|socks|warp)://\S+",
    )
    .expect("valid URI regex")
});

static VK_CALL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)https?://(?:www\.|m\.)?vk\.(?:com|ru)/call/join/[^\s"'<>&#)]+"#)
        .expect("valid VK call regex")
});

static BROKER_URL_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(broker(?:[-_]?url)?)(?:\\?"?\s*[:=]\s*\\?"?)(?:https?%3A%2F%2F|https?://)[^\s&,;"')\\]+"#,
    )
    .expect("valid broker URL regex")
});

static HTTP_URL_PATH_OR_CREDS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(https?)://(?:[^\s/@]+@)?([A-Za-z0-9.\-:\[\]]+)(/[^\s"'<>&#)]*|\?[^\s"'<>&#)]+)"#,
    )
    .expect("valid http URL regex")
});

static HTTP_USERINFO_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(https?)://[^\s/@]+@([A-Za-z0-9.\-:\[\]]+)")
        .expect("valid http userinfo regex")
});

static UUID_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
        .expect("valid UUID regex")
});

static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._\-+/=]+").expect("valid bearer regex")
});

static AUTH_HEADER_VALUE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(authorization|proxy-authorization|set-cookie|cookie)\s*:\s*([^,;\r\n}]+)")
        .expect("valid auth header regex")
});

const SECRET_KEYS_ALT: &str = "password|obfs[-_]?password|public[-_]?key|private[-_]?key|privatekey|pre[-_]?shared[-_]?key|presharedkey|short[-_]?id|auth[-_]?str|psk|pinsha256|client[-_]?secret|authorization|secret|token|bearer|uuid|vk[-_]?link|wg[-_]?pub|wg[-_]?key|broker[-_]?key|broker[-_]?token|refresh[-_]?token|lan[-_]?password|authentication";
const SECRET_YAML_KEYS_ALT: &str = "password|obfs[-_]?password|public[-_]?key|private[-_]?key|privatekey|pre[-_]?shared[-_]?key|presharedkey|short[-_]?id|auth[-_]?str|psk|pinsha256|client[-_]?secret|secret|token|bearer|uuid|vk[-_]?link|wg[-_]?pub|wg[-_]?key|broker[-_]?key|broker[-_]?token|refresh[-_]?token|lan[-_]?password|authentication";

static SECRET_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r#"(?i)\b({SECRET_KEYS_ALT})=([^\s&,;"')\\]+)"#))
        .expect("valid secret kv regex")
});

static SECRET_JSON_YAML_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(?:\\?"|\b)({SECRET_KEYS_ALT})(?:\\?")\s*:\s*(?:\\?")([^"\\\r\n]+)(?:\\?")"#
    ))
    .expect("valid secret json regex")
});

static SECRET_YAML_UNQUOTED_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r#"(?i)(^|[\s,{{])({SECRET_YAML_KEYS_ALT})\s*:\s*([^\s,}}"\\']+)"#
    ))
    .expect("valid secret yaml regex")
});

static HEX32_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[0-9a-fA-F]{32}").expect("valid hex32 regex"));

fn is_already_redacted(val: &str) -> bool {
    let t = val.trim();
    t.starts_with("[REDACTED]")
        || t.starts_with("[UUID]")
        || t.starts_with("Bearer [REDACTED]")
        || t == "[HEX32]"
}

/// Redacts VPN URIs, URLs with paths/credentials, UUIDs, Bearer tokens, secret headers,
/// key-value/JSON/YAML secrets, and 32-hex strings (matching `CitrusConfigBuilder.redactSensitive`).
pub fn redact_sensitive(input: &str) -> String {
    let s = URI_RE.replace_all(input, "$1://[REDACTED]");
    let s = VK_CALL_RE.replace_all(&s, "https://vk.com/call/join/[REDACTED]");
    let s = BROKER_URL_KV_RE.replace_all(&s, "$1=[REDACTED]");
    let s = HTTP_URL_PATH_OR_CREDS_RE.replace_all(&s, "$1://$2/[REDACTED]");
    let s = HTTP_USERINFO_RE.replace_all(&s, "$1://[REDACTED]@$2");
    let s = UUID_RE.replace_all(&s, "[UUID]");
    let s = BEARER_RE.replace_all(&s, "Bearer [REDACTED]");
    let s = AUTH_HEADER_VALUE_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        if is_already_redacted(&caps[2]) {
            caps[0].to_owned()
        } else {
            format!("{}: [REDACTED]", &caps[1])
        }
    });
    let s = SECRET_KV_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        if is_already_redacted(&caps[2]) {
            caps[0].to_owned()
        } else {
            format!("{}=[REDACTED]", &caps[1])
        }
    });
    let s = SECRET_JSON_YAML_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        if is_already_redacted(&caps[2]) {
            caps[0].to_owned()
        } else {
            format!("\"{}\":\"[REDACTED]\"", &caps[1])
        }
    });
    let s = SECRET_YAML_UNQUOTED_RE.replace_all(&s, |caps: &regex::Captures<'_>| {
        if is_already_redacted(&caps[3]) {
            caps[0].to_owned()
        } else {
            format!("{}{}: [REDACTED]", &caps[1], &caps[2])
        }
    });
    // Replace standalone 32-hex sequences not bordered by another ASCII hex char.
    let bytes = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut last = 0;
    for m in HEX32_RE.find_iter(&s) {
        let prev_hex = m.start() > 0 && bytes[m.start() - 1].is_ascii_hexdigit();
        let next_hex = m.end() < bytes.len() && bytes[m.end()].is_ascii_hexdigit();
        out.push_str(&s[last..m.start()]);
        if prev_hex || next_hex {
            out.push_str(m.as_str());
        } else {
            out.push_str("[HEX32]");
        }
        last = m.end();
    }
    out.push_str(&s[last..]);
    out
}

// =========================================================================
// BackupCrypto (ASTATBAK1 — byte-compatible with BackupCrypto.kt & Android)
// =========================================================================

pub struct BackupCrypto;

#[derive(Debug, Error)]
pub enum BackupError {
    #[error("Пароль резервной копии должен содержать не менее {0} символов")]
    PassphraseTooShort(usize),
    #[error("Введите пароль для расшифровки резервной копии")]
    EmptyPassphrase,
    #[error("Недопустимое число итераций KDF")]
    InvalidIterations,
    #[error("Резервная копия превышает допустимый размер")]
    TooLarge,
    #[error("Повреждённый или слишком большой файл резервной копии")]
    CorruptedContainer,
    #[error("Неверный формат файла резервной копии (ожидался ASTATBAK1)")]
    BadMagic,
    #[error("Неподдерживаемая версия формата резервной копии")]
    UnsupportedVersion,
    #[error("Неверный пароль или файл резервной копии повреждён")]
    BadPasswordOrTag,
    #[error("Ошибка шифрования резервной копии")]
    CryptoFailure,
}

impl BackupCrypto {
    pub const MAGIC: &'static [u8; 9] = b"ASTATBAK1";
    pub const FORMAT_VERSION: u8 = 0x01;
    pub const DEFAULT_ITERATIONS: u32 = 600_000;
    pub const MIN_ITERATIONS: u32 = 100_000;
    pub const MAX_ITERATIONS: u32 = 1_000_000;
    pub const SALT_LEN: usize = 16;
    pub const NONCE_LEN: usize = 12;
    pub const TAG_LEN: usize = 16;
    pub const HEADER_LEN: usize = 9 + 1 + 4 + Self::SALT_LEN + Self::NONCE_LEN; // 42
    pub const MAX_BACKUP_BYTES: usize = 10 * 1024 * 1024;
    pub const MIN_PASSPHRASE_LENGTH: usize = 10;

    pub fn encrypt(plaintext: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
        Self::encrypt_with_iterations(plaintext, passphrase, Self::DEFAULT_ITERATIONS)
    }

    pub fn encrypt_with_iterations(
        plaintext: &[u8],
        passphrase: &str,
        iterations: u32,
    ) -> Result<Vec<u8>, BackupError> {
        if passphrase.chars().count() < Self::MIN_PASSPHRASE_LENGTH {
            return Err(BackupError::PassphraseTooShort(Self::MIN_PASSPHRASE_LENGTH));
        }
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&iterations) {
            return Err(BackupError::InvalidIterations);
        }
        if plaintext.len() > Self::MAX_BACKUP_BYTES - Self::HEADER_LEN - Self::TAG_LEN {
            return Err(BackupError::TooLarge);
        }

        let mut salt = [0u8; Self::SALT_LEN];
        let mut nonce_bytes = [0u8; Self::NONCE_LEN];
        rand::rng().fill_bytes(&mut salt);
        rand::rng().fill_bytes(&mut nonce_bytes);

        let mut header = [0u8; Self::HEADER_LEN];
        header[0..9].copy_from_slice(Self::MAGIC);
        header[9] = Self::FORMAT_VERSION;
        header[10..14].copy_from_slice(&iterations.to_be_bytes());
        header[14..30].copy_from_slice(&salt);
        header[30..42].copy_from_slice(&nonce_bytes);

        let mut key = derive_backup_key(passphrase, &salt, iterations)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| {
            secure_zero(&mut key);
            BackupError::CryptoFailure
        })?;
        let nonce = Nonce::try_from(nonce_bytes.as_slice()).map_err(|_| {
            secure_zero(&mut key);
            BackupError::CryptoFailure
        })?;
        let ct = cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| {
                secure_zero(&mut key);
                BackupError::CryptoFailure
            })?;
        secure_zero(&mut key);

        let mut out = Vec::with_capacity(header.len() + ct.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    pub fn decrypt(container: &[u8], passphrase: &str) -> Result<Vec<u8>, BackupError> {
        if passphrase.is_empty() {
            return Err(BackupError::EmptyPassphrase);
        }
        if container.len() < Self::HEADER_LEN + Self::TAG_LEN
            || container.len() > Self::MAX_BACKUP_BYTES
        {
            return Err(BackupError::CorruptedContainer);
        }
        if &container[0..9] != Self::MAGIC {
            return Err(BackupError::BadMagic);
        }
        if container[9] != Self::FORMAT_VERSION {
            return Err(BackupError::UnsupportedVersion);
        }
        let iterations = u32::from_be_bytes([
            container[10],
            container[11],
            container[12],
            container[13],
        ]);
        if !(Self::MIN_ITERATIONS..=Self::MAX_ITERATIONS).contains(&iterations) {
            return Err(BackupError::InvalidIterations);
        }
        let header = &container[0..Self::HEADER_LEN];
        let salt = &container[14..30];
        let nonce_bytes = &container[30..42];
        let ciphertext = &container[Self::HEADER_LEN..];

        let mut key = derive_backup_key(passphrase, salt, iterations)?;
        let cipher = Aes256Gcm::new_from_slice(&key).map_err(|_| {
            secure_zero(&mut key);
            BackupError::CryptoFailure
        })?;
        let nonce = Nonce::try_from(nonce_bytes).map_err(|_| {
            secure_zero(&mut key);
            BackupError::CryptoFailure
        })?;
        let pt = cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: ciphertext,
                    aad: header,
                },
            )
            .map_err(|_| {
                secure_zero(&mut key);
                BackupError::BadPasswordOrTag
            })?;
        secure_zero(&mut key);
        Ok(pt)
    }
}

fn derive_backup_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], BackupError> {
    let mut key = [0u8; 32];
    let mut pw_bytes = passphrase.as_bytes().to_vec();
    let res = pbkdf2::<Hmac<Sha256>>(&pw_bytes, salt, iterations, &mut key);
    secure_zero(&mut pw_bytes);
    res.map_err(|_| {
        secure_zero(&mut key);
        BackupError::CryptoFailure
    })?;
    Ok(key)
}

// =========================================================================
// Ed25519Verifier & GitHub release update checker
// =========================================================================

pub const PINNED_RELEASE_PUBKEY_BASE64: &str = "dfu9xgZXumuuJe9m1Il3knt1pLXkJIEaNkqL6OqjWRo=";
pub const DEFAULT_RELEASE_URL: &str = "https://github.com/TheFunder/ASTAT/releases/latest";
const MAX_UPDATE_REDIRECTS: usize = 5;
const ALLOWED_UPDATE_REDIRECT_HOSTS: &[&str] = &[
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

static RELEASE_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https://github\.com/TheFunder/ASTAT/releases/(?:latest|tag/[A-Za-z0-9._-]+)$")
        .expect("valid release URL regex")
});

static ASSET_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^https://github\.com/TheFunder/ASTAT/releases/download/[A-Za-z0-9._\-]+/[A-Za-z0-9._\-]+$",
    )
    .expect("valid asset URL regex")
});

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpdateCheckResult {
    pub newer_available: bool,
    pub tag: Option<String>,
    pub release_url: String,
    pub signature_verified: bool,
    pub status_label: String,
    pub manifest_counter: u64,
    pub manifest_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReleaseManifest {
    pub version: String,
    pub counter: u64,
    pub sha256: String,
}

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("Запрещённый URL обновления")]
    DisallowedUrl,
    #[error("Слишком много перенаправлений при проверке обновлений")]
    TooManyRedirects,
    #[error("Редирект обновления заблокирован (недопустимый хост/схема)")]
    BlockedRedirect,
    #[error("В релизе отсутствует manifest.json или manifest.json.sig")]
    MissingManifest,
    #[error("Подпись Ed25519 манифеста релиза недействительна")]
    BadSignature,
    #[error("Некорректный формат manifest.json релиза")]
    InvalidManifest,
    #[error("Версия в manifest.json не совпадает с тегом релиза")]
    ManifestVersionMismatch,
    #[error("Обнаружена попытка отката версии (счётчик manifest.json)")]
    DowngradeDetected,
    #[error("В manifest.json отсутствует корректный SHA-256")]
    MissingSha256,
    #[error("Ответ обновления превышает лимит")]
    ResponseTooLarge,
    #[error("HTTP {0}")]
    HttpStatus(u16),
    #[error("Ошибка сети проверки обновлений: {0}")]
    Network(String),
    #[error("Некорректный JSON релиза")]
    InvalidJson,
}

pub struct Ed25519Verifier;

impl Ed25519Verifier {
    pub fn verify_base64(message: &[u8], signature_b64: &str, public_key_b64: &str) -> bool {
        let Ok(sig) = BASE64_STD.decode(signature_b64.trim().as_bytes()) else {
            return false;
        };
        let Ok(pub_key) = BASE64_STD.decode(public_key_b64.trim().as_bytes()) else {
            return false;
        };
        Self::verify(message, &sig, &pub_key)
    }

    pub fn verify(message: &[u8], signature: &[u8], public_key: &[u8]) -> bool {
        let Ok(pk_bytes) = <[u8; 32]>::try_from(public_key) else {
            return false;
        };
        let Ok(sig_bytes) = <[u8; 64]>::try_from(signature) else {
            return false;
        };
        let Ok(verifying_key) = VerifyingKey::from_bytes(&pk_bytes) else {
            return false;
        };
        let sig = Signature::from_bytes(&sig_bytes);
        // `verify_strict` rejects non-canonical S / malleable signatures per RFC 8032.
        verifying_key.verify_strict(message, &sig).is_ok()
    }
}

pub fn is_allowed_update_url(raw: &str, allow_api_host: bool) -> bool {
    if raw.is_empty() || raw.len() > 2048 {
        return false;
    }
    if raw.chars().any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == '\\') {
        return false;
    }
    let Ok(uri) = Url::parse(raw) else {
        return false;
    };
    if !uri.scheme().eq_ignore_ascii_case("https") {
        return false;
    }
    if !uri.username().is_empty() || uri.password().is_some() {
        return false;
    }
    if uri.port().is_some() {
        return false;
    }
    let Some(host) = uri.host_str().map(|h| h.to_ascii_lowercase()) else {
        return false;
    };
    let path = uri.path();
    if host == "api.github.com" {
        allow_api_host && path.starts_with("/repos/TheFunder/ASTAT/")
    } else if host == "github.com" {
        path.starts_with("/TheFunder/ASTAT/")
    } else {
        ALLOWED_UPDATE_REDIRECT_HOSTS.contains(&host.as_str())
    }
}

pub fn is_valid_release_url(raw: &str) -> bool {
    RELEASE_URL_RE.is_match(raw.trim())
}

pub fn is_newer_semver(candidate_raw: &str, current_raw: &str) -> bool {
    let parse_strict = |raw: &str, reject_prerelease: bool| -> Option<Vec<u32>> {
        let trimmed = raw
            .trim()
            .trim_start_matches('v')
            .trim_start_matches('V');
        if trimmed.is_empty() {
            return None;
        }
        if reject_prerelease && trimmed.contains('-') {
            return None;
        }
        let core = trimmed
            .split('+')
            .next()
            .unwrap_or("")
            .split('-')
            .next()
            .unwrap_or("");
        if core.is_empty() {
            return None;
        }
        let mut parts = Vec::new();
        for p in core.split('.') {
            if p.is_empty() || !p.chars().all(|c| c.is_ascii_digit()) {
                return None;
            }
            parts.push(p.parse::<u32>().ok()?);
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts)
        }
    };
    let Some(a) = parse_strict(candidate_raw, true) else {
        return false;
    };
    let Some(b) = parse_strict(current_raw, false) else {
        return false;
    };
    let len = a.len().max(b.len());
    for i in 0..len {
        let av = a.get(i).copied().unwrap_or(0);
        let bv = b.get(i).copied().unwrap_or(0);
        if av != bv {
            return av > bv;
        }
    }
    false
}

/// Pure redirect-validated fetch helper (matches `CitrusCoreEngine.fetchWithAllowlistedRedirects`).
pub fn fetch_with_allowlisted_redirects<E, R>(
    initial_url: &str,
    max_redirects: usize,
    mut execute: E,
    mut read_body: R,
) -> Result<String, UpdateError>
where
    E: FnMut(&str) -> Result<(u16, Option<String>), UpdateError>,
    R: FnMut(&str) -> Result<String, UpdateError>,
{
    if !is_allowed_update_url(initial_url, true) {
        return Err(UpdateError::DisallowedUrl);
    }
    let mut current = initial_url.to_owned();
    let mut hops = 0usize;
    loop {
        let (status, location) = execute(&current)?;
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            hops += 1;
            if hops > max_redirects {
                return Err(UpdateError::TooManyRedirects);
            }
            let loc = location
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or(UpdateError::BlockedRedirect)?;
            let base = Url::parse(&current).map_err(|_| UpdateError::BlockedRedirect)?;
            let next = base
                .join(&loc)
                .map_err(|_| UpdateError::BlockedRedirect)?
                .to_string();
            if !is_allowed_update_url(&next, false) {
                return Err(UpdateError::BlockedRedirect);
            }
            current = next;
            continue;
        }
        if !(200..=299).contains(&status) {
            return Err(UpdateError::HttpStatus(status));
        }
        return read_body(&current);
    }
}

async fn fetch_https_text_capped(
    client: &reqwest::Client,
    initial_url: &str,
    max_bytes: usize,
    accept: &str,
) -> Result<String, UpdateError> {
    if !is_allowed_update_url(initial_url, true) {
        return Err(UpdateError::DisallowedUrl);
    }
    let mut current = initial_url.to_owned();
    let mut hops = 0usize;
    loop {
        let mut resp = client
            .get(&current)
            .header("User-Agent", format!("ASTAT/{APP_VERSION} (Windows)"))
            .header("Accept", accept)
            .send()
            .await
            .map_err(|e| UpdateError::Network(redact_sensitive(&e.to_string())))?;
        let status = resp.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            hops += 1;
            if hops > MAX_UPDATE_REDIRECTS {
                return Err(UpdateError::TooManyRedirects);
            }
            let loc = resp
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .ok_or(UpdateError::BlockedRedirect)?;
            let base = Url::parse(&current).map_err(|_| UpdateError::BlockedRedirect)?;
            let next = base
                .join(&loc)
                .map_err(|_| UpdateError::BlockedRedirect)?
                .to_string();
            if !is_allowed_update_url(&next, false) {
                return Err(UpdateError::BlockedRedirect);
            }
            current = next;
            continue;
        }
        if !(200..=299).contains(&status) {
            return Err(UpdateError::HttpStatus(status));
        }
        let mut buf = Vec::with_capacity(max_bytes.min(8192));
        while let Some(chunk) = resp
            .chunk()
            .await
            .map_err(|e| UpdateError::Network(redact_sensitive(&e.to_string())))?
        {
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                return Err(UpdateError::ResponseTooLarge);
            }
            buf.extend_from_slice(&chunk);
        }
        return String::from_utf8(buf).map_err(|_| UpdateError::InvalidJson);
    }
}

fn find_release_asset_url(assets: Option<&[serde_json::Value]>, file_name: &str) -> Option<String> {
    let assets = assets?;
    for el in assets {
        let obj = el.as_object()?;
        let name = obj.get("name").and_then(|v| v.as_str())?;
        if name != file_name {
            continue;
        }
        let dl = obj
            .get("browser_download_url")
            .and_then(|v| v.as_str())?
            .trim();
        if ASSET_URL_RE.is_match(dl) {
            return Some(dl.to_owned());
        }
    }
    None
}

fn normalize_release_version(raw: &str) -> &str {
    raw.trim()
        .trim_start_matches('v')
        .trim_start_matches('V')
        .trim()
}

fn extract_valid_manifest_sha256(obj: &serde_json::Map<String, serde_json::Value>) -> Option<String> {
    if let Some(top) = obj.get("sha256") {
        let s = top.as_str()?.trim().to_ascii_lowercase();
        if HEX64_RE.is_match(&s) {
            return Some(s);
        }
        return None;
    }
    for container_key in ["assets", "files"] {
        if let Some(map) = obj.get(container_key).and_then(|v| v.as_object()) {
            let mut first_valid = None;
            for val in map.values() {
                let candidate = match val {
                    serde_json::Value::String(s) => s.trim().to_ascii_lowercase(),
                    serde_json::Value::Object(m) => m
                        .get("sha256")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase(),
                    _ => return None,
                };
                if !HEX64_RE.is_match(&candidate) {
                    return None;
                }
                if first_valid.is_none() {
                    first_valid = Some(candidate);
                }
            }
            if first_valid.is_some() {
                return first_valid;
            }
        }
    }
    None
}

/// Verifies an Ed25519-signed release `manifest.json` against the pinned public key,
/// release tag, monotonic anti-downgrade counter, and non-empty SHA-256 requirement.
pub fn verify_release_manifest(
    manifest_text: &str,
    sig_raw: &str,
    expected_tag: &str,
    min_counter: u64,
    public_key_b64: &str,
) -> Result<VerifiedReleaseManifest, UpdateError> {
    if public_key_b64.trim().is_empty() {
        return Err(UpdateError::BadSignature);
    }
    let sig_b64 = sig_raw
        .trim()
        .strip_prefix("ed25519:")
        .unwrap_or(sig_raw.trim())
        .trim();
    if sig_b64.is_empty()
        || !Ed25519Verifier::verify_base64(manifest_text.as_bytes(), sig_b64, public_key_b64)
    {
        return Err(UpdateError::BadSignature);
    }
    let root: serde_json::Value =
        serde_json::from_str(manifest_text).map_err(|_| UpdateError::InvalidManifest)?;
    let Some(obj) = root.as_object() else {
        return Err(UpdateError::InvalidManifest);
    };
    let manifest_ver = obj
        .get("version")
        .and_then(|v| v.as_str())
        .map(normalize_release_version)
        .filter(|s| !s.is_empty())
        .ok_or(UpdateError::InvalidManifest)?;
    let tag_ver = normalize_release_version(expected_tag);
    if tag_ver.is_empty() || manifest_ver != tag_ver {
        return Err(UpdateError::ManifestVersionMismatch);
    }
    let counter = obj
        .get("counter")
        .and_then(|v| v.as_u64())
        .filter(|&c| c > 0)
        .ok_or(UpdateError::InvalidManifest)?;
    if counter < min_counter {
        return Err(UpdateError::DowngradeDetected);
    }
    let sha256 = extract_valid_manifest_sha256(obj).ok_or(UpdateError::MissingSha256)?;
    Ok(VerifiedReleaseManifest {
        version: manifest_ver.to_owned(),
        counter,
        sha256,
    })
}

pub async fn check_latest_release() -> Result<UpdateCheckResult, UpdateError> {
    check_latest_release_with_counter(0).await
}

pub async fn check_latest_release_with_counter(
    min_counter: u64,
) -> Result<UpdateCheckResult, UpdateError> {
    let client = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(6))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| UpdateError::Network(redact_sensitive(&e.to_string())))?;

    let body = fetch_https_text_capped(
        &client,
        "https://api.github.com/repos/TheFunder/ASTAT/releases/latest",
        1024 * 1024,
        "application/vnd.github+json",
    )
    .await?;

    let root: serde_json::Value =
        serde_json::from_str(&body).map_err(|_| UpdateError::InvalidJson)?;
    let is_prerelease = root
        .get("prerelease")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);
    let tag = root
        .get("tag_name")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_owned();
    let raw_url = root
        .get("html_url")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim();
    let safe_url = if is_valid_release_url(raw_url) {
        raw_url.to_owned()
    } else {
        DEFAULT_RELEASE_URL.to_owned()
    };

    let assets = root.get("assets").and_then(|v| v.as_array()).map(Vec::as_slice);
    // Fail closed if manifest.json or manifest.json.sig are missing or invalid.
    let (Some(manifest_url), Some(sig_url)) = (
        find_release_asset_url(assets, "manifest.json"),
        find_release_asset_url(assets, "manifest.json.sig"),
    ) else {
        return Err(UpdateError::MissingManifest);
    };
    let manifest_text = fetch_https_text_capped(&client, &manifest_url, 256 * 1024, "*/*").await?;
    let sig_raw = fetch_https_text_capped(&client, &sig_url, 4096, "*/*").await?;
    let verified = verify_release_manifest(
        &manifest_text,
        &sig_raw,
        &tag,
        min_counter,
        PINNED_RELEASE_PUBKEY_BASE64,
    )?;

    let newer = !is_prerelease && !tag.is_empty() && is_newer_semver(&tag, APP_VERSION);
    Ok(UpdateCheckResult {
        newer_available: newer,
        tag: if newer { Some(tag.clone()) } else { None },
        release_url: safe_url,
        signature_verified: true,
        status_label: if newer {
            format!("Доступна {tag} (подпись OK)")
        } else {
            "Обновлений нет".into()
        },
        manifest_counter: verified.counter,
        manifest_sha256: Some(verified.sha256),
    })
}

// =========================================================================
// AssetIntegrity (fail-closed SHA-256 manifest verifier)
// =========================================================================

pub const BUNDLED_MANIFEST_REL_PATH: &str = "assets/integrity/asset-sha256.txt";

static HEX64_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("^[0-9a-f]{64}$").expect("valid hex64 regex"));
static MANIFEST_LINE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([0-9a-fA-F]{64})\s+\*?(.+)$").expect("valid manifest line regex")
});

#[derive(Debug, Error)]
pub enum IntegrityError {
    #[error("Повреждённая строка манифеста целостности")]
    MalformedLine,
    #[error("Некорректный SHA-256 дайджест для {0}")]
    InvalidDigest(String),
    #[error("Дублирующая запись в манифесте целостности: {0}")]
    DuplicateEntry(String),
    #[error("Недопустимый относительный путь: {0}")]
    InvalidPath(String),
    #[error("Небезопасный сегмент пути: {0}")]
    UnsafeSegment(String),
    #[error("Файл отсутствует в манифесте целостности: {0}")]
    NotInManifest(String),
    #[error("Файл отсутствует или является ссылкой/reparse point: {0}")]
    MissingOrReparse(String),
    #[error("Несовпадение SHA-256 для {0}")]
    HashMismatch(String),
    #[error("Каталог отсутствует или является ссылкой/reparse point: {0}")]
    BadDirectory(String),
    #[error("Файл выходит за пределы каталога {0}: {1}")]
    PathEscape(String, String),
    #[error("Манифест целостности отсутствует или пуст")]
    ManifestUnavailable,
    #[error("Ошибка ввода-вывода: {0}")]
    Io(String),
}

pub struct AssetIntegrity;

impl AssetIntegrity {
    pub fn parse_manifest_text(text: &str) -> Result<BTreeMap<String, String>, IntegrityError> {
        let mut out = BTreeMap::new();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some(caps) = MANIFEST_LINE_RE.captures(line) else {
                return Err(IntegrityError::MalformedLine);
            };
            let hash = caps[1].to_ascii_lowercase();
            let rel = Self::normalize_relative_path(caps[2].trim())?;
            if !HEX64_RE.is_match(&hash) {
                return Err(IntegrityError::InvalidDigest(rel));
            }
            if out.contains_key(&rel) {
                return Err(IntegrityError::DuplicateEntry(rel));
            }
            out.insert(rel, hash);
        }
        Ok(out)
    }

    pub fn load_bundled_manifest() -> Result<BTreeMap<String, String>, IntegrityError> {
        // Embedded at compile time from safe static asset file so runtime cannot tamper with it.
        const MANIFEST_TEXT: &str = include_str!("../assets/integrity/asset-sha256.txt");
        let parsed = Self::parse_manifest_text(MANIFEST_TEXT)?;
        if parsed.is_empty() {
            return Err(IntegrityError::ManifestUnavailable);
        }
        Ok(parsed)
    }

    pub fn normalize_relative_path(raw: &str) -> Result<String, IntegrityError> {
        let s = raw.replace('\\', "/");
        let s = s.trim();
        if s.is_empty() || s.starts_with('/') || s.contains(':') || s.contains('\0') {
            return Err(IntegrityError::InvalidPath(raw.to_owned()));
        }
        let segments: Vec<&str> = s.split('/').collect();
        if segments
            .iter()
            .any(|seg| seg.is_empty() || *seg == "." || *seg == "..")
        {
            return Err(IntegrityError::UnsafeSegment(raw.to_owned()));
        }
        Ok(segments.join("/"))
    }

    pub fn is_regular_non_reparse_file(path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return false;
        }
        !is_reparse_point_win32(path)
    }

    pub fn is_non_reparse_dir(path: &Path) -> bool {
        let Ok(meta) = fs::symlink_metadata(path) else {
            return false;
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return false;
        }
        !is_reparse_point_win32(path)
    }

    pub fn sha256_hex(path: &Path) -> Result<String, IntegrityError> {
        if !Self::is_regular_non_reparse_file(path) {
            return Err(IntegrityError::MissingOrReparse(
                path.display().to_string(),
            ));
        }
        let mut file = File::open(path).map_err(|e| IntegrityError::Io(e.to_string()))?;
        let mut hasher = Sha256::new();
        let mut buf = [0u8; 16 * 1024];
        loop {
            let n = file
                .read(&mut buf)
                .map_err(|e| IntegrityError::Io(e.to_string()))?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
        }
        Ok(hex::encode(hasher.finalize()))
    }

    pub fn verify_file(
        relative_path: &str,
        actual_file: &Path,
        manifest: &BTreeMap<String, String>,
    ) -> Result<(), IntegrityError> {
        let rel = Self::normalize_relative_path(relative_path)?;
        let expected = manifest
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&rel))
            .map(|(_, v)| v.as_str())
            .ok_or_else(|| IntegrityError::NotInManifest(rel.clone()))?;
        if !Self::is_regular_non_reparse_file(actual_file) {
            return Err(IntegrityError::MissingOrReparse(rel));
        }
        let actual = Self::sha256_hex(actual_file)?;
        if !constant_time_eq(expected.as_bytes(), actual.as_bytes()) {
            return Err(IntegrityError::HashMismatch(rel));
        }
        Ok(())
    }

    pub fn verify_directory_files(
        directory: &Path,
        relative_prefix: &str,
        extension: &str,
        manifest: &BTreeMap<String, String>,
    ) -> Result<(), IntegrityError> {
        let norm_prefix = Self::normalize_relative_path(relative_prefix)?;
        if !Self::is_non_reparse_dir(directory) {
            return Err(IntegrityError::BadDirectory(norm_prefix));
        }
        let real_root =
            fs::canonicalize(directory).map_err(|e| IntegrityError::Io(e.to_string()))?;
        let mut stack = vec![directory.to_path_buf()];
        while let Some(cur) = stack.pop() {
            let entries = fs::read_dir(&cur).map_err(|e| IntegrityError::Io(e.to_string()))?;
            for entry in entries {
                let entry = entry.map_err(|e| IntegrityError::Io(e.to_string()))?;
                let path = entry.path();
                let meta = fs::symlink_metadata(&path)
                    .map_err(|e| IntegrityError::Io(e.to_string()))?;
                if meta.file_type().is_symlink() || is_reparse_point_win32(&path) {
                    return Err(IntegrityError::MissingOrReparse(path.display().to_string()));
                }
                if meta.is_dir() {
                    stack.push(path);
                    continue;
                }
                let rel_under = path
                    .strip_prefix(directory)
                    .map_err(|_| IntegrityError::PathEscape(norm_prefix.clone(), path.display().to_string()))?
                    .to_string_lossy()
                    .replace('\\', "/");
                if !extension.is_empty()
                    && !rel_under
                        .to_ascii_lowercase()
                        .ends_with(&extension.to_ascii_lowercase())
                {
                    continue;
                }
                let real_entry =
                    fs::canonicalize(&path).map_err(|e| IntegrityError::Io(e.to_string()))?;
                if !real_entry.starts_with(&real_root) {
                    return Err(IntegrityError::PathEscape(norm_prefix, rel_under));
                }
                Self::verify_file(&format!("{norm_prefix}/{rel_under}"), &path, manifest)?;
            }
        }
        Ok(())
    }
}

/// Constant-time byte slice equality (no early exit on mismatch).
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(windows)]
pub fn is_reparse_point_win32(path: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_REPARSE_POINT, GetFileAttributesW, INVALID_FILE_ATTRIBUTES,
    };
    use windows::core::PCWSTR;

    let mut wide: Vec<u16> = path.as_os_str().encode_wide().collect();
    wide.push(0);
    // SAFETY: `wide` is null-terminated UTF-16.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    // Fail closed if attributes cannot be read (denies TOCTOU / unreadable reparse targets).
    if attrs == INVALID_FILE_ATTRIBUTES {
        return true;
    }
    (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
}

#[cfg(not(windows))]
pub fn is_reparse_point_win32(_path: &Path) -> bool {
    false
}

// =========================================================================
// ErrorHumanizer (Russian clean-room semantics matching ErrorHumanizer.kt)
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorKind {
    Network,
    Server,
    Subscription,
    Tls,
    KillSwitch,
    AllowLan,
    Empty,
    Permission,
    Conflict,
    Generic,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HumanizedError {
    pub title: String,
    pub message: String,
    pub kind: ErrorKind,
    pub detail: Option<String>,
}

static HTTP_CODE_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\bHTTP\s*(\d{3})\b").expect("valid http code regex"));

pub struct ErrorHumanizer;

impl ErrorHumanizer {
    pub fn humanize(raw: Option<&str>) -> HumanizedError {
        let redacted = redact_sensitive(raw.unwrap_or("").trim());
        if redacted.is_empty() {
            return HumanizedError {
                title: "Что-то пошло не так".into(),
                message: "Операция не завершилась. Проверьте подключение к сети и попробуйте снова."
                    .into(),
                kind: ErrorKind::Generic,
                detail: None,
            };
        }
        let lower = redacted.to_lowercase();
        if let Some(caps) = HTTP_CODE_RE.captures(&redacted)
            && let Ok(code) = caps[1].parse::<u16>()
        {
            return match code {
                500..=599 => HumanizedError {
                    title: "Сервер временно недоступен".into(),
                    message: "Сервер подписки вернул внутреннюю ошибку. Попробуйте обновить чуть позже."
                        .into(),
                    kind: ErrorKind::Server,
                    detail: Some(format!("HTTP {code}")),
                },
                401 | 403 => HumanizedError {
                    title: "Доступ к подписке отклонён".into(),
                    message: "Срок действия ссылки истёк или доступ ограничен. Проверьте подписку у провайдера."
                        .into(),
                    kind: ErrorKind::Subscription,
                    detail: Some(format!("HTTP {code}")),
                },
                404 | 410 => HumanizedError {
                    title: "Подписка не найдена".into(),
                    message: "По этому адресу больше нет конфигурации. Проверьте ссылку или импортируйте новую."
                        .into(),
                    kind: ErrorKind::Subscription,
                    detail: Some(format!("HTTP {code}")),
                },
                429 => HumanizedError {
                    title: "Слишком частые запросы".into(),
                    message: "Сервер ограничил частоту обновлений. Подождите минуту и повторите попытку."
                        .into(),
                    kind: ErrorKind::Server,
                    detail: Some("HTTP 429".into()),
                },
                _ => HumanizedError {
                    title: "Не удалось загрузить данные".into(),
                    message: format!(
                        "Сервер ответил неожиданно (HTTP {code}). Проверьте ссылку подписки."
                    ),
                    kind: ErrorKind::Server,
                    detail: Some(format!("HTTP {code}")),
                },
            };
        }

        if lower.contains("allow lan") || lower.contains("allow-lan") || lower.contains("парол") {
            HumanizedError {
                title: "Требуется пароль Allow LAN".into(),
                message: "Общий доступ по локальной сети заблокирован без надёжного пароля (минимум 12 символов)."
                    .into(),
                kind: ErrorKind::AllowLan,
                detail: None,
            }
        } else if lower.contains("wfp") || lower.contains("kill switch") || lower.contains("astat_ks")
        {
            HumanizedError {
                title: "Ошибка Kill Switch (WFP)".into(),
                message: "Не удалось применить фильтры брандмауэра Windows. Запустите ASTAT от имени администратора."
                    .into(),
                kind: ErrorKind::KillSwitch,
                detail: Some(redacted.chars().take(80).collect()),
            }
        } else if lower.contains("конфликт") {
            HumanizedError {
                title: "Обнаружен конфликт программ".into(),
                message: redacted,
                kind: ErrorKind::Conflict,
                detail: None,
            }
        } else if lower.contains("x509")
            || lower.contains("certificate")
            || lower.contains("tls")
            || lower.contains("ssl")
            || lower.contains("crypto_error")
        {
            HumanizedError {
                title: "Ошибка защищённого соединения".into(),
                message: "Не удалось проверить сертификат TLS. Проверьте системное время или параметр «Отклонять insecure TLS»."
                    .into(),
                kind: ErrorKind::Tls,
                detail: Some(redacted.chars().take(72).collect()),
            }
        } else if lower.contains("timeout")
            || lower.contains("timed out")
            || lower.contains("таймаут")
            || lower.contains("тайм-аут")
        {
            HumanizedError {
                title: "Превышено время ожидания".into(),
                message: "Сервер отвечает слишком долго. Попробуйте другой узел или переключитесь на «Авто»."
                    .into(),
                kind: ErrorKind::Network,
                detail: Some(redacted.chars().take(72).collect()),
            }
        } else if lower.contains("unknownhost")
            || lower.contains("не удалось разрешить")
            || lower.contains("unreachable")
            || lower.contains("connection refused")
        {
            HumanizedError {
                title: "Нет подключения к сети".into(),
                message: "Не удалось связаться с адресом. Проверьте интернет или обновите подписку через активный туннель."
                    .into(),
                kind: ErrorKind::Network,
                detail: Some(redacted.chars().take(72).collect()),
            }
        } else if lower.contains("не найдены серверы")
            || lower.contains("пустой список")
            || lower.contains("не распозна")
        {
            HumanizedError {
                title: "Подписка не содержит серверов".into(),
                message: "Формат ответа не распознан или список серверов пуст. Попробуйте обновить позже."
                    .into(),
                kind: ErrorKind::Subscription,
                detail: None,
            }
        } else if lower.contains("админ")
            || lower.contains("permission")
            || lower.contains("access is denied")
            || lower.contains("отказано в доступе")
        {
            HumanizedError {
                title: "Требуются права администратора".into(),
                message: "Для TUN, Zapret и Kill Switch (WFP) запустите ASTAT от имени администратора."
                    .into(),
                kind: ErrorKind::Permission,
                detail: None,
            }
        } else if lower.contains("добавьте подписку") || lower.contains("нет валидных серверов")
        {
            HumanizedError {
                title: "Нет доступных серверов".into(),
                message: "Импортируйте подписку, URI или QR-код, чтобы начать подключение."
                    .into(),
                kind: ErrorKind::Empty,
                detail: None,
            }
        } else {
            HumanizedError {
                title: "Не удалось выполнить операцию".into(),
                message: redacted.chars().take(140).collect(),
                kind: ErrorKind::Generic,
                detail: None,
            }
        }
    }
}

// =========================================================================
// ExternalConflictGuard + RunningApp sanitizer
// =========================================================================

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConflictKind {
    Process,
    Service,
    Adapter,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub image_name: String,
    pub executable_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInfo {
    pub name: String,
    pub state: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdapterInfo {
    pub name: String,
    pub display_name: String,
    pub is_up: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictMatch {
    pub kind: ConflictKind,
    pub label: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ConflictReport {
    pub conflicts: Vec<ConflictMatch>,
}

impl ConflictReport {
    pub fn has_conflict(&self) -> bool {
        !self.conflicts.is_empty()
    }

    pub fn to_user_message(&self, action_label: &str) -> String {
        if self.conflicts.is_empty() {
            return String::new();
        }
        let mut distinct = Vec::new();
        let mut seen = BTreeSet::new();
        for c in &self.conflicts {
            if seen.insert(c.label.as_str()) {
                distinct.push(c.label.as_str());
            }
        }
        let shown: Vec<&str> = distinct.iter().copied().take(3).collect();
        let extra = distinct.len().saturating_sub(3);
        let suffix = if extra > 0 {
            format!(" (+{extra})")
        } else {
            String::new()
        };
        format!(
            "Не удалось запустить {action_label}: обнаружен конфликт ({}{suffix}). Закройте сторонний VPN/Zapret.",
            shown.join(", ")
        )
    }
}

const INSTALLER_NOISE_TOKENS: &[&str] = &[
    "setup",
    "installer",
    "uninstall",
    "updater",
    "update",
    "crashpad",
    "helper_update",
];

fn is_installer_noise(lower: &str) -> bool {
    INSTALLER_NOISE_TOKENS.iter().any(|t| lower.contains(t))
}

fn match_conflict_process(lower: &str) -> Option<&'static str> {
    let exe = lower.ends_with(".exe") && !is_installer_noise(lower);
    match lower {
        "happ.exe" | "happ-client.exe" | "tun2proxy-bin.exe" | "antifilter.exe" if exe => {
            Some("Happ")
        }
        n if exe && n.starts_with("methminevpn") => Some("MethmineVPN"),
        n if exe && (n == "lumen.exe" || n.starts_with("lumen-")) => Some("Lumen"),
        "v2rayn.exe" | "v2ray.exe" | "wv2ray.exe" | "xray.exe" | "wxray.exe" => {
            Some("v2rayN / Xray")
        }
        "nekoray.exe" | "nekobox.exe" | "nekobox_core.exe" | "throne.exe" | "thronecore.exe" => {
            Some("NekoRay / NekoBox / Throne")
        }
        n if exe
            && (n == "clash.exe"
                || n.starts_with("clash-verge")
                || n.starts_with("clash-meta")
                || n.starts_with("clash-party")
                || n.starts_with("clash-nyanpasu")
                || n.starts_with("verge-mihomo")
                || n.starts_with("mihomo")
                || n.starts_with("flclash")) =>
        {
            Some("Clash / Mihomo")
        }
        n if exe && n.starts_with("hiddify") => Some("Hiddify"),
        n if exe
            && (n.starts_with("sing-box") || n == "karing.exe" || n == "karingservice.exe") =>
        {
            Some("sing-box / Karing")
        }
        "citrus.exe" => Some("сторонний Citrus"),
        "vkturn-client.exe" => Some("сторонний vkturn-client"),
        n if exe
            && (n == "amneziavpn.exe"
                || n == "amneziawg.exe"
                || (n.starts_with("amneziavpn-") && !n.contains("service"))) =>
        {
            Some("AmneziaVPN / AmneziaWG")
        }
        "openvpn.exe" | "openvpn-gui.exe" => Some("OpenVPN"),
        n if exe && (n == "ss-local.exe" || n.starts_with("shadowsocks")) => Some("Shadowsocks"),
        n if exe && n.starts_with("outline") => Some("Outline"),
        "protonvpn.exe" | "protonvpn.client.exe" | "protonvpn.wireguardservice.exe" => {
            Some("ProtonVPN")
        }
        "mullvad-vpn.exe" | "mullvad.exe" => Some("Mullvad VPN"),
        n if exe && n.starts_with("psiphon") => Some("Psiphon"),
        "proxifier.exe" => Some("Proxifier"),
        "goodbyedpi.exe" => Some("GoodbyeDPI"),
        n if exe && (n == "ciadpi.exe" || n.starts_with("byedpi")) => Some("ByeDPI"),
        "winws.exe" | "winws2.exe" => Some("сторонний Zapret"),
        _ => None,
    }
}

static ADAPTER_PATTERNS: LazyLock<Vec<(&'static str, Regex)>> = LazyLock::new(|| {
    vec![
        ("Wintun", Regex::new(r"(?i)\bwintun\b").unwrap()),
        ("sing-tun", Regex::new(r"(?i)\bsing[-_]?tun\b").unwrap()),
        ("Mihomo", Regex::new(r"(?i)\bmihomo\b").unwrap()),
        ("Clash", Regex::new(r"(?i)\bclash\b").unwrap()),
        ("Happ", Regex::new(r"(?i)\bhapp\b").unwrap()),
        ("NekoBox", Regex::new(r"(?i)\bnekobox\b").unwrap()),
        ("Hiddify", Regex::new(r"(?i)\bhiddify\b").unwrap()),
        ("Amnezia", Regex::new(r"(?i)\bamnezia").unwrap()),
        ("WireGuard", Regex::new(r"(?i)\bwireguard\b").unwrap()),
        ("Outline", Regex::new(r"(?i)\boutline\b").unwrap()),
        ("ProtonVPN", Regex::new(r"(?i)\bproton(?:vpn)?\b").unwrap()),
        ("Mullvad", Regex::new(r"(?i)\bmullvad\b").unwrap()),
        ("TAP-Windows", Regex::new(r"(?i)\btap-windows\b").unwrap()),
        ("Cloudflare WARP", Regex::new(r"(?i)\bwarp\b").unwrap()),
    ]
});

static SC_STATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^STATE\s*:\s*(\d+)\s+(\S+)").expect("valid sc state regex")
});
static SC_FALLBACK_STATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[A-Z_]+\s*:\s*([234])\s+(START_PENDING|STOP_PENDING|RUNNING)")
        .expect("valid sc fallback regex")
});
static TASKLIST_ROW_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"^"([^"]+)","(\d+)""#).expect("valid tasklist regex"));
static WARP_CONNECTED_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\bconnected\b").expect("valid warp regex"));

pub struct ExternalConflictGuard;

impl ExternalConflictGuard {
    pub fn normalize_dir_prefix(raw: &str) -> String {
        let norm = raw
            .trim()
            .replace('/', "\\")
            .to_lowercase();
        let trimmed = norm.trim_end_matches('\\');
        if trimmed.is_empty() {
            String::new()
        } else {
            format!("{trimmed}\\")
        }
    }

    pub fn is_own_path(exe_path: &str, normalized_dirs: &BTreeSet<String>) -> bool {
        if exe_path.trim().is_empty() || normalized_dirs.is_empty() {
            return false;
        }
        let norm = exe_path.trim().replace('/', "\\").to_lowercase();
        normalized_dirs
            .iter()
            .any(|p| !p.is_empty() && norm.starts_with(p))
    }

    pub fn is_own_astat_adapter(name: &str, display_name: &str) -> bool {
        let n = name.trim().to_lowercase();
        let d = display_name.trim().to_lowercase();
        n == "astat" || d == "astat" || d.starts_with("astat ") || d.starts_with("astat-")
    }

    pub fn is_active_service_state(raw_state: &str) -> bool {
        let u = raw_state.trim().to_ascii_uppercase();
        matches!(u.as_str(), "RUNNING" | "START_PENDING" | "STOP_PENDING" | "2" | "3" | "4")
            || u.contains("RUNNING")
            || u.contains("START_PENDING")
            || u.contains("STOP_PENDING")
    }

    pub fn evaluate_conflicts(
        processes: &[ProcessInfo],
        services: &[ServiceInfo],
        adapters: &[AdapterInfo],
        own_pids: &BTreeSet<u32>,
        own_root_dirs: &BTreeSet<String>,
        own_zapret_active: bool,
        warp_tunnel_active: bool,
    ) -> ConflictReport {
        let normalized_dirs: BTreeSet<String> = own_root_dirs
            .iter()
            .map(|d| Self::normalize_dir_prefix(d))
            .filter(|d| !d.is_empty())
            .collect();
        let mut found: BTreeMap<String, ConflictMatch> = BTreeMap::new();

        for proc_info in processes {
            if own_pids.contains(&proc_info.pid) {
                continue;
            }
            if Self::is_own_path(&proc_info.executable_path, &normalized_dirs) {
                continue;
            }
            let lower = proc_info
                .image_name
                .trim()
                .to_lowercase()
                .rsplit(['\\', '/'])
                .next()
                .unwrap_or("")
                .to_owned();
            if lower.is_empty() {
                continue;
            }
            if let Some(label) = match_conflict_process(&lower) {
                let key = format!("proc:{label}");
                found.entry(key).or_insert_with(|| ConflictMatch {
                    kind: ConflictKind::Process,
                    label: label.into(),
                    detail: format!("{lower} (pid={})", proc_info.pid),
                });
            }
        }

        if warp_tunnel_active {
            found
                .entry("proc:Cloudflare WARP".into())
                .or_insert_with(|| ConflictMatch {
                    kind: ConflictKind::Process,
                    label: "Cloudflare WARP".into(),
                    detail: "warp-cli connected".into(),
                });
        }

        for svc in services {
            if !Self::is_active_service_state(&svc.state) {
                continue;
            }
            let svc_name = svc.name.trim();
            let lower = svc_name.to_lowercase();
            if lower.starts_with("wireguardtunnel$") {
                found
                    .entry(format!("svc:WireGuard:{lower}"))
                    .or_insert_with(|| ConflictMatch {
                        kind: ConflictKind::Service,
                        label: "WireGuard".into(),
                        detail: format!("{svc_name} ({})", svc.state),
                    });
            } else if lower == "methminevpntunnel" {
                found
                    .entry("svc:MethmineVPN".into())
                    .or_insert_with(|| ConflictMatch {
                        kind: ConflictKind::Service,
                        label: "MethmineVPN".into(),
                        detail: format!("{svc_name} ({})", svc.state),
                    });
            } else if !own_zapret_active && (lower == "windivert" || lower == "windivert14") {
                found
                    .entry(format!("svc:{lower}"))
                    .or_insert_with(|| ConflictMatch {
                        kind: ConflictKind::Service,
                        label: "WinDivert".into(),
                        detail: format!("{svc_name} ({})", svc.state),
                    });
            }
        }

        for adapter in adapters {
            if !adapter.is_up || Self::is_own_astat_adapter(&adapter.name, &adapter.display_name) {
                continue;
            }
            let combined = format!("{} {}", adapter.name, adapter.display_name);
            if let Some((label, _)) = ADAPTER_PATTERNS
                .iter()
                .find(|(_, rx)| rx.is_match(&combined))
            {
                found
                    .entry(format!("net:{label}"))
                    .or_insert_with(|| ConflictMatch {
                        kind: ConflictKind::Adapter,
                        label: (*label).into(),
                        detail: if adapter.display_name.trim().is_empty() {
                            adapter.name.clone()
                        } else {
                            adapter.display_name.clone()
                        },
                    });
            }
        }

        ConflictReport {
            conflicts: found.into_values().collect(),
        }
    }

    pub fn parse_sc_query_output(output: &str) -> Vec<ServiceInfo> {
        let mut out = Vec::new();
        let mut current: Option<String> = None;
        for raw_line in output.lines() {
            let line = raw_line.trim();
            if line.get(..13).is_some_and(|p| p.eq_ignore_ascii_case("SERVICE_NAME:")) {
                let name = line.get(13..).unwrap_or("").trim();
                current = if name.is_empty() {
                    None
                } else {
                    Some(name.to_owned())
                };
            } else if let Some(ref svc_name) = current {
                if let Some(caps) = SC_STATE_RE
                    .captures(line)
                    .or_else(|| SC_FALLBACK_STATE_RE.captures(line))
                {
                    out.push(ServiceInfo {
                        name: svc_name.clone(),
                        state: caps[2].to_ascii_uppercase(),
                    });
                    current = None;
                } else if line.contains("STOPPED") {
                    out.push(ServiceInfo {
                        name: svc_name.clone(),
                        state: "STOPPED".into(),
                    });
                    current = None;
                }
            }
        }
        out
    }

    pub fn parse_tasklist_csv(output: &str) -> Vec<ProcessInfo> {
        let mut out = Vec::new();
        for raw in output.lines() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            if let Some(caps) = TASKLIST_ROW_RE.captures(line)
                && let Ok(pid) = caps[2].parse::<u32>()
                && pid > 0
            {
                out.push(ProcessInfo {
                    pid,
                    image_name: caps[1].trim().to_owned(),
                    executable_path: String::new(),
                });
            }
        }
        out
    }

    pub fn merge_processes(
        handle_procs: &[ProcessInfo],
        tasklist_procs: &[ProcessInfo],
    ) -> Vec<ProcessInfo> {
        let mut by_pid: BTreeMap<u32, ProcessInfo> = BTreeMap::new();
        for p in handle_procs {
            if p.pid == 0 {
                continue;
            }
            match by_pid.get(&p.pid) {
                None => {
                    by_pid.insert(p.pid, p.clone());
                }
                Some(prev) if prev.executable_path.is_empty() && !p.executable_path.is_empty() => {
                    by_pid.insert(p.pid, p.clone());
                }
                _ => {}
            }
        }
        for t in tasklist_procs {
            if t.pid == 0 {
                continue;
            }
            match by_pid.get_mut(&t.pid) {
                None => {
                    by_pid.insert(t.pid, t.clone());
                }
                Some(prev) if prev.image_name.is_empty() && !t.image_name.is_empty() => {
                    prev.image_name = t.image_name.clone();
                }
                _ => {}
            }
        }
        by_pid.into_values().collect()
    }

    pub fn parse_warp_cli_connected(output: &str) -> bool {
        let lower = output.to_lowercase();
        (lower.contains("status update: connected")
            || lower.contains("status update: connecting")
            || WARP_CONNECTED_RE.is_match(&lower))
            && !lower.contains("disconnected")
    }

    /// Best-effort live scan of processes, active services, and WinDivert. Never panics.
    pub fn scan_live(
        own_pids: &BTreeSet<u32>,
        own_root_dirs: &BTreeSet<PathBuf>,
        own_zapret_active: bool,
    ) -> ConflictReport {
        let mut pids = own_pids.clone();
        pids.insert(std::process::id());

        let processes = collect_tasklist_processes();
        let has_warp_svc = processes
            .iter()
            .any(|p| p.image_name.eq_ignore_ascii_case("warp-svc.exe"));
        let warp_active = if has_warp_svc {
            check_warp_connected()
        } else {
            false
        };
        let services = collect_live_services();
        let dir_strings: BTreeSet<String> = own_root_dirs
            .iter()
            .map(|p| {
                fs::canonicalize(p)
                    .unwrap_or_else(|_| p.clone())
                    .to_string_lossy()
                    .trim_start_matches(r"\\?\")
                    .to_owned()
            })
            .collect();
        // Adapter inspection via `netsh` is intentionally avoided to prevent slow hangs;
        // WinDivert / WireGuard services + tasklist catch active external VPNs reliably.
        Self::evaluate_conflicts(
            &processes,
            &services,
            &[],
            &pids,
            &dir_strings,
            own_zapret_active,
            warp_active,
        )
    }
}

const PROCESS_NOISE_NAMES: &[&str] = &[
    "idle",
    "system",
    "registry",
    "memory compression",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "winlogon.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "dwm.exe",
    "fontdrvhost.exe",
    "conhost.exe",
    "sihost.exe",
    "taskhostw.exe",
    "ctfmon.exe",
    "dllhost.exe",
    "audiodg.exe",
    "spoolsv.exe",
    "wlanext.exe",
    "searchindexer.exe",
    "securityhealthservice.exe",
    "msmpeng.exe",
    "werfault.exe",
    "unsecapp.exe",
    "wmiprvse.exe",
    "tiworker.exe",
    "trustedinstaller.exe",
    "runtimebroker.exe",
    "applicationframehost.exe",
    "shellexperiencehost.exe",
    "startmenuexperiencehost.exe",
    "searchhost.exe",
    "textinputhost.exe",
    "lockapp.exe",
];

const PROTECTED_CORE_EXE_NAMES: &[&str] = &[
    "astat.exe",
    "astat-windows-native.exe",
    "astat_service.exe",
    "citrus.exe",
    "vkturn-client.exe",
    "winws2.exe",
    "winws.exe",
    "wininet-refresh.exe",
];

static SAFE_EXE_BASENAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._()\-]{1,128}$").expect("valid exe regex"));

pub fn sanitize_running_process_entries<'a>(
    raw_executables: impl IntoIterator<Item = &'a str>,
) -> Vec<RunningAppEntry> {
    let mut dedup: BTreeMap<String, RunningAppEntry> = BTreeMap::new();
    for raw in raw_executables {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.contains("..") {
            continue;
        }
        let base = trimmed
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or("")
            .trim();
        if base.is_empty() || !base.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        if !SAFE_EXE_BASENAME_RE.is_match(base) {
            continue;
        }
        let lower = base.to_ascii_lowercase();
        if PROCESS_NOISE_NAMES.contains(&lower.as_str()) {
            continue;
        }
        dedup.entry(lower.clone()).or_insert_with(|| RunningAppEntry {
            exe_name: base.to_owned(),
            is_protected_core: PROTECTED_CORE_EXE_NAMES.contains(&lower.as_str()),
        });
    }
    let mut entries: Vec<RunningAppEntry> = dedup.into_values().collect();
    entries.sort_by(|a, b| {
        a.is_protected_core
            .cmp(&b.is_protected_core)
            .then_with(|| a.exe_name.to_lowercase().cmp(&b.exe_name.to_lowercase()))
    });
    entries
}

pub fn enumerate_running_desktop_apps() -> Vec<RunningAppEntry> {
    let procs = collect_tasklist_processes();
    sanitize_running_process_entries(procs.iter().map(|p| p.image_name.as_str()))
}

fn system32_exe(name: &str) -> PathBuf {
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Windows".into());
    PathBuf::from(root).join("System32").join(name)
}

#[cfg(windows)]
fn run_command_bounded(exe: &Path, args: &[&str], timeout: Duration, max_bytes: usize) -> Option<(i32, String)> {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let mut child = Command::new(exe)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::with_capacity(max_bytes.min(8192));
        let mut chunk = [0u8; 4096];
        while let Ok(n) = stdout.read(&mut chunk) {
            if n == 0 {
                break;
            }
            let remain = max_bytes.saturating_sub(buf.len());
            if remain == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n.min(remain)]);
        }
        buf
    });
    let deadline = std::time::Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break Some(st),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    }?;
    let bytes = reader.join().ok()?;
    Some((status.code().unwrap_or(-1), String::from_utf8_lossy(&bytes).into_owned()))
}

#[cfg(not(windows))]
fn run_command_bounded(_exe: &Path, _args: &[&str], _timeout: Duration, _max_bytes: usize) -> Option<(i32, String)> {
    None
}

fn collect_tasklist_processes() -> Vec<ProcessInfo> {
    let exe = system32_exe("tasklist.exe");
    let Some((_, out)) = run_command_bounded(&exe, &["/FO", "CSV", "/NH"], Duration::from_millis(2500), 2 * 1024 * 1024) else {
        return Vec::new();
    };
    ExternalConflictGuard::parse_tasklist_csv(&out)
}

fn collect_live_services() -> Vec<ServiceInfo> {
    let sc = system32_exe("sc.exe");
    let mut out = Vec::new();
    for args in [
        &["query", "type=", "service", "state=", "active"][..],
        &["query", "WinDivert"][..],
        &["query", "WinDivert14"][..],
    ] {
        if let Some((_, text)) = run_command_bounded(&sc, args, Duration::from_millis(2000), 1024 * 1024) {
            out.extend(ExternalConflictGuard::parse_sc_query_output(&text));
        }
    }
    out
}

fn check_warp_connected() -> bool {
    let pf = std::env::var("ProgramFiles")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| r"C:\Program Files".into());
    let warp_cli = PathBuf::from(pf)
        .join("Cloudflare")
        .join("Cloudflare WARP")
        .join("warp-cli.exe");
    if !AssetIntegrity::is_regular_non_reparse_file(&warp_cli) {
        return false;
    }
    let Some((code, text)) = run_command_bounded(&warp_cli, &["status"], Duration::from_millis(1500), 64 * 1024) else {
        return false;
    };
    code == 0 && ExternalConflictGuard::parse_warp_cli_connected(&text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn backup_crypto_round_trip_and_layout() {
        let pt = br#"{"subscriptions":[],"selectedNodeId":"ams"}"#;
        let container = BackupCrypto::encrypt_with_iterations(pt, "StrongPass123!", 100_000)
            .expect("encrypt should succeed");
        assert_eq!(&container[0..9], b"ASTATBAK1");
        assert_eq!(container[9], 0x01);
        let iters = u32::from_be_bytes([container[10], container[11], container[12], container[13]]);
        assert_eq!(iters, 100_000);
        assert_eq!(container.len(), BackupCrypto::HEADER_LEN + pt.len() + BackupCrypto::TAG_LEN);

        let dec = BackupCrypto::decrypt(&container, "StrongPass123!").expect("decrypt should succeed");
        assert_eq!(dec, pt);

        // Wrong password must fail.
        assert!(matches!(
            BackupCrypto::decrypt(&container, "WrongPass12345!"),
            Err(BackupError::BadPasswordOrTag)
        ));

        // Tampered header (AAD) must fail.
        let mut tampered = container.clone();
        tampered[15] ^= 0x01;
        assert!(BackupCrypto::decrypt(&tampered, "StrongPass123!").is_err());

        // Short passphrase rejected.
        assert!(matches!(
            BackupCrypto::encrypt(pt, "short"),
            Err(BackupError::PassphraseTooShort(10))
        ));
    }

    #[test]
    fn ed25519_verify_and_tamper_reject() {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let signing = SigningKey::from_bytes(&seed);
        let pub_b64 = BASE64_STD.encode(signing.verifying_key().to_bytes());
        let msg = br#"{"version":"7.0.1","sha256":"deadbeef"}"#;
        let sig = signing.sign(msg);
        let sig_b64 = BASE64_STD.encode(sig.to_bytes());

        assert!(Ed25519Verifier::verify_base64(msg, &sig_b64, &pub_b64));
        assert!(!Ed25519Verifier::verify_base64(b"tampered", &sig_b64, &pub_b64));
        assert!(!Ed25519Verifier::verify_base64(msg, "not-b64!!", &pub_b64));
        assert!(is_allowed_update_url(
            "https://api.github.com/repos/TheFunder/ASTAT/releases/latest",
            true
        ));
        assert!(!is_allowed_update_url("https://evil.example/foo", true));
        assert!(is_newer_semver("v7.0.1", "7.0.0"));
        assert!(!is_newer_semver("7.0.0", "7.0.0"));
        assert!(!is_newer_semver("7.1.0-beta.1", "7.0.0"));
        // Reject non-numeric semver segments cleanly.
        assert!(!is_newer_semver("7.foo.1", "7.0.0"));
        assert!(!is_newer_semver("7..1", "7.0.0"));
        assert!(!is_newer_semver("v7.1.a", "7.0.0"));
    }

    #[test]
    fn release_manifest_enforces_tag_counter_sha256_and_sig() {
        let mut seed = [0u8; 32];
        rand::rng().fill_bytes(&mut seed);
        let signing = SigningKey::from_bytes(&seed);
        let pub_b64 = BASE64_STD.encode(signing.verifying_key().to_bytes());
        let sha = "a".repeat(64);
        let sign_msg = |m: &str| BASE64_STD.encode(signing.sign(m.as_bytes()).to_bytes());

        let valid = format!(r#"{{"version":"7.0.2","counter":5,"sha256":"{sha}"}}"#);
        let sig = sign_msg(&valid);
        let ok = verify_release_manifest(&valid, &sig, "v7.0.2", 5, &pub_b64).expect("same counter ok");
        assert_eq!(ok.version, "7.0.2");
        assert_eq!(ok.counter, 5);
        assert_eq!(ok.sha256, sha);

        // Missing/empty signature fails closed.
        assert!(matches!(
            verify_release_manifest(&valid, "", "v7.0.2", 0, &pub_b64),
            Err(UpdateError::BadSignature)
        ));
        // Version mismatch fails closed.
        assert!(matches!(
            verify_release_manifest(&valid, &sig, "v7.0.3", 0, &pub_b64),
            Err(UpdateError::ManifestVersionMismatch)
        ));
        // Anti-downgrade counter check.
        assert!(matches!(
            verify_release_manifest(&valid, &sig, "v7.0.2", 6, &pub_b64),
            Err(UpdateError::DowngradeDetected)
        ));
        // Missing / invalid SHA-256 fails closed.
        let no_sha = r#"{"version":"7.0.2","counter":5,"sha256":""}"#;
        let no_sha_sig = sign_msg(no_sha);
        assert!(matches!(
            verify_release_manifest(no_sha, &no_sha_sig, "v7.0.2", 0, &pub_b64),
            Err(UpdateError::MissingSha256)
        ));
        // Assets map SHA-256 also accepted.
        let assets_manifest = format!(
            r#"{{"version":"7.0.2","counter":6,"assets":{{"setup.exe":{{"sha256":"{sha}"}}}}}}"#
        );
        let assets_sig = sign_msg(&assets_manifest);
        assert!(verify_release_manifest(&assets_manifest, &assets_sig, "v7.0.2", 5, &pub_b64).is_ok());
    }

    #[test]
    fn asset_integrity_manifest_and_verify() {
        let tmp = std::env::temp_dir().join(format!("astat-integrity-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let file = tmp.join("sample.bin");
        fs::write(&file, b"hello astat").unwrap();
        let digest = AssetIntegrity::sha256_hex(&file).unwrap();
        let manifest_txt = format!("# comment\n{digest}  core/sample.bin\n");
        let manifest = AssetIntegrity::parse_manifest_text(&manifest_txt).unwrap();
        assert!(AssetIntegrity::verify_file("core/sample.bin", &file, &manifest).is_ok());
        assert!(AssetIntegrity::verify_file("core/missing.bin", &file, &manifest).is_err());

        fs::write(&file, b"tampered!!").unwrap();
        assert!(matches!(
            AssetIntegrity::verify_file("core/sample.bin", &file, &manifest),
            Err(IntegrityError::HashMismatch(_))
        ));

        assert!(AssetIntegrity::normalize_relative_path("../evil").is_err());
        assert!(AssetIntegrity::normalize_relative_path("C:/Windows/System32").is_err());
        assert!(AssetIntegrity::load_bundled_manifest().unwrap().contains_key("core/astat_service.exe"));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn redact_sensitive_strips_uris_tokens_and_uuids() {
        let raw = "err vless://secret-id@host:443?pbk=abcdef#NL uuid=12345678-1234-1234-1234-123456789abc Bearer myTok123 password=hunter2";
        let clean = redact_sensitive(raw);
        assert!(!clean.contains("secret-id"));
        assert!(!clean.contains("12345678-1234-1234-1234-123456789abc"));
        assert!(!clean.contains("myTok123"));
        assert!(!clean.contains("hunter2"));
        assert!(clean.contains("[REDACTED]"));
        assert!(clean.contains("[UUID]"));
    }

    #[test]
    fn conflict_guard_and_parsers() {
        let procs = vec![
            ProcessInfo {
                pid: 100,
                image_name: "citrus.exe".into(),
                executable_path: r"C:\Program Files\ASTAT\core\citrus.exe".into(),
            },
            ProcessInfo {
                pid: 200,
                image_name: "xray.exe".into(),
                executable_path: r"C:\Other\xray.exe".into(),
            },
        ];
        let own_dirs = BTreeSet::from([r"C:\Program Files\ASTAT".to_owned()]);
        let report = ExternalConflictGuard::evaluate_conflicts(
            &procs,
            &[],
            &[],
            &BTreeSet::new(),
            &own_dirs,
            false,
            false,
        );
        assert!(report.has_conflict());
        assert_eq!(report.conflicts.len(), 1);
        assert_eq!(report.conflicts[0].label, "v2rayN / Xray");

        let sc = "SERVICE_NAME: WinDivert\n        TYPE : 1  KERNEL_DRIVER\n        STATE : 4  RUNNING\n";
        let parsed = ExternalConflictGuard::parse_sc_query_output(sc);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "WinDivert");
        assert!(ExternalConflictGuard::is_active_service_state(&parsed[0].state));

        // Localized Cyrillic output where byte 13 splits a UTF-8 char must not panic.
        let ru_sc = "ИМЯ_СЛУЖБЫ: ТестСервис\n        СОСТОЯНИЕ : 4  RUNNING\n";
        assert!(ExternalConflictGuard::parse_sc_query_output(ru_sc).is_empty());
    }
}
