//! Windows DPAPI encryption/decryption wrapper, 100% byte-compatible with
//! `WindowsDpapiStorage.kt` (`ASTAT-DPAPI-V1:<standard-base64>`, CurrentUser scope,
//! zero optional entropy, `CRYPTPROTECT_UI_FORBIDDEN`).
//!
//! Uses Win32 `CryptProtectData` / `CryptUnprotectData` directly in-process (zero PowerShell,
//! zero temp files). Fail-closed: NEVER falls back to plaintext on error.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STD;
use thiserror::Error;

pub const HEADER_PREFIX: &str = "ASTAT-DPAPI-V1:";
const MAX_PAYLOAD_BYTES: usize = 24 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum DpapiError {
    #[error("DPAPI недоступен на данной платформе")]
    UnsupportedPlatform,
    #[error("Пустые или повреждённые данные DPAPI")]
    InvalidInput,
    #[error("Данные DPAPI превышают допустимый размер")]
    TooLarge,
    #[error("Ошибка декодирования Base64 DPAPI")]
    InvalidBase64,
    #[error("Ошибка декодирования UTF-8 после расшифровки DPAPI")]
    InvalidUtf8,
    #[error("Сбой вызова Win32 DPAPI: {0}")]
    Win32(u32),
}

#[inline]
pub fn is_encrypted(raw: &str) -> bool {
    raw.starts_with(HEADER_PREFIX)
}

/// Best-effort volatile zeroization of sensitive memory buffers.
#[inline]
pub fn secure_zero(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid aligned mutable reference within `buf`.
        unsafe { std::ptr::write_volatile(b, 0) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

#[cfg(windows)]
pub fn protect_utf8(plaintext: &str) -> Result<String, DpapiError> {
    if plaintext.is_empty() {
        return Err(DpapiError::InvalidInput);
    }
    if plaintext.len() > MAX_PAYLOAD_BYTES {
        return Err(DpapiError::TooLarge);
    }
    let encrypted = protect_bytes(plaintext.as_bytes())?;
    let encoded = BASE64_STD.encode(&encrypted);
    Ok(format!("{HEADER_PREFIX}{encoded}"))
}

#[cfg(windows)]
pub fn protect_bytes(plaintext: &[u8]) -> Result<Vec<u8>, DpapiError> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData,
    };

    if plaintext.is_empty() {
        return Err(DpapiError::InvalidInput);
    }
    if plaintext.len() > MAX_PAYLOAD_BYTES {
        return Err(DpapiError::TooLarge);
    }
    let cb_data = u32::try_from(plaintext.len()).map_err(|_| DpapiError::TooLarge)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: plaintext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    // Matches .NET ProtectedData.Protect(bytes, null, DataProtectionScope.CurrentUser) byte-for-byte.
    // SAFETY: `in_blob` points to valid memory for the duration of the call; `out_blob` is freed via LocalFree.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if let Err(err) = ok {
        return Err(DpapiError::Win32(err.code().0 as u32));
    }
    if out_blob.pbData.is_null() || out_blob.cbData == 0 {
        return Err(DpapiError::Win32(0));
    }
    // SAFETY: Win32 guarantees `out_blob.pbData` holds `cbData` readable bytes allocated by LocalAlloc.
    let result = unsafe {
        let slice = std::slice::from_raw_parts(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut core::ffi::c_void)));
        vec
    };
    Ok(result)
}

#[cfg(windows)]
pub fn unprotect_bytes(ciphertext: &[u8]) -> Result<Vec<u8>, DpapiError> {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Cryptography::{
        CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptUnprotectData,
    };

    if ciphertext.is_empty() {
        return Err(DpapiError::InvalidInput);
    }
    if ciphertext.len() > MAX_PAYLOAD_BYTES * 2 {
        return Err(DpapiError::TooLarge);
    }
    let cb_data = u32::try_from(ciphertext.len()).map_err(|_| DpapiError::TooLarge)?;
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: cb_data,
        pbData: ciphertext.as_ptr() as *mut u8,
    };
    let mut out_blob = CRYPT_INTEGER_BLOB::default();

    // SAFETY: `in_blob` is valid for the duration of the call; `out_blob` is wiped and freed with LocalFree.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if let Err(err) = ok {
        return Err(DpapiError::Win32(err.code().0 as u32));
    }
    if out_blob.pbData.is_null() {
        return Err(DpapiError::Win32(0));
    }
    let result = unsafe {
        let slice = std::slice::from_raw_parts_mut(out_blob.pbData, out_blob.cbData as usize);
        let vec = slice.to_vec();
        secure_zero(slice);
        let _ = LocalFree(Some(HLOCAL(out_blob.pbData as *mut core::ffi::c_void)));
        vec
    };
    Ok(result)
}

#[cfg(windows)]
pub fn unprotect_utf8(stored: &str) -> Result<String, DpapiError> {
    let Some(rest) = stored.strip_prefix(HEADER_PREFIX) else {
        return Ok(stored.to_owned());
    };
    let b64 = rest.trim();
    if b64.is_empty() {
        return Err(DpapiError::InvalidInput);
    }
    if b64.len() > MAX_PAYLOAD_BYTES * 3 {
        return Err(DpapiError::TooLarge);
    }
    let compact: String = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if compact.len() > MAX_PAYLOAD_BYTES * 2 {
        return Err(DpapiError::TooLarge);
    }
    let enc = BASE64_STD
        .decode(compact.as_bytes())
        .map_err(|_| DpapiError::InvalidBase64)?;
    let dec = unprotect_bytes(&enc)?;
    match String::from_utf8(dec) {
        Ok(s) => Ok(s),
        Err(err) => {
            let mut raw = err.into_bytes();
            secure_zero(&mut raw);
            Err(DpapiError::InvalidUtf8)
        }
    }
}

#[cfg(not(windows))]
pub fn protect_utf8(_plaintext: &str) -> Result<String, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub fn protect_bytes(_plaintext: &[u8]) -> Result<Vec<u8>, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub fn unprotect_bytes(_ciphertext: &[u8]) -> Result<Vec<u8>, DpapiError> {
    Err(DpapiError::UnsupportedPlatform)
}

#[cfg(not(windows))]
pub fn unprotect_utf8(stored: &str) -> Result<String, DpapiError> {
    if is_encrypted(stored) {
        Err(DpapiError::UnsupportedPlatform)
    } else {
        Ok(stored.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dpapi_round_trip_and_tamper_fails_closed() {
        let secret = r#"{"selectedNodeId":"ams","lanPassword":"synthetic-test-only-value"}"#;
        let enc = protect_utf8(secret).expect("CryptProtectData should succeed on Windows");
        assert!(is_encrypted(&enc));
        assert!(!enc.contains("synthetic-test-only-value"));

        let dec = unprotect_utf8(&enc).expect("CryptUnprotectData should succeed");
        assert_eq!(dec, secret);

        // Corrupt a payload byte -> must fail closed.
        let mut raw = BASE64_STD
            .decode(enc.strip_prefix(HEADER_PREFIX).unwrap())
            .unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 0xFF;
        let tampered = format!("{HEADER_PREFIX}{}", BASE64_STD.encode(&raw));
        assert!(unprotect_utf8(&tampered).is_err());

        // Empty ciphertext header -> must fail closed.
        assert!(unprotect_utf8(HEADER_PREFIX).is_err());
        assert!(protect_utf8("").is_err());
    }
}
