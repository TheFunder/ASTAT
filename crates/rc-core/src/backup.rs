//! Encrypted `.astatbak` backup export/import using PBKDF2-HMAC-SHA256 + AES-256-GCM (`ring`).
//! Interoperable wire format (big-endian, shared with Android `BackupCrypto.kt`):
//! `0..8`: ASCII `ASTATBAK1` (9 B) | `9`: version `0x01` (1 B) | `10..13`: iterations u32 BE (4 B)
//! `14..29`: salt (16 B) | `30..41`: nonce (12 B) | `42..`: ciphertext + 16 B GCM tag (`AAD = header[0..42]`).

use std::fs;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use ring::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::pbkdf2::{self, PBKDF2_HMAC_SHA256};

use crate::StoredConfig;
use crate::subs::atomic_write_bytes;

pub const BACKUP_MAGIC: &[u8; 9] = b"ASTATBAK1";
pub const BACKUP_FORMAT_VERSION: u8 = 0x01;
pub const BACKUP_ITERATIONS: u32 = 210_000;
const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 2_000_000;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const TAG_LEN: usize = 16;
const PREFIX_LEN: usize = BACKUP_MAGIC.len() + 1 + 4 + SALT_LEN; // 30 bytes (0..30)
const HEADER_LEN: usize = PREFIX_LEN + NONCE_LEN; // 42 bytes (0..42), passed as AAD
const MAX_BACKUP_BYTES: u64 = 16 * 1024 * 1024;
pub const MIN_PASSPHRASE_LEN: usize = 6;

fn derive_key(passphrase: &str, salt: &[u8], iterations: u32) -> Result<[u8; 32], String> {
    if passphrase.chars().count() < MIN_PASSPHRASE_LEN {
        return Err(format!(
            "Пароль резервной копии должен содержать не менее {MIN_PASSPHRASE_LEN} символов."
        ));
    }
    let iters = NonZeroU32::new(iterations)
        .filter(|n| n.get() >= MIN_ITERATIONS && n.get() <= MAX_ITERATIONS)
        .ok_or_else(|| "Недопустимые параметры шифрования резервной копии.".to_string())?;
    let mut key = [0u8; 32];
    pbkdf2::derive(
        PBKDF2_HMAC_SHA256,
        iters,
        salt,
        passphrase.as_bytes(),
        &mut key,
    );
    Ok(key)
}

pub fn encrypt_config(cfg: &StoredConfig, passphrase: &str) -> Result<Vec<u8>, String> {
    let plaintext = serde_json::to_vec(cfg)
        .map_err(|e| format!("Ошибка сериализации резервной копии: {e}"))?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut salt).map_err(|_| "Не удалось сгенерировать соль шифрования.".to_string())?;
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| "Не удалось сгенерировать nonce шифрования.".to_string())?;

    let key_bytes = derive_key(passphrase, &salt, BACKUP_ITERATIONS)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "Ошибка инициализации шифра AES-256-GCM.".to_string())?;
    let key = LessSafeKey::new(unbound);

    let mut header = Vec::with_capacity(HEADER_LEN);
    header.extend_from_slice(BACKUP_MAGIC);
    header.push(BACKUP_FORMAT_VERSION);
    header.extend_from_slice(&BACKUP_ITERATIONS.to_be_bytes());
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce_bytes);

    let mut in_out = plaintext;
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);
    key.seal_in_place_append_tag(nonce, Aad::from(&header), &mut in_out)
        .map_err(|_| "Ошибка шифрования резервной копии.".to_string())?;

    let mut out = Vec::with_capacity(HEADER_LEN + in_out.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&in_out);
    Ok(out)
}

pub fn decrypt_config(blob: &[u8], passphrase: &str) -> Result<StoredConfig, String> {
    if blob.len() < HEADER_LEN + TAG_LEN {
        return Err("Файл резервной копии повреждён или имеет неверный формат.".to_string());
    }
    if &blob[..BACKUP_MAGIC.len()] != BACKUP_MAGIC {
        return Err("Неизвестный формат резервной копии (ожидается .astatbak ASTATBAK1).".to_string());
    }
    if blob[BACKUP_MAGIC.len()] != BACKUP_FORMAT_VERSION {
        return Err("Неподдерживаемая версия формата резервной копии.".to_string());
    }
    let iter_bytes: [u8; 4] = blob[BACKUP_MAGIC.len() + 1..BACKUP_MAGIC.len() + 5]
        .try_into()
        .map_err(|_| "Повреждённый заголовок резервной копии.".to_string())?;
    let iterations = u32::from_be_bytes(iter_bytes);
    let salt = &blob[BACKUP_MAGIC.len() + 5..PREFIX_LEN];
    let nonce_bytes: [u8; NONCE_LEN] = blob[PREFIX_LEN..HEADER_LEN]
        .try_into()
        .map_err(|_| "Повреждённый nonce резервной копии.".to_string())?;
    let header = &blob[..HEADER_LEN];
    let mut ciphertext = blob[HEADER_LEN..].to_vec();

    let key_bytes = derive_key(passphrase, salt, iterations)?;
    let unbound = UnboundKey::new(&AES_256_GCM, &key_bytes)
        .map_err(|_| "Ошибка инициализации шифра AES-256-GCM.".to_string())?;
    let key = LessSafeKey::new(unbound);
    let nonce = Nonce::assume_unique_for_key(nonce_bytes);

    let plaintext = key
        .open_in_place(nonce, Aad::from(header), &mut ciphertext)
        .map_err(|_| "Неверный пароль или файл резервной копии повреждён.".to_string())?;
    serde_json::from_slice::<StoredConfig>(plaintext)
        .map_err(|_| "Содержимое резервной копии повреждено или несовместимо.".to_string())
}

fn normalize_export_path(raw: &str) -> Result<PathBuf, String> {
    let trimmed = raw.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("Укажите путь для сохранения резервной копии.".to_string());
    }
    let mut path = PathBuf::from(trimmed);
    let has_ext = path
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| e.eq_ignore_ascii_case("astatbak"));
    if !has_ext {
        let fname = path
            .file_name()
            .and_then(|n| n.to_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "Укажите имя файла для резервной копии.".to_string())?;
        path.set_file_name(format!("{fname}.astatbak"));
    }
    Ok(path)
}

pub fn export_backup_to_file(cfg: &StoredConfig, raw_path: &str, passphrase: &str) -> Result<PathBuf, String> {
    let target = normalize_export_path(raw_path)?;
    let blob = encrypt_config(cfg, passphrase)?;
    atomic_write_bytes(&target, &blob)?;
    Ok(target)
}

pub fn import_backup_from_file(raw_path: &str, passphrase: &str) -> Result<StoredConfig, String> {
    let trimmed = raw_path.trim().trim_matches('"');
    if trimmed.is_empty() {
        return Err("Укажите путь к файлу резервной копии.".to_string());
    }
    let path = Path::new(trimmed);
    let meta = fs::metadata(path).map_err(|_| "Файл резервной копии не найден.".to_string())?;
    if !meta.is_file() {
        return Err("Указанный путь не является файлом.".to_string());
    }
    if meta.len() > MAX_BACKUP_BYTES {
        return Err("Файл резервной копии слишком большой (макс. 16 МБ).".to_string());
    }
    let blob = fs::read(path).map_err(|_| "Не удалось прочитать файл резервной копии.".to_string())?;
    decrypt_config(&blob, passphrase)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrips_encrypted_backup_and_rejects_wrong_password_or_tamper() {
        let mut cfg = StoredConfig::default();
        cfg.settings.dns_preset = "quad9".to_string();
        cfg.settings.perf_profile = "throughput".to_string();

        let blob = encrypt_config(&cfg, "strong-pass-123").expect("encrypt");
        assert!(blob.starts_with(BACKUP_MAGIC));
        assert!(!String::from_utf8_lossy(&blob).contains("quad9"));

        let decoded = decrypt_config(&blob, "strong-pass-123").expect("decrypt");
        assert_eq!(decoded.settings.dns_preset, "quad9");
        assert_eq!(decoded.settings.perf_profile, "throughput");

        assert!(decrypt_config(&blob, "wrong-password").is_err());

        let mut tampered = blob.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x55;
        assert!(decrypt_config(&tampered, "strong-pass-123").is_err());

        let mut header_tamper = blob;
        header_tamper[15] ^= 0x01;
        assert!(decrypt_config(&header_tamper, "strong-pass-123").is_err());

        assert!(encrypt_config(&cfg, "short").is_err());
    }

    #[test]
    fn export_and_import_backup_file_atomically() {
        let dir = std::env::temp_dir().join(format!("astat-bak-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("profile");

        let mut cfg = StoredConfig::default();
        cfg.settings.adblock_enabled = true;
        let saved_path = export_backup_to_file(&cfg, target.to_str().unwrap(), "correct-horse-9")
            .expect("export");
        assert!(saved_path.to_string_lossy().ends_with(".astatbak"));

        let loaded = import_backup_from_file(saved_path.to_str().unwrap(), "correct-horse-9")
            .expect("import");
        assert!(loaded.settings.adblock_enabled);
        let _ = fs::remove_dir_all(&dir);
    }
}
