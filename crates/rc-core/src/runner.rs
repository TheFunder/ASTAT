use std::collections::VecDeque;
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;

use chrono::Local;
use parking_lot::Mutex;

use crate::win_sys::ProcessJob;
use crate::{LogEntry, LogLevel, ZapretPreset, paths};

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

const MAX_LOG_LINES: usize = 600;

pub type LogBuffer = Arc<Mutex<VecDeque<LogEntry>>>;

pub fn redact_sensitive(input: &str) -> String {
    let mut out = mask_proxy_uris(input);
    out = mask_http_userinfo(&out);
    out = mask_uuids(&out);
    out = mask_secret_kv(&out);
    out = mask_json_secrets(&out);
    out = mask_user_home_paths(&out);
    out = mask_ipv6(&out);
    out = mask_public_ipv4(&out);
    out
}

fn mask_proxy_uris(input: &str) -> String {
    const SCHEMES: &[&str] = &[
        "vless://",
        "hysteria2://",
        "hy2://",
        "trojan://",
        "ss://",
        "tuic://",
        "wireguard://",
        "wg://",
        "anytls://",
        "socks5://",
        "socks://",
    ];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next = SCHEMES
            .iter()
            .filter_map(|&scheme| lower.find(scheme).map(|idx| (idx, scheme)))
            .min_by_key(|&(idx, _)| idx);
        match next {
            Some((idx, scheme)) => {
                out.push_str(&rest[..idx]);
                let orig_scheme = &rest[idx..idx + scheme.len()];
                out.push_str(orig_scheme);
                out.push_str("[REDACTED]");
                let tail = &rest[idx + scheme.len()..];
                let end = tail
                    .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | ')'))
                    .unwrap_or(tail.len());
                rest = &tail[end..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

/// Redacts credentials embedded in `http://user:pass@host` / `https://user:pass@host` URLs
/// without mangling normal unauthenticated URLs.
fn mask_http_userinfo(input: &str) -> String {
    const SCHEMES: &[&str] = &["https://", "http://"];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next = SCHEMES
            .iter()
            .filter_map(|&scheme| lower.find(scheme).map(|idx| (idx, scheme)))
            .min_by_key(|&(idx, _)| idx);
        match next {
            Some((idx, scheme)) => {
                let end_scheme = idx + scheme.len();
                out.push_str(&rest[..end_scheme]);
                let tail = &rest[end_scheme..];
                let authority_end = tail
                    .find(|c: char| c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | '<' | '>' | ')'))
                    .unwrap_or(tail.len());
                let authority = &tail[..authority_end];
                if let Some(at_pos) = authority.rfind('@') {
                    out.push_str("[REDACTED]@");
                    out.push_str(&authority[at_pos + 1..]);
                } else {
                    out.push_str(authority);
                }
                rest = &tail[authority_end..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn mask_uuids(input: &str) -> String {
    let bytes = input.as_bytes();
    if bytes.len() < 36 {
        return input.to_string();
    }
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if i + 36 <= bytes.len() && is_uuid_at(&bytes[i..i + 36]) {
            out.push_str("[UUID]");
            i += 36;
        } else {
            let ch = input[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

fn is_uuid_at(slice: &[u8]) -> bool {
    if slice.len() != 36 {
        return false;
    }
    for (idx, &b) in slice.iter().enumerate() {
        if matches!(idx, 8 | 13 | 18 | 23) {
            if b != b'-' {
                return false;
            }
        } else if !b.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn mask_secret_kv(input: &str) -> String {
    const KEYS: &[&str] = &[
        "obfs-password=",
        "obfs_password=",
        "pre-shared-key=",
        "pre_shared_key=",
        "private-key=",
        "private_key=",
        "public-key=",
        "public_key=",
        "auth-str=",
        "short-id=",
        "password=",
        "username=",
        "secret=",
        "token=",
        "x-hwid=",
        "x-hwid: ",
        "uuid=",
        "auth=",
        "psk=",
        "pbk=",
        "sid=",
        "authorization: bearer ",
        "bearer ",
    ];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next = KEYS
            .iter()
            .filter_map(|&key| {
                let mut search_from = 0usize;
                while let Some(rel) = lower[search_from..].find(key) {
                    let idx = search_from + rel;
                    let boundary_ok = idx == 0
                        || !lower.as_bytes()[idx - 1].is_ascii_alphanumeric();
                    if boundary_ok {
                        return Some((idx, key));
                    }
                    search_from = idx + 1;
                }
                None
            })
            .min_by_key(|&(idx, _)| idx);
        match next {
            Some((idx, key)) => {
                let end_key = idx + key.len();
                out.push_str(&rest[..end_key]);
                out.push_str("[REDACTED]");
                let tail = &rest[end_key..];
                let end_val = tail
                    .find(|c: char| c.is_whitespace() || matches!(c, '&' | ',' | ';' | '"' | '\'' | '}' | ')' | '#'))
                    .unwrap_or(tail.len());
                rest = &tail[end_val..];
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn mask_json_secrets(input: &str) -> String {
    const JSON_KEYS: &[&str] = &[
        "\"password\"",
        "\"uuid\"",
        "\"secret\"",
        "\"token\"",
        "\"private-key\"",
        "\"private_key\"",
        "\"pre-shared-key\"",
        "\"public-key\"",
        "\"short-id\"",
        "\"obfs-password\"",
        "\"auth-str\"",
        "\"auth\"",
        "\"psk\"",
        "\"authorization\"",
        "\"x-hwid\"",
    ];
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while !rest.is_empty() {
        let lower = rest.to_ascii_lowercase();
        let next = JSON_KEYS
            .iter()
            .filter_map(|&key| lower.find(key).map(|idx| (idx, key)))
            .min_by_key(|&(idx, _)| idx);
        match next {
            Some((idx, key)) => {
                let after_key = idx + key.len();
                let tail = &rest[after_key..];
                let ws_len = tail.bytes().take_while(|b| b.is_ascii_whitespace()).count();
                if tail.as_bytes().get(ws_len) != Some(&b':') {
                    out.push_str(&rest[..after_key]);
                    rest = tail;
                    continue;
                }
                let after_colon_rel = ws_len + 1;
                let after_colon = &tail[after_colon_rel..];
                let ws2_len = after_colon.bytes().take_while(|b| b.is_ascii_whitespace()).count();
                let val_start = &after_colon[ws2_len..];
                if let Some(quoted) = val_start.strip_prefix('"') {
                    let mut end_q = 0usize;
                    let mut escaped = false;
                    for (i, b) in quoted.bytes().enumerate() {
                        if escaped {
                            escaped = false;
                        } else if b == b'\\' {
                            escaped = true;
                        } else if b == b'"' {
                            end_q = i;
                            break;
                        }
                    }
                    let closed = quoted.as_bytes().get(end_q) == Some(&b'"');
                    let consume = if closed { end_q + 1 } else { quoted.len() };
                    out.push_str(&rest[..after_key + after_colon_rel + ws2_len]);
                    out.push_str("\"[REDACTED]\"");
                    rest = &quoted[consume..];
                } else {
                    out.push_str(&rest[..after_key + after_colon_rel]);
                    rest = after_colon;
                }
            }
            None => {
                out.push_str(rest);
                break;
            }
        }
    }
    out
}

fn mask_user_home_paths(input: &str) -> String {
    let mut out = input.to_string();
    for (prefix, replacement) in [
        ("c:\\users\\", "C:\\Users\\[USER]\\"),
        ("c:/users/", "C:/Users/[USER]/"),
        ("/home/", "/home/[USER]/"),
    ] {
        let sep = if prefix.contains('\\') { '\\' } else { '/' };
        let mut built = String::with_capacity(out.len());
        let mut rest = out.as_str();
        while !rest.is_empty() {
            let lower = rest.to_ascii_lowercase();
            let Some(pos) = lower.find(prefix) else {
                built.push_str(rest);
                break;
            };
            built.push_str(&rest[..pos]);
            let after_prefix = &rest[pos + prefix.len()..];
            if let Some(user_end) = after_prefix.find(|c: char| c == sep || c.is_whitespace() || matches!(c, '"' | '\'' | ')')) {
                let user_seg = &after_prefix[..user_end];
                if !user_seg.is_empty() && user_seg != "[USER]" {
                    let delim = after_prefix[user_end..].chars().next();
                    if delim == Some(sep) {
                        built.push_str(replacement);
                        rest = &after_prefix[user_end + sep.len_utf8()..];
                        continue;
                    }
                    let trimmed = replacement.trim_end_matches(sep);
                    built.push_str(trimmed);
                    rest = &after_prefix[user_end..];
                    continue;
                }
            }
            built.push_str(&rest[pos..pos + prefix.len()]);
            rest = after_prefix;
        }
        out = built;
    }
    out
}

fn mask_ipv6(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        let can_start = (b.is_ascii_hexdigit() || b == b':')
            && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric());
        if can_start {
            let mut j = i;
            let mut colon_count = 0usize;
            while j < bytes.len() && (bytes[j].is_ascii_hexdigit() || bytes[j] == b':') {
                if bytes[j] == b':' {
                    colon_count += 1;
                }
                j += 1;
            }
            // Strip trailing single colon (e.g. `addr:` punctuation).
            let mut cand_end = j;
            while cand_end > i + 1 && bytes[cand_end - 1] == b':' && bytes.get(cand_end - 2) != Some(&b':') {
                cand_end -= 1;
                colon_count = colon_count.saturating_sub(1);
            }
            let cand = &input[i..cand_end];
            if colon_count >= 2 && cand.len() >= 3 {
                if let Ok(ip) = cand.parse::<std::net::Ipv6Addr>() {
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        out.push_str("[IPv6]");
                        i = cand_end;
                        continue;
                    }
                }
            }
            if j > i {
                out.push_str(&input[i..j]);
                i = j;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn mask_public_ipv4(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i].is_ascii_digit() && (i == 0 || !bytes[i - 1].is_ascii_alphanumeric()) {
            if let Some((octets, len)) = parse_ipv4_at(&bytes[i..]) {
                let after_ok = i + len == bytes.len() || !bytes[i + len].is_ascii_alphanumeric();
                if after_ok && !is_private_or_reserved_ipv4(octets) {
                    out.push_str(&format!("{}.{}.*.*", octets[0], octets[1]));
                    i += len;
                    continue;
                }
            }
        }
        let ch = input[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn parse_ipv4_at(slice: &[u8]) -> Option<([u8; 4], usize)> {
    let mut octets = [0u8; 4];
    let mut idx = 0;
    for (part, slot) in octets.iter_mut().enumerate() {
        if part > 0 {
            if slice.get(idx) != Some(&b'.') {
                return None;
            }
            idx += 1;
        }
        let start = idx;
        while idx < slice.len() && slice[idx].is_ascii_digit() && idx - start < 3 {
            idx += 1;
        }
        if idx == start {
            return None;
        }
        let s = std::str::from_utf8(&slice[start..idx]).ok()?;
        *slot = s.parse::<u8>().ok()?;
    }
    Some((octets, idx))
}

fn is_private_or_reserved_ipv4(ip: [u8; 4]) -> bool {
    ip[0] == 0
        || ip[0] == 10
        || ip[0] == 127
        || (ip[0] == 100 && (64..=127).contains(&ip[1]))
        || (ip[0] == 172 && (16..=31).contains(&ip[1]))
        || (ip[0] == 192 && ip[1] == 168)
        || (ip[0] == 198 && (ip[1] == 18 || ip[1] == 19))
        || (ip[0] == 169 && ip[1] == 254)
}

pub fn push_log(buf: &LogBuffer, source: &str, level: LogLevel, message: impl Into<String>) {
    let msg = redact_sensitive(&message.into());
    let mut guard = buf.lock();
    if let Some(last) = guard.back_mut() {
        if last.source == source && last.level == level {
            if last.message == msg {
                last.timestamp = Local::now().format("%H:%M:%S").to_string();
                last.message = format!("{msg} (×2)");
                return;
            }
            let prefix = format!("{msg} (×");
            if let Some(rest) = last.message.strip_prefix(&prefix) {
                if let Some(num_str) = rest.strip_suffix(')') {
                    if let Ok(n) = num_str.parse::<u32>() {
                        last.timestamp = Local::now().format("%H:%M:%S").to_string();
                        last.message = format!("{msg} (×{})", n + 1);
                        return;
                    }
                }
            }
        }
    }
    if guard.len() >= MAX_LOG_LINES {
        guard.pop_front();
    }
    guard.push_back(LogEntry {
        timestamp: Local::now().format("%H:%M:%S").to_string(),
        source: source.to_string(),
        level,
        message: msg,
    });
}

pub struct ProcessRunner {
    job: Arc<ProcessJob>,
    citrus: Option<Child>,
    zapret: Option<Child>,
    last_zapret_exit: Option<String>,
    logs: LogBuffer,
}

impl ProcessRunner {
    pub fn new(job: Arc<ProcessJob>, logs: LogBuffer) -> Self {
        Self {
            job,
            citrus: None,
            zapret: None,
            last_zapret_exit: None,
            logs,
        }
    }

    pub fn take_zapret_exit_reason(&mut self) -> Option<String> {
        self.last_zapret_exit.take()
    }

    pub fn is_citrus_running(&mut self) -> bool {
        if let Some(child) = self.citrus.as_mut() {
            match child.try_wait() {
                Ok(None) => return true,
                Ok(Some(_)) | Err(_) => {
                    self.citrus = None;
                    crate::win_sys::set_tracked_citrus_pid(0);
                }
            }
        }
        false
    }

    pub fn is_zapret_running(&mut self) -> bool {
        if let Some(child) = self.zapret.as_mut() {
            match child.try_wait() {
                Ok(None) => return true,
                Ok(Some(status)) => {
                    self.last_zapret_exit = Some(
                        status
                            .code()
                            .map(|c| format!("код {c}"))
                            .unwrap_or_else(|| "сигнал".to_string()),
                    );
                    self.zapret = None;
                    crate::win_sys::set_tracked_zapret_pid(0);
                }
                Err(e) => {
                    self.last_zapret_exit = Some(format!("ошибка ожидания: {e}"));
                    self.zapret = None;
                    crate::win_sys::set_tracked_zapret_pid(0);
                }
            }
        }
        false
    }

    pub fn start_citrus(&mut self, config_file: &Path) -> Result<(), String> {
        self.stop_citrus();
        let exe = paths::citrus_exe();
        let core_dir = paths::core_dir();
        if !exe.is_file() {
            let msg = format!("Ядро не найдено: {}", exe.to_string_lossy());
            push_log(&self.logs, "citrus", LogLevel::Error, &msg);
            return Err(msg);
        }
        if !config_file.is_file() {
            let msg = format!("Файл конфигурации не найден: {}", config_file.display());
            push_log(&self.logs, "citrus", LogLevel::Error, &msg);
            return Err(msg);
        }

        push_log(
            &self.logs,
            "citrus",
            LogLevel::Info,
            format!("Запуск Citrus ({})", config_file.display()),
        );

        let mut cmd = Command::new(&exe);
        cmd.arg("-d")
            .arg(&core_dir)
            .arg("-f")
            .arg(config_file)
            .current_dir(&core_dir)
            .env("GOGC", "50")
            .env("GOMEMLIMIT", "192MiB")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| {
            let msg = if e.raw_os_error() == Some(740) {
                "Для запуска ядра требуются права администратора".to_string()
            } else {
                redact_sensitive(&format!("Не удалось запустить citrus.exe: {e}"))
            };
            push_log(&self.logs, "citrus", LogLevel::Error, &msg);
            msg
        })?;

        if let Err(e) = self.job.assign(&child) {
            push_log(&self.logs, "sys", LogLevel::Warn, e);
        }
        crate::win_sys::set_tracked_citrus_pid(child.id());

        if let Some(out) = child.stdout.take() {
            spawn_pipe_reader(out, "citrus", LogLevel::Info, Arc::clone(&self.logs));
        }
        if let Some(err) = child.stderr.take() {
            spawn_pipe_reader(err, "citrus", LogLevel::Warn, Arc::clone(&self.logs));
        }

        push_log(
            &self.logs,
            "citrus",
            LogLevel::Info,
            "Ядро Citrus запущено".to_string(),
        );
        self.citrus = Some(child);
        Ok(())
    }

    pub fn stop_citrus(&mut self) {
        if let Some(mut child) = self.citrus.take() {
            let _ = child.kill();
            let _ = child.wait();
            crate::win_sys::set_tracked_citrus_pid(0);
            push_log(&self.logs, "citrus", LogLevel::Info, "Ядро остановлено");
        }
    }

    pub fn start_zapret(&mut self, preset_id: &str, game_filter: bool, telegram_dpi: bool) -> Result<(), String> {
        self.stop_zapret();
        self.last_zapret_exit = None;
        if !crate::win_sys::is_elevated() {
            return Err("Для запуска Zapret 2.0.0 требуются права администратора".to_string());
        }
        let zdir = paths::zapret_dir();
        let winws = find_winws_exe(&zdir).ok_or_else(|| {
            redact_sensitive(&format!("Zapret (winws2.exe/winws.exe) не найден в {}", zdir.display()))
        })?;

        let presets = discover_zapret_presets();
        let preset = presets
            .iter()
            .find(|p| p.id == preset_id)
            .or_else(|| presets.first())
            .ok_or_else(|| "Не найден ни один пресет Zapret".to_string())?;

        ensure_zapret_user_lists(&zdir);
        let args = if preset.id == "auto-circular" {
            build_auto_circular_args(&zdir, game_filter, telegram_dpi)
        } else {
            let content = fs::read_to_string(&preset.file_path)
                .map_err(|e| format!("Ошибка чтения пресета {}: {e}", preset.name))?;
            parse_zapret_args_with_options(&content, &zdir, game_filter, telegram_dpi)
        };
        if args.is_empty() {
            return Err(format!("В пресете {} не найдены параметры winws", preset.name));
        }

        let mut cmd = Command::new(&winws);
        cmd.args(&args)
            .current_dir(&zdir)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            cmd.creation_flags(CREATE_NO_WINDOW);
        }

        let mut child = cmd.spawn().map_err(|e| {
            if e.raw_os_error() == Some(740) {
                "Для запуска Zapret 2.0.0 требуются права администратора".to_string()
            } else {
                redact_sensitive(&format!("Не удалось запустить {}: {e}", winws.display()))
            }
        })?;

        if let Err(e) = self.job.assign(&child) {
            push_log(&self.logs, "zapret", LogLevel::Warn, e);
        }
        crate::win_sys::set_tracked_zapret_pid(child.id());

        if let Some(out) = child.stdout.take() {
            spawn_pipe_reader(out, "zapret", LogLevel::Info, Arc::clone(&self.logs));
        }
        if let Some(err) = child.stderr.take() {
            spawn_pipe_reader(err, "zapret", LogLevel::Warn, Arc::clone(&self.logs));
        }

        push_log(
            &self.logs,
            "zapret",
            LogLevel::Info,
            format!(
                "Zapret запущен: {}{}",
                preset.name,
                if telegram_dpi { " (+Telegram DPI)" } else { "" }
            ),
        );
        self.zapret = Some(child);
        Ok(())
    }

    pub fn stop_zapret(&mut self) {
        if let Some(mut child) = self.zapret.take() {
            let _ = child.kill();
            let _ = child.wait();
            crate::win_sys::set_tracked_zapret_pid(0);
            push_log(&self.logs, "zapret", LogLevel::Info, "Zapret остановлен");
        }
    }
}

impl Drop for ProcessRunner {
    fn drop(&mut self) {
        self.stop_citrus();
        self.stop_zapret();
    }
}

fn spawn_pipe_reader<R: std::io::Read + Send + 'static>(
    reader: R,
    source: &'static str,
    default_level: LogLevel,
    logs: LogBuffer,
) {
    thread::spawn(move || {
        let br = BufReader::new(reader);
        for line in br.lines().map_while(Result::ok) {
            let clean = line.trim();
            if !clean.is_empty() {
                let lower = clean.to_ascii_lowercase();
                let level = if lower.contains("level=fatal")
                    || lower.contains("level=error")
                    || lower.starts_with("panic:")
                {
                    LogLevel::Error
                } else if lower.contains("level=warn") {
                    LogLevel::Warn
                } else {
                    default_level
                };
                push_log(&logs, source, level, clean);
            }
        }
    });
}

fn find_winws_exe(zdir: &Path) -> Option<PathBuf> {
    for rel in ["bin/winws2.exe", "bin/winws.exe", "exe/winws2.exe", "winws2.exe", "winws.exe"] {
        let p = zdir.join(rel);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn build_auto_circular_args(zdir: &Path, game_filter: bool, telegram_dpi: bool) -> Vec<String> {
    let lua = zdir.join("lua");
    let lists = zdir.join("lists");
    let tcp_ports = if game_filter {
        "80,443,2053,2083,2087,2096,8443,1024-65535"
    } else {
        "80,443,2053,2083,2087,2096,8443"
    };
    let udp_ports = if game_filter {
        "443,19294-19344,50000-50100,1024-65535"
    } else {
        "443,19294-19344,50000-50100"
    };
    let mut args = vec![
        format!("--wf-tcp-out={tcp_ports}"),
        format!("--wf-udp-out={udp_ports}"),
        format!("--lua-init=@{}", lua.join("blobs.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-lib.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-antidpi.lua").display()),
        format!("--lua-init=@{}", lua.join("zapret-auto.lua").display()),
        format!("--ipset-exclude={}", lists.join("ipset-exclude.txt").display()),
        format!("--ipset-exclude={}", lists.join("ipset-exclude-user.txt").display()),
        format!("--hostlist-exclude={}", lists.join("list-exclude.txt").display()),
        format!("--hostlist-exclude={}", lists.join("list-exclude-user.txt").display()),
        "--filter-tcp=443".to_string(),
        "--payload=tls_client_hello".to_string(),
        "--out-range=-d8".to_string(),
        "--lua-desync=circular:fails=2:time=120:retrans=2".to_string(),
        "--lua-desync=multisplit:pos=2:seqovl=1:strategy=1".to_string(),
        "--lua-desync=fakedsplit:pos=3:seqovl=1:strategy=2".to_string(),
        "--lua-desync=fake:blob=fake_tls:repeats=2:strategy=3".to_string(),
        "--new".to_string(),
        "--filter-udp=443".to_string(),
        "--out-range=-d8".to_string(),
        "--lua-desync=circular:fails=2:time=120".to_string(),
        "--lua-desync=fake:blob=fake_quic:repeats=4:strategy=1".to_string(),
        "--lua-desync=fake:blob=fake_quic:repeats=6:strategy=2".to_string(),
    ];
    if telegram_dpi {
        args.push("--new".to_string());
        args.push("--filter-tcp=443".to_string());
        args.push(format!("--ipset={}", lists.join("ipset-telegram.txt").display()));
        args.push("--out-range=-d8".to_string());
        args.push("--lua-desync=multisplit:pos=2:seqovl=1".to_string());
    }
    args
}

/// Discovers Flowseal Zapret 2.0.0 `.bat` / `.txt` strategy presets in `<exe_dir>/zapret`.
pub fn discover_zapret_presets() -> Vec<ZapretPreset> {
    let zdir = paths::zapret_dir();
    let mut found = Vec::new();
    let auto_lua = zdir.join("lua").join("zapret-auto.lua");
    if auto_lua.is_file() {
        found.push(ZapretPreset {
            id: "auto-circular".to_string(),
            name: "Авто (адаптивный)".to_string(),
            description: "Сам переключает стратегии в памяти при сбоях ТСПУ (zapret2 circular)".to_string(),
            file_path: auto_lua.to_string_lossy().to_string(),
        });
    }

    for dir in [zdir.clone(), zdir.join("presets")] {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
                continue;
            };
            if !ext.eq_ignore_ascii_case("bat") && !ext.eq_ignore_ascii_case("txt") {
                continue;
            }
            let stem = path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or_default()
                .to_string();
            let lower = stem.to_ascii_lowercase();
            if !lower.starts_with("general") {
                continue;
            }
            if found.iter().any(|p: &ZapretPreset| p.id == stem) {
                continue;
            }
            let content = fs::read_to_string(&path).unwrap_or_default();
            let desc = content
                .lines()
                .find_map(|l| l.trim().strip_prefix("# Description:"))
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| format!("Стратегия Flowseal ({stem})"));

            found.push(ZapretPreset {
                id: stem.clone(),
                name: stem,
                description: desc,
                file_path: path.to_string_lossy().to_string(),
            });
        }
    }

    found.sort_by(|a, b| {
        let rank = |id: &str| {
            if id == "auto-circular" {
                0
            } else if id.eq_ignore_ascii_case("general") {
                1
            } else {
                2
            }
        };
        rank(&a.id).cmp(&rank(&b.id)).then_with(|| a.id.cmp(&b.id))
    });
    found
}

pub const TELEGRAM_IPSET_CONTENT: &str = "\
91.108.4.0/22\n\
91.108.8.0/22\n\
91.108.12.0/22\n\
91.108.16.0/22\n\
91.108.20.0/22\n\
91.108.56.0/22\n\
91.105.192.0/23\n\
149.154.160.0/20\n\
185.76.151.0/24\n\
95.161.64.0/20\n";

fn ensure_zapret_user_lists(zdir: &Path) {
    let lists_dir = zdir.join("lists");
    let _ = fs::create_dir_all(&lists_dir);
    let stubs = [
        ("ipset-exclude-user.txt", "203.0.113.113/32\n"),
        ("list-general-user.txt", "domain.example.abc\n"),
        ("list-exclude-user.txt", "domain.example.abc\n"),
        ("ipset-telegram.txt", TELEGRAM_IPSET_CONTENT),
    ];
    for (file, body) in stubs {
        let p = lists_dir.join(file);
        if !p.is_file() || (file == "ipset-telegram.txt" && fs::read_to_string(&p).map(|s| s.trim().is_empty()).unwrap_or(true)) {
            let _ = fs::write(p, body);
        }
    }
}

/// Parses either a Flowseal `.bat` file (finding `winws*.exe` invocation + `^` continuations)
/// or an extracted multi-line CLI flag `.txt` preset into clean `winws` arguments.
pub fn parse_zapret_args(content: &str, zdir: &Path, game_filter: bool) -> Vec<String> {
    parse_zapret_args_with_options(content, zdir, game_filter, false)
}

/// Same as `parse_zapret_args`, optionally injecting Telegram MTProto/Media/Calls DPI profiles for `winws2.exe`.
pub fn parse_zapret_args_with_options(
    content: &str,
    zdir: &Path,
    game_filter: bool,
    telegram_dpi: bool,
) -> Vec<String> {
    let gf_all = if game_filter { "1024-65535" } else { "12" };
    let gf_tcp = if game_filter { "1024-65535" } else { "12" };
    let gf_udp = if game_filter { "1024-65535" } else { "12" };
    let bin_dir = if zdir.join("bin").is_dir() { "bin\\" } else { "exe\\" };
    let lists_dir = if zdir.join("lists").is_dir() { "lists\\" } else { "" };
    let lua_dir = if zdir.join("lua").is_dir() { "lua\\" } else { "" };

    let expand_vars = |s: &str| -> String {
        s.replace("%BIN%", bin_dir)
            .replace("%LISTS%", lists_dir)
            .replace("%LUA%", if lua_dir.is_empty() { "lua\\" } else { lua_dir })
            .replace("%~dp0", "")
            .replace("%GameFilter%", gf_all)
            .replace("%GameFilterTCP%", gf_tcp)
            .replace("%GameFilterUDP%", gf_udp)
            .replace("%YoutubeWSOptions%", "")
            .replace("%YoutubeWSProfile%", "")
    };

    let mut args = if content.to_ascii_lowercase().contains("winws") {
        let mut joined = Vec::new();
        let mut collecting = false;
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with("::") || line.to_ascii_lowercase().starts_with("rem ") {
                continue;
            }
            if !collecting {
                if let Some(pos) = find_winws_token(line) {
                    collecting = true;
                    let after = line[pos..].trim_end_matches('^').trim();
                    joined.push(after.to_string());
                    if !line.trim_end().ends_with('^') {
                        break;
                    }
                }
            } else {
                let cont = line.trim_end().ends_with('^');
                joined.push(line.trim_end_matches('^').trim().to_string());
                if !cont {
                    break;
                }
            }
        }
        if !joined.is_empty() {
            let combined = expand_vars(&joined.join(" "));
            split_shell_tokens(&combined)
        } else {
            Vec::new()
        }
    } else {
        let mut out = Vec::new();
        for raw in content.lines() {
            let t = raw.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let expanded = expand_vars(t);
            out.extend(split_shell_tokens(&expanded));
        }
        out
    };

    if telegram_dpi && !args.is_empty() {
        inject_telegram_dpi_profiles(&mut args, lists_dir);
    }
    args
}

fn ensure_wf_port_token(arg: &mut String, prefixes: &[&str], token: &str) {
    let lower = arg.to_ascii_lowercase();
    for p in prefixes {
        if lower.starts_with(p) {
            let value = &arg[p.len()..];
            let has_token = value.split(',').any(|part| part.trim() == token);
            if !has_token {
                if !arg.ends_with('=') && !arg.ends_with(',') {
                    arg.push(',');
                }
                arg.push_str(token);
            }
            return;
        }
    }
}

fn inject_telegram_dpi_profiles(args: &mut Vec<String>, lists_dir: &str) {
    for arg in args.iter_mut() {
        ensure_wf_port_token(arg, &["--wf-tcp-out=", "--wf-tcp="], "5222");
        ensure_wf_port_token(arg, &["--wf-udp-out=", "--wf-udp="], "1024-65535");
    }

    let tg_ipset = format!("{lists_dir}ipset-telegram.txt");
    let has_lua_desync = args.iter().any(|a| a.starts_with("--lua-desync="));

    if has_lua_desync {
        args.extend([
            "--new".to_string(),
            "--name=Telegram TLS/HTTP".to_string(),
            "--filter-tcp=80,443,5222".to_string(),
            format!("--ipset={tg_ipset}"),
            "--import=i".to_string(),
            "--out-range=-n4".to_string(),
            "--payload=tls_client_hello,http_req".to_string(),
            "--lua-desync=multisplit:pos=1:seqovl=568:seqovl_pattern=tls_google".to_string(),
            "--new".to_string(),
            "--name=Telegram MTProto".to_string(),
            "--filter-tcp=80,443,5222".to_string(),
            format!("--ipset={tg_ipset}"),
            "--import=i".to_string(),
            "--out-range=-n4".to_string(),
            "--payload=unknown".to_string(),
            "--lua-desync=multisplit:pos=2:payload=unknown".to_string(),
            "--new".to_string(),
            "--name=Telegram Calls UDP".to_string(),
            "--filter-udp=1024-65535".to_string(),
            format!("--ipset={tg_ipset}"),
            "--import=i".to_string(),
            "--out-range=-n4".to_string(),
            "--payload=all".to_string(),
            "--lua-desync=fake:blob=stun:repeats=6:payload=all".to_string(),
        ]);
    } else {
        args.extend([
            "--new".to_string(),
            "--filter-tcp=80,443,5222".to_string(),
            format!("--ipset={tg_ipset}"),
            "--dpi-desync=multisplit".to_string(),
            "--dpi-desync-split-pos=1".to_string(),
            "--new".to_string(),
            "--filter-udp=1024-65535".to_string(),
            format!("--ipset={tg_ipset}"),
            "--dpi-desync=fake".to_string(),
            "--dpi-desync-repeats=6".to_string(),
        ]);
    }
}

fn find_winws_token(line: &str) -> Option<usize> {
    let lower = line.to_ascii_lowercase();
    for pat in ["winws2.exe\"", "winws.exe\"", "winws2.exe", "winws.exe"] {
        if let Some(idx) = lower.find(pat) {
            return Some(idx + pat.len());
        }
    }
    None
}

fn split_shell_tokens(input: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    for ch in input.chars() {
        match ch {
            '"' => in_quotes = !in_quotes,
            c if c.is_whitespace() && !in_quotes => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(ch),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_flowseal_bat_multiline_flags() {
        let sample = r#"
@echo off
start "zapret: general" /min "%BIN%winws2.exe" --wf-tcp=80,443,%GameFilterTCP% ^
--lua-init=@"%LUA%blobs.lua" ^
--wf-udp=443,%GameFilterUDP% ^
--filter-tcp=443 --hostlist="%LISTS%list-general.txt" --new
"#;
        let args = parse_zapret_args(sample, Path::new("."), true);
        assert!(args.iter().any(|a| a == "--wf-tcp=80,443,1024-65535"));
        assert!(args.iter().any(|a| a.contains("blobs.lua") && !a.contains('%')));
        assert!(args.iter().any(|a| a.contains("list-general.txt")));
        assert!(!args.iter().any(|a| a.contains('%')));
    }

    #[test]
    fn injects_telegram_dpi_ports_and_winws2_profiles() {
        let sample = r#"
@echo off
start "zapret: general" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,%GameFilterTCP% ^
--lua-init=@"%LUA%blobs.lua" ^
--wf-udp-out=443,%GameFilterUDP% ^
--filter-tcp=443 --lua-desync=multisplit:pos=1 --new
"#;
        let off = parse_zapret_args_with_options(sample, Path::new("."), false, false);
        assert!(!off.iter().any(|a| a.contains("ipset-telegram.txt")));
        assert!(!off.iter().any(|a| a.contains("5222")));

        let on = parse_zapret_args_with_options(sample, Path::new("."), false, true);
        assert!(on.iter().any(|a| a == "--wf-tcp-out=80,443,12,5222"));
        assert!(on.iter().any(|a| a == "--wf-udp-out=443,12,1024-65535"));
        assert!(on.iter().any(|a| a.contains("ipset-telegram.txt")));
        assert!(on.iter().any(|a| a == "--filter-tcp=80,443,5222"));
        assert!(on.iter().any(|a| a == "--name=Telegram MTProto"));
        assert!(on.iter().any(|a| a == "--name=Telegram Calls UDP"));
    }

    #[test]
    fn redacts_uris_uuids_and_credentials_from_logs() {
        let sample = "connect vless://11111111-2222-3333-4444-555555555555@example.com:443?pbk=secretkey#SE password=hunter2 Authorization: Bearer supersecret";
        let redacted = redact_sensitive(sample);
        assert!(!redacted.contains("11111111-2222-3333-4444-555555555555"));
        assert!(!redacted.contains("secretkey"));
        assert!(!redacted.contains("hunter2"));
        assert!(!redacted.contains("supersecret"));
        assert!(redacted.contains("vless://[REDACTED]"));
        assert!(redacted.contains("password=[REDACTED]"));
    }

    #[test]
    fn redacts_extended_secrets_urls_paths_and_ips() {
        let sample = concat!(
            "socks5://alice:s3cr3t@1.2.3.4:1080 ",
            "https://bob:pass99@proxy.example.com:8443/ok ",
            "https://public.example.com/path ",
            "uuid=abc123 auth=myauth psk=mypsk pre-shared-key=k1 short-id=deadbeef sid=cafebabe public-key=pkval ",
            "{\"password\":\"jsonpw\",\"uuid\":\"11111111-2222-3333-4444-555555555555\"} ",
            "C:\\Users\\Alice\\AppData\\Roaming\\RemontyashConnect\\citrus.json ",
            "ipv6=2001:db8::42 pub=8.8.8.8 priv=192.168.1.5 local=127.0.0.1"
        );
        let redacted = redact_sensitive(sample);
        for secret in [
            "s3cr3t", "pass99", "abc123", "myauth", "mypsk", "k1",
            "deadbeef", "cafebabe", "pkval", "jsonpw", "Alice", "2001:db8::42", "8.8.8.8",
        ] {
            assert!(!redacted.contains(secret), "leaked `{secret}` in `{redacted}`");
        }
        assert!(redacted.contains("socks5://[REDACTED]"));
        assert!(redacted.contains("https://[REDACTED]@proxy.example.com:8443/ok"));
        assert!(redacted.contains("https://public.example.com/path"));
        assert!(redacted.contains("C:\\Users\\[USER]\\AppData"));
        assert!(redacted.contains("[IPv6]"));
        assert!(redacted.contains("8.8.*.*"));
        assert!(redacted.contains("192.168.1.5"));
        assert!(redacted.contains("127.0.0.1"));
    }
}
