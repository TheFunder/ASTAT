//! Named-pipe client for the minimal least-privilege `astat-helper.exe` service (`\\.\pipe\astat-helper`).
//! Wire protocol matches `crates/astat-helper/src/protocol.rs` (UTF-8 JSON lines with `id` + `cmd`).
//! Uses a bounded timeout thread + `spawn_blocking` so a hung helper can never stall the core loop.

use std::io::{BufRead, BufReader, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::Duration;

use serde::{Deserialize, Serialize};

pub const HELPER_PIPE_NAME: &str = r"\\.\pipe\astat-helper";
const HELPER_IO_TIMEOUT: Duration = Duration::from_millis(1500);
static NEXT_REQ_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Serialize)]
pub struct HelperEnvelope<'a> {
    pub id: u64,
    #[serde(flatten)]
    pub payload: &'a HelperRequest,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum HelperRequest {
    Ping,
    EnableKillSwitch {
        allowed_ips: Vec<String>,
        allow_lan: bool,
        allow_dhcp: bool,
    },
    DisableKillSwitch,
}

#[derive(Debug, Clone, Deserialize)]
pub struct HelperResponse {
    #[serde(default)]
    pub id: u64,
    #[serde(default)]
    pub ok: bool,
    #[serde(default)]
    pub error: Option<String>,
}

fn send_helper_request_blocking(req: HelperRequest) -> Result<HelperResponse, String> {
    #[cfg(windows)]
    {
        use std::fs::OpenOptions;
        let id = NEXT_REQ_ID.fetch_add(1, Ordering::Relaxed);
        let env = HelperEnvelope { id, payload: &req };
        let mut line = serde_json::to_string(&env)
            .map_err(|e| format!("Ошибка сериализации запроса helper: {e}"))?;
        line.push('\n');

        let mut pipe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(HELPER_PIPE_NAME)
            .map_err(|_| "Служба astat-helper недоступна.".to_string())?;
        pipe.write_all(line.as_bytes())
            .map_err(|e| format!("Ошибка отправки запроса в helper: {e}"))?;
        pipe.flush()
            .map_err(|e| format!("Ошибка сброса буфера helper: {e}"))?;
        let mut reader = BufReader::new(pipe);
        let mut resp_line = String::new();
        reader
            .read_line(&mut resp_line)
            .map_err(|e| format!("Ошибка чтения ответа от helper: {e}"))?;
        serde_json::from_str::<HelperResponse>(resp_line.trim())
            .map_err(|_| "Некорректный ответ от службы helper.".to_string())
    }
    #[cfg(not(windows))]
    {
        let _ = req;
        Err("Служба helper недоступна на этой платформе.".to_string())
    }
}

pub fn send_helper_request(req: HelperRequest) -> Result<HelperResponse, String> {
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::Builder::new()
        .name("astat-helper-io".into())
        .spawn(move || {
            let _ = tx.send(send_helper_request_blocking(req));
        })
        .map_err(|_| "Не удалось создать поток связи с helper.".to_string())?;
    rx.recv_timeout(HELPER_IO_TIMEOUT)
        .map_err(|_| "Тайм-аут ответа от службы astat-helper.".to_string())?
}

pub fn is_helper_available() -> bool {
    send_helper_request(HelperRequest::Ping).is_ok_and(|r| r.ok)
}

pub async fn is_helper_available_async() -> bool {
    tokio::task::spawn_blocking(is_helper_available)
        .await
        .unwrap_or(false)
}

pub async fn apply_kill_switch_async(enable: bool, allowed_ips: Vec<String>) -> Result<(), String> {
    tokio::task::spawn_blocking(move || apply_kill_switch(enable, allowed_ips))
        .await
        .map_err(|_| "Сбой задачи связи с helper.".to_string())?
}

pub fn apply_kill_switch(enable: bool, allowed_ips: Vec<String>) -> Result<(), String> {
    if enable && allowed_ips.is_empty() {
        return Err("Kill Switch отклонён: не удалось определить IP-адрес активного сервера.".to_string());
    }
    let req = if enable {
        HelperRequest::EnableKillSwitch {
            allowed_ips,
            allow_lan: true,
            allow_dhcp: true,
        }
    } else {
        HelperRequest::DisableKillSwitch
    };
    let resp = send_helper_request(req)?;
    if resp.ok {
        Ok(())
    } else {
        Err(resp
            .error
            .unwrap_or_else(|| "Служба helper отклонила настройку Kill Switch.".to_string()))
    }
}
