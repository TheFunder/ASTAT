//! User-Agent masking presets for subscription requests (initial load and every refresh).

use serde::Serialize;

pub const UA_NATIVE_ID: &str = "native";
pub const UA_CUSTOM_ID: &str = "custom";
pub const UA_CUSTOM_MAX_LEN: usize = 200;

#[derive(Debug, Clone, Copy, Serialize)]
pub struct UaPreset {
    pub id: &'static str,
    pub label: &'static str,
    pub user_agent: &'static str,
}

pub const UA_PRESETS: &[UaPreset] = &[
    UaPreset {
        id: UA_NATIVE_ID,
        label: "Native (ASTAT)",
        user_agent: concat!("ASTAT/", env!("CARGO_PKG_VERSION"), " (mihomo/1.19.26)"),
    },
    UaPreset {
        id: "flclash",
        label: "FlClash",
        user_agent: "FlClash/0.8.80 (mihomo/1.19.26)",
    },
    UaPreset {
        id: "happ",
        label: "Happ",
        user_agent: "Happ/2.7.0",
    },
    UaPreset {
        id: "koala",
        label: "Koala Clash",
        user_agent: "koala-clash/1.4.1",
    },
    UaPreset {
        id: "kabosu",
        label: "Kabosu",
        user_agent: "Kabosu/1.0.0 (mihomo/1.19.26)",
    },
    UaPreset {
        id: "mihomo",
        label: "mihomo",
        user_agent: "mihomo/1.19.26",
    },
];

pub fn preset_by_id(id: &str) -> Option<&'static UaPreset> {
    UA_PRESETS.iter().find(|p| p.id == id)
}

/// Returns a safe header value or `None` (empty, too long, control/non-ASCII characters).
pub fn sanitize_custom_ua(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() || t.len() > UA_CUSTOM_MAX_LEN {
        return None;
    }
    if !t.bytes().all(|b| (0x20..0x7f).contains(&b)) {
        return None;
    }
    Some(t.to_string())
}

/// Resolves the effective User-Agent: per-subscription override wins over the global setting.
/// Unknown presets / invalid custom strings fall back to Native.
pub fn resolve_user_agent(
    global_preset: &str,
    global_custom: &str,
    sub_preset: Option<&str>,
    sub_custom: Option<&str>,
) -> String {
    let (preset, custom) = match sub_preset.filter(|p| !p.is_empty()) {
        Some(p) => (p, sub_custom.unwrap_or("")),
        None => (global_preset, global_custom),
    };
    if preset == UA_CUSTOM_ID {
        if let Some(ua) = sanitize_custom_ua(custom) {
            return ua;
        }
    } else if let Some(p) = preset_by_id(preset) {
        return p.user_agent.to_string();
    }
    UA_PRESETS[0].user_agent.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_and_override_resolution() {
        assert_eq!(resolve_user_agent("native", "", None, None), UA_PRESETS[0].user_agent);
        assert_eq!(resolve_user_agent("flclash", "", None, None), "FlClash/0.8.80 (mihomo/1.19.26)");
        assert_eq!(
            resolve_user_agent("flclash", "", Some("happ"), None),
            "Happ/2.7.0"
        );
        assert_eq!(
            resolve_user_agent("native", "", Some("custom"), Some("  MyUA/1 ")),
            "MyUA/1"
        );
    }

    #[test]
    fn invalid_values_fall_back_to_native() {
        assert_eq!(resolve_user_agent("bogus", "", None, None), UA_PRESETS[0].user_agent);
        assert_eq!(resolve_user_agent("custom", "bad\r\nX: y", None, None), UA_PRESETS[0].user_agent);
        assert_eq!(resolve_user_agent("custom", "", None, None), UA_PRESETS[0].user_agent);
        assert!(sanitize_custom_ua(&"a".repeat(201)).is_none());
        assert!(sanitize_custom_ua("юникод").is_none());
    }
}
