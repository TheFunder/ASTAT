//! Hardened Citrus (`getmikan/Citrus` / mihomo JSON schema) runtime config builder.
//!
//! Mirrors `CitrusConfigBuilder.kt` 1:1:
//! - Full `build(...)` with `AUTO` balancer (5 goals), `unified-delay`, `failover_delay >= 9`
//! - Aetheria WebRTC MTU `1280` + `gso = false` + `disable-mtu-discovery = true` + `udp-mtu = 1120`
//! - Fail-closed `Allow LAN` requiring strong CSPRNG password (`>= 12` chars)
//! - `fragment-opts` & `smux` strictly TLS/TCP only (never on UDP/QUIC/WebRTC or unsupported plugins)
//! - Compact `.mrs` `rule-providers` with `GEOSITE`/`GEOIP` fallback
//! - Passive `build_probe_config(...)` (zero TUN, zero mixed-port, DNS disabled, loopback controller)

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::LazyLock;

use rand::Rng;
use regex::Regex;
use serde_json::{Map, Value, json};
use thiserror::Error;

use crate::model::{
    AutoGoal, ClientFingerprint, ConnectionMode, CustomRule, DnsPreset, RoutingMode, RuleKind,
    ServerNode, TunStack, VpnUiState,
};
use crate::parser::{is_valid_server_host, validate_custom_doh_url};

pub const MIN_LAN_PASSWORD_LEN: usize = 12;
pub const LAN_AUTH_USERNAME: &str = "astat";
const YANDEX_DOH: &str = "https://common.dot.dns.yandex.net/dns-query";
const MAX_JSON_DEPTH: usize = 6;
const MAX_JSON_STRING_LEN: usize = 4096;
const MAX_JSON_ARRAY_LEN: usize = 128;
const MAX_JSON_OBJECT_KEYS: usize = 64;
const PASSWORD_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";

const RESERVED_NAMES: &[&str] = &[
    "proxy",
    "auto",
    "direct",
    "reject",
    "reject-drop",
    "pass",
    "compatible",
    "global",
];

const ALLOWED_RAW_KEYS: &[&str] = &[
    "type", "server", "port", "udp", "uuid", "password", "cipher", "flow", "network",
    "tls", "servername", "sni", "alpn", "client-fingerprint", "skip-cert-verify",
    "fingerprint", "packet-encoding", "reality-opts", "ws-opts", "grpc-opts", "h2-opts",
    "http-opts", "xhttp-opts", "ports", "mport", "up", "down", "obfs", "obfs-password",
    "obfs-strict", "backup-ports",
    "obfs-min-packet-size", "obfs-max-packet-size", "auth-str", "hop-interval",
    "congestion-controller", "udp-relay-mode", "reduce-rtt", "disable-sni",
    "heartbeat-interval", "request-timeout", "max-udp-relay-packet-size", "fast-open",
    "disable-mtu-discovery", "udp-mtu", "bbr-profile", "cwnd",
    "initial-stream-receive-window", "max-stream-receive-window",
    "initial-connection-receive-window", "max-connection-receive-window",
    "ip", "ipv6", "private-key", "public-key", "pre-shared-key", "reserved", "mtu",
    "peers", "remote-dns-resolve", "dns", "username", "idle-session-check-interval",
    "idle-session-timeout", "min-idle-session", "udp-over-tcp", "udp-over-tcp-version",
    "encryption", "header", "headers", "path", "host", "mode",
    "amnezia-wg-option", "smux", "fragment-opts",
];

const OBJECT_KEYS: &[&str] = &[
    "reality-opts", "ws-opts", "grpc-opts", "h2-opts", "http-opts", "xhttp-opts",
    "reuse-settings", "headers", "amnezia-wg-option", "smux", "fragment-opts",
];
const ARRAY_KEYS: &[&str] = &["alpn", "reserved", "peers", "dns"];

static DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$",
    )
    .unwrap()
});
static IPV4_CIDR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$").unwrap());
static IPV6_CIDR_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-fA-F:]+/(\d{1,3})$").unwrap());
static PROCESS_NAME_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._()\-]{1,128}$").unwrap());
static ALPN_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9.\-_/]{1,32}$").unwrap());

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltCitrusConfig {
    pub json_text: String,
    pub id_to_proxy_name: BTreeMap<String, String>,
    pub auto_group_emitted: bool,
}

struct AutoGoalSpec {
    kind: &'static str,
    interval_sec: u32,
    tolerance_ms: u32,
    tolerance_ratio: f64,
}

fn auto_goal_spec(goal: AutoGoal) -> AutoGoalSpec {
    match goal {
        AutoGoal::Fastest => AutoGoalSpec {
            kind: "url-test",
            interval_sec: 120,
            tolerance_ms: 50,
            tolerance_ratio: 0.10,
        },
        AutoGoal::Stable => AutoGoalSpec {
            kind: "fallback",
            interval_sec: 180,
            tolerance_ms: 500,
            tolerance_ratio: 0.25,
        },
        AutoGoal::Gaming => AutoGoalSpec {
            kind: "url-test",
            interval_sec: 60,
            tolerance_ms: 30,
            tolerance_ratio: 0.10,
        },
        AutoGoal::Streaming => AutoGoalSpec {
            kind: "url-test",
            interval_sec: 180,
            tolerance_ms: 100,
            tolerance_ratio: 0.15,
        },
        AutoGoal::Balance => AutoGoalSpec {
            kind: "load-balance",
            interval_sec: 120,
            tolerance_ms: 80,
            tolerance_ratio: 0.15,
        },
    }
}

pub fn generate_lan_password(length: usize) -> String {
    let len = length.clamp(16, 64);
    let mut rng = rand::rng();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    rng.fill_bytes(&mut buf[..len]);
    for &b in &buf[..len] {
        out.push(PASSWORD_ALPHABET[(b as usize) % PASSWORD_ALPHABET.len()] as char);
    }
    out
}

/// Fail-closed security invariant: refuse `allow-lan: true` without a strong CSPRNG password.
pub fn validate_allow_lan(allow_lan_enabled: bool, lan_password: &str) -> Result<(), ConfigError> {
    if !allow_lan_enabled {
        return Ok(());
    }
    let pw = lan_password.trim();
    if pw.chars().count() < MIN_LAN_PASSWORD_LEN {
        return Err(ConfigError::Invalid(format!(
            "Allow LAN требует пароль длиной не менее {MIN_LAN_PASSWORD_LEN} символов"
        )));
    }
    if pw
        .chars()
        .any(|c| (c as u32) < 0x20 || c as u32 == 0x7F || c == ':' || c.is_whitespace())
    {
        return Err(ConfigError::Invalid(
            "Пароль Allow LAN содержит недопустимые символы".into(),
        ));
    }
    Ok(())
}

pub fn build(
    state: &VpnUiState,
    selected: &ServerNode,
    core_dir: &Path,
    mixed_port: u16,
    controller_port: u16,
    controller_secret: &str,
    dns_port: u16,
    vk_turn_local_port: Option<u16>,
) -> Result<BuiltCitrusConfig, ConfigError> {
    if mixed_port == 0 {
        return Err(ConfigError::Invalid("Недопустимый mixedPort".into()));
    }
    if controller_port == 0 {
        return Err(ConfigError::Invalid("Недопустимый controllerPort".into()));
    }
    if dns_port == 0 {
        return Err(ConfigError::Invalid("Недопустимый dnsPort".into()));
    }
    if controller_secret.is_empty() || controller_secret.chars().any(|c| (c as u32) < 0x20) {
        return Err(ConfigError::Invalid("Недопустимый secret".into()));
    }
    validate_allow_lan(state.allow_lan_enabled, &state.lan_password)?;

    let reject_insecure = state.reject_insecure_tls;
    let default_fp = match state.fingerprint {
        ClientFingerprint::Chrome => "chrome",
        ClientFingerprint::Firefox => "firefox",
        ClientFingerprint::Safari => "safari",
        ClientFingerprint::Random => "random",
    };

    let mut ordered: Vec<&ServerNode> = Vec::with_capacity(state.nodes.len() + 1);
    ordered.push(selected);
    for n in &state.nodes {
        if n.id != selected.id {
            ordered.push(n);
        }
    }

    let mut used_names: BTreeSet<String> = RESERVED_NAMES.iter().map(|s| (*s).to_owned()).collect();
    let mut id_to_name = BTreeMap::new();
    let mut proxy_names = Vec::new();
    let mut auto_proxy_names = Vec::new();
    let mut proxies_array = Vec::new();

    for node in ordered {
        if id_to_name.contains_key(&node.id) || node.server.trim().is_empty() {
            continue;
        }
        if !is_valid_server_host(&node.server) {
            continue;
        }
        if matches!(node.protocol_kind.as_str(), "vmess" | "direct" | "reject") {
            continue;
        }
        if node.protocol_kind == "vkturn" && (node.id != selected.id || vk_turn_local_port.is_none()) {
            continue;
        }
        if node.protocol_kind == "hysteria2"
            && node.credential.is_empty()
            && !node
                .raw_proxy_json
                .as_deref()
                .is_some_and(|r| r.contains("\"password\""))
        {
            continue;
        }

        let base = if node.city.trim().is_empty() {
            format!("{}:{}", node.server, node.port)
        } else {
            node.city.trim().to_owned()
        };
        let mut candidate = base.clone();
        let mut suffix = 2u32;
        while !used_names.insert(candidate.to_lowercase()) {
            candidate = format!("{base} #{suffix}");
            suffix += 1;
        }
        proxies_array.push(Value::Object(node_to_proxy_object(
            node,
            &candidate,
            reject_insecure,
            default_fp,
            vk_turn_local_port,
            state.fragment_enabled,
            state.sing_mux_enabled,
        )));
        proxy_names.push(candidate.clone());
        if node.protocol_kind != "vkturn" {
            auto_proxy_names.push(candidate.clone());
        }
        id_to_name.insert(node.id.clone(), candidate);
    }

    if proxies_array.is_empty() {
        return Err(ConfigError::Invalid(
            "Нет валидных серверов для запуска ядра Citrus".into(),
        ));
    }

    let rules_dir = core_dir.join("rules");
    let has_ru_mrs = rules_dir.join("category-ru.mrs").is_file();
    let has_ru_ip_mrs = rules_dir.join("ru-ip.mrs").is_file();
    let has_blocked_mrs = rules_dir.join("ru-blocked-domain.mrs").is_file()
        && rules_dir.join("ru-blocked-ip.mrs").is_file();
    let has_ads_mrs = rules_dir.join("category-ads-all.mrs").is_file();

    let mut rules: Vec<String> = vec![
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".into(),
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".into(),
        "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".into(),
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".into(),
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".into(),
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".into(),
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve".into(),
        "IP-CIDR6,::1/128,DIRECT,no-resolve".into(),
        "IP-CIDR6,fc00::/7,DIRECT,no-resolve".into(),
        "IP-CIDR6,::/0,REJECT,no-resolve".into(),
    ];
    for rule in state.rules.iter().filter(|r| r.enabled) {
        if let Some(formatted) = format_valid_rule(rule) {
            rules.push(formatted);
        }
    }

    let mut rule_providers = Map::new();
    let mut needs_geodata = false;

    if state.adblock_enabled {
        if has_ads_mrs {
            rule_providers.insert(
                "ads-reject".into(),
                file_provider("domain", "./rules/category-ads-all.mrs"),
            );
            rules.push("RULE-SET,ads-reject,REJECT".into());
        } else {
            needs_geodata = true;
            rules.push("GEOSITE,category-ads-all,REJECT".into());
        }
    }

    match state.routing_mode {
        RoutingMode::AllExceptRu => {
            if has_ru_mrs {
                rule_providers.insert(
                    "ru-direct".into(),
                    file_provider("domain", "./rules/category-ru.mrs"),
                );
                rules.push("RULE-SET,ru-direct,DIRECT".into());
            } else {
                needs_geodata = true;
                rules.push("GEOSITE,category-ru,DIRECT".into());
            }
            if has_ru_ip_mrs {
                rule_providers.insert(
                    "ru-ip".into(),
                    file_provider("ipcidr", "./rules/ru-ip.mrs"),
                );
                rules.push("RULE-SET,ru-ip,DIRECT,no-resolve".into());
            } else {
                needs_geodata = true;
                rules.push("GEOIP,RU,DIRECT".into());
            }
            rules.push("MATCH,PROXY".into());
        }
        RoutingMode::RuBlocked => {
            if has_blocked_mrs {
                rule_providers.insert(
                    "ru-blocked-domain".into(),
                    file_provider("domain", "./rules/ru-blocked-domain.mrs"),
                );
                rule_providers.insert(
                    "ru-blocked-ip".into(),
                    file_provider("ipcidr", "./rules/ru-blocked-ip.mrs"),
                );
                rules.push("RULE-SET,ru-blocked-domain,PROXY".into());
                rules.push("RULE-SET,ru-blocked-ip,PROXY,no-resolve".into());
                rules.push("MATCH,DIRECT".into());
            } else {
                needs_geodata = true;
                rules.push("GEOSITE,category-ru,DIRECT".into());
                rules.push("GEOIP,RU,DIRECT".into());
                rules.push("MATCH,PROXY".into());
            }
        }
        RoutingMode::Global => {
            rules.push("MATCH,PROXY".into());
        }
        RoutingMode::OnlyRu => {
            if has_ru_mrs {
                rule_providers.insert(
                    "ru-direct".into(),
                    file_provider("domain", "./rules/category-ru.mrs"),
                );
                rules.push("RULE-SET,ru-direct,PROXY".into());
            } else {
                needs_geodata = true;
                rules.push("GEOSITE,category-ru,PROXY".into());
            }
            if has_ru_ip_mrs {
                rule_providers.insert(
                    "ru-ip".into(),
                    file_provider("ipcidr", "./rules/ru-ip.mrs"),
                );
                rules.push("RULE-SET,ru-ip,PROXY,no-resolve".into());
            } else {
                needs_geodata = true;
                rules.push("GEOIP,RU,PROXY".into());
            }
            rules.push("MATCH,DIRECT".into());
        }
    }

    let mut dns_servers: Vec<String> = match state.dns_preset {
        DnsPreset::Cloudflare => vec![
            "https://1.1.1.1/dns-query".into(),
            "https://1.0.0.1/dns-query".into(),
        ],
        DnsPreset::Quad9 => vec![
            "https://dns.quad9.net/dns-query".into(),
            "https://9.9.9.9/dns-query".into(),
        ],
        DnsPreset::AdGuard => vec![
            "https://dns.adguard-dns.com/dns-query".into(),
            "https://94.140.14.14/dns-query".into(),
        ],
        DnsPreset::YandexDoh => vec![YANDEX_DOH.into(), "https://1.1.1.1/dns-query".into()],
    };
    if !state.custom_doh_url.trim().is_empty()
        && let Ok(valid) = validate_custom_doh_url(state.custom_doh_url.trim(), true)
    {
        dns_servers.insert(0, valid.to_string());
    }

    let is_aetheria = selected.protocol_kind == "hysteria2"
        && selected
            .obfs_kind
            .as_deref()
            .is_some_and(|k| k.eq_ignore_ascii_case("webrtc"));
    let tun_enable = state.connection_mode == ConnectionMode::VpnTun;
    let tun_stack = match state.tun_stack {
        TunStack::System => "system",
        TunStack::Gvisor => "gvisor",
        TunStack::Mixed => "mixed",
    };

    let mut select_list = proxy_names;
    let auto_group_emitted = state.auto_fastest_enabled && auto_proxy_names.len() > 1;
    let goal_spec = auto_goal_spec(state.auto_goal);
    let mut proxy_groups = Vec::new();
    if auto_group_emitted {
        let mut auto_obj = Map::new();
        auto_obj.insert("name".into(), json!("AUTO"));
        auto_obj.insert("type".into(), json!(goal_spec.kind));
        auto_obj.insert("goal".into(), json!(state.auto_goal.wire_value()));
        if state.auto_goal == AutoGoal::Balance {
            auto_obj.insert("strategy".into(), json!("consistent-hashing"));
        }
        auto_obj.insert(
            "url".into(),
            json!("https://cp.cloudflare.com/generate_204"),
        );
        auto_obj.insert(
            "urls".into(),
            json!([
                "https://www.gstatic.com/generate_204",
                "https://cp.cloudflare.com/generate_204",
                "https://captive.apple.com/hotspot-detect.html"
            ]),
        );
        auto_obj.insert("interval".into(), json!(goal_spec.interval_sec));
        auto_obj.insert("tolerance".into(), json!(goal_spec.tolerance_ms));
        auto_obj.insert("tolerance_ratio".into(), json!(goal_spec.tolerance_ratio));
        auto_obj.insert("delay_acceptable_ratio".into(), json!(2.0));
        // >= 9s so Aetheria Hy2/WebRTC 8s TOTP backup-port hopping fires before failover race.
        auto_obj.insert("failover_delay".into(), json!(9));
        auto_obj.insert("failover_members".into(), json!(3));
        auto_obj.insert("failover_invalid_after".into(), json!(5));
        auto_obj.insert("site_failures".into(), json!(2));
        auto_obj.insert("lazy".into(), json!(false));
        if state.transfer_check_enabled {
            auto_obj.insert("transfer_check".into(), json!(true));
        }
        auto_obj.insert("proxies".into(), json!(auto_proxy_names));
        proxy_groups.push(Value::Object(auto_obj));
        select_list.insert(0, "AUTO".into());
    }
    proxy_groups.push(json!({
        "name": "PROXY",
        "type": "select",
        "proxies": select_list,
    }));

    let mut ns_policy = Map::new();
    ns_policy.insert("*.lan".into(), json!("system"));
    ns_policy.insert("*.local".into(), json!("system"));
    if matches!(
        state.routing_mode,
        RoutingMode::AllExceptRu | RoutingMode::RuBlocked
    ) {
        let key = if has_ru_mrs {
            "rule-set:ru-direct"
        } else {
            "geosite:category-ru"
        };
        ns_policy.insert(key.into(), json!([YANDEX_DOH]));
    }

    let tun_mtu = if selected.protocol_kind == "vkturn" {
        selected.turn_mtu.unwrap_or(1280)
    } else if is_aetheria {
        1280
    } else {
        1500
    };

    let mut cfg = Map::new();
    cfg.insert("mixed-port".into(), json!(mixed_port));
    cfg.insert("allow-lan".into(), json!(state.allow_lan_enabled));
    cfg.insert(
        "bind-address".into(),
        json!(if state.allow_lan_enabled {
            "*"
        } else {
            "127.0.0.1"
        }),
    );
    if state.allow_lan_enabled {
        cfg.insert(
            "authentication".into(),
            json!([format!("{LAN_AUTH_USERNAME}:{}", state.lan_password.trim())]),
        );
        cfg.insert("skip-auth-prefixes".into(), json!(["127.0.0.1/32"]));
    }
    cfg.insert("mode".into(), json!("rule"));
    cfg.insert("log-level".into(), json!("info"));
    cfg.insert("ipv6".into(), json!(false));
    cfg.insert("unified-delay".into(), json!(true));
    cfg.insert("tcp-concurrent".into(), json!(true));
    cfg.insert("keep-alive-interval".into(), json!(30));
    cfg.insert(
        "external-controller".into(),
        json!(format!("127.0.0.1:{controller_port}")),
    );
    cfg.insert("secret".into(), json!(controller_secret));
    cfg.insert("geodata-mode".into(), json!(needs_geodata));
    cfg.insert("geodata-loader".into(), json!("memconservative"));
    cfg.insert("geo-auto-update".into(), json!(false));
    cfg.insert("find-process-mode".into(), json!("strict"));
    cfg.insert(
        "profile".into(),
        json!({ "store-selected": false, "store-fake-ip": true }),
    );
    cfg.insert(
        "sniffer".into(),
        json!({
            "enable": true,
            "force-dns-mapping": true,
            "parse-pure-ip": true,
            "override-destination": true,
            "sniff": {
                "HTTP": { "ports": [80, "8080-8880"], "override-destination": true },
                "TLS": { "ports": [443, 8443] },
                "QUIC": { "ports": [443, 8443] }
            }
        }),
    );
    cfg.insert(
        "dns".into(),
        json!({
            "enable": true,
            "listen": format!("127.0.0.1:{dns_port}"),
            "ipv6": false,
            "respect-rules": true,
            "enhanced-mode": if state.fake_ip_enabled { "fake-ip" } else { "redir-host" },
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter-mode": "blacklist",
            "fake-ip-filter": [
                "*.lan", "*.local", "+.home.arpa", "localhost.ptlogin2.qq.com",
                "+.msftconnecttest.com", "+.msftncsi.com", "time.*.com", "ntp.*.com"
            ],
            "proxy-server-nameserver": [
                "https://1.1.1.1/dns-query",
                "https://9.9.9.9/dns-query",
                "tls://1.1.1.1:853",
                "1.1.1.1",
                "9.9.9.9"
            ],
            "default-nameserver": [
                "1.1.1.1",
                "9.9.9.9",
                "https://1.1.1.1/dns-query"
            ],
            "nameserver": dns_servers,
            "nameserver-policy": ns_policy,
        }),
    );
    cfg.insert(
        "tun".into(),
        json!({
            "enable": tun_enable,
            "device": "ASTAT",
            "stack": tun_stack,
            "mtu": tun_mtu,
            "gso": !is_aetheria,
            "gso-max-size": 65536,
            "inet6-address": ["fdfe:dcba:9876::1/126"],
            "auto-route": true,
            "auto-detect-interface": true,
            "strict-route": state.kill_switch_enabled,
            "route-exclude-address": [
                "10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16",
                "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4"
            ],
            "dns-hijack": ["any:53", "tcp://any:53"],
        }),
    );
    if !rule_providers.is_empty() {
        cfg.insert("rule-providers".into(), Value::Object(rule_providers));
    }
    cfg.insert("proxies".into(), Value::Array(proxies_array));
    cfg.insert("proxy-groups".into(), Value::Array(proxy_groups));
    cfg.insert("rules".into(), json!(rules));

    let json_text = serde_json::to_string_pretty(&Value::Object(cfg))
        .map_err(|e| ConfigError::Invalid(e.to_string()))?;
    Ok(BuiltCitrusConfig {
        json_text,
        id_to_proxy_name: id_to_name,
        auto_group_emitted,
    })
}

/// Passive loopback-only probe config (zero TUN, zero mixed-port, DNS disabled).
pub fn build_probe_config(
    state: &VpnUiState,
    controller_port: u16,
    controller_secret: &str,
) -> Result<BuiltCitrusConfig, ConfigError> {
    if controller_port == 0 {
        return Err(ConfigError::Invalid("Недопустимый controllerPort".into()));
    }
    if controller_secret.is_empty() || controller_secret.chars().any(|c| (c as u32) < 0x20) {
        return Err(ConfigError::Invalid("Недопустимый secret".into()));
    }
    let reject_insecure = state.reject_insecure_tls;
    let default_fp = match state.fingerprint {
        ClientFingerprint::Chrome => "chrome",
        ClientFingerprint::Firefox => "firefox",
        ClientFingerprint::Safari => "safari",
        ClientFingerprint::Random => "random",
    };
    let mut used_names: BTreeSet<String> = RESERVED_NAMES.iter().map(|s| (*s).to_owned()).collect();
    let mut id_to_name = BTreeMap::new();
    let mut proxies_array = Vec::new();

    for node in &state.nodes {
        if id_to_name.contains_key(&node.id) || node.server.trim().is_empty() {
            continue;
        }
        if !is_valid_server_host(&node.server) {
            continue;
        }
        if matches!(node.protocol_kind.as_str(), "vmess" | "direct" | "reject" | "vkturn") {
            continue;
        }
        if node.protocol_kind == "hysteria2"
            && node.credential.is_empty()
            && !node
                .raw_proxy_json
                .as_deref()
                .is_some_and(|r| r.contains("\"password\""))
        {
            continue;
        }
        let base = if node.city.trim().is_empty() {
            format!("{}:{}", node.server, node.port)
        } else {
            node.city.trim().to_owned()
        };
        let mut candidate = base.clone();
        let mut suffix = 2u32;
        while !used_names.insert(candidate.to_lowercase()) {
            candidate = format!("{base} #{suffix}");
            suffix += 1;
        }
        proxies_array.push(Value::Object(node_to_proxy_object(
            node,
            &candidate,
            reject_insecure,
            default_fp,
            None,
            state.fragment_enabled,
            state.sing_mux_enabled,
        )));
        id_to_name.insert(node.id.clone(), candidate);
    }

    let cfg = json!({
        "mode": "rule",
        "log-level": "error",
        "ipv6": false,
        "unified-delay": true,
        "tcp-concurrent": true,
        "keep-alive-interval": 30,
        "external-controller": format!("127.0.0.1:{controller_port}"),
        "secret": controller_secret,
        "geo-auto-update": false,
        "find-process-mode": "off",
        "profile": { "store-selected": false, "store-fake-ip": false },
        "dns": {
            "enable": false,
            "proxy-server-nameserver": [
                "https://1.1.1.1/dns-query",
                "https://9.9.9.9/dns-query",
                "1.1.1.1",
                "9.9.9.9"
            ],
            "default-nameserver": ["1.1.1.1", "9.9.9.9"]
        },
        "tun": { "enable": false },
        "proxies": proxies_array,
        "proxy-groups": [],
        "rules": ["MATCH,DIRECT"]
    });

    let json_text =
        serde_json::to_string_pretty(&cfg).map_err(|e| ConfigError::Invalid(e.to_string()))?;
    Ok(BuiltCitrusConfig {
        json_text,
        id_to_proxy_name: id_to_name,
        auto_group_emitted: false,
    })
}

fn file_provider(behavior: &str, path: &str) -> Value {
    json!({
        "type": "file",
        "behavior": behavior,
        "format": "mrs",
        "path": path,
    })
}

fn sanitize_ctrl(s: &str, max_len: usize) -> String {
    s.chars()
        .filter(|&c| (c as u32) >= 0x20 && c as u32 != 0x7F)
        .take(max_len)
        .collect()
}

fn sanitize_json_value(el: &Value, reject_insecure: bool, depth: usize) -> Option<Value> {
    if depth > MAX_JSON_DEPTH {
        return None;
    }
    match el {
        Value::String(s) => Some(Value::String(sanitize_ctrl(s, MAX_JSON_STRING_LEN))),
        Value::Array(arr) => Some(Value::Array(
            arr.iter()
                .take(MAX_JSON_ARRAY_LEN)
                .filter_map(|v| sanitize_json_value(v, reject_insecure, depth + 1))
                .collect(),
        )),
        Value::Object(obj) => {
            let mut out = Map::new();
            for (k, v) in obj.iter().take(MAX_JSON_OBJECT_KEYS) {
                let lk = k.to_ascii_lowercase();
                if reject_insecure && (lk == "skip-cert-verify" || lk == "insecure") {
                    continue;
                }
                let ck = sanitize_ctrl(k, 128);
                if !ck.is_empty()
                    && let Some(sv) = sanitize_json_value(v, reject_insecure, depth + 1)
                {
                    out.insert(ck, sv);
                }
            }
            Some(Value::Object(out))
        }
        other => Some(other.clone()),
    }
}

fn repair_legacy_flattened_raw_proxy(
    parsed: &Map<String, Value>,
    node: &ServerNode,
    reject_insecure: bool,
) -> Map<String, Value> {
    let lower_map: BTreeMap<String, &Value> = parsed
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v))
        .collect();
    let ptype = lower_map
        .get("type")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| node.protocol_kind.clone());
    let net = lower_map
        .get("network")
        .and_then(|v| v.as_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_else(|| node.network.clone());

    let has_flat_reality = !matches!(lower_map.get("reality-opts"), Some(Value::Object(_)))
        && lower_map
            .get("public-key")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.trim().is_empty())
        && ptype == "vless";
    let has_flat_xhttp = (net == "xhttp" || net == "splithttp")
        && !matches!(lower_map.get("xhttp-opts"), Some(Value::Object(_)))
        && [
            "mode",
            "path",
            "host",
            "h-max-request-times",
            "h-max-reusable-secs",
            "max-concurrency",
        ]
        .iter()
        .any(|k| {
            lower_map
                .get(*k)
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.trim().is_empty())
        });

    let mut skip = BTreeSet::new();
    if has_flat_reality {
        skip.insert("public-key");
        skip.insert("short-id");
    }
    if has_flat_xhttp {
        for k in [
            "mode",
            "path",
            "host",
            "reuse-settings",
            "h-max-request-times",
            "h-max-reusable-secs",
            "max-concurrency",
            "max-connections",
            "c-max-reuse-times",
            "h-keep-alive-period",
        ] {
            skip.insert(k);
        }
    }

    let mut out = Map::new();
    for (k, v) in parsed {
        let lk = k.to_ascii_lowercase();
        if skip.contains(lk.as_str()) {
            continue;
        }
        if reject_insecure && (lk == "skip-cert-verify" || lk == "insecure") {
            continue;
        }
        if OBJECT_KEYS.contains(&lk.as_str()) && !v.is_object() {
            continue;
        }
        if lk == "alpn" {
            let safe: Vec<Value> = match v {
                Value::Array(arr) => arr
                    .iter()
                    .take(8)
                    .filter_map(|el| el.as_str())
                    .filter(|s| s.chars().all(|c| (c as u32) >= 0x20 && c as u32 != 0x7F))
                    .filter(|s| ALPN_RE.is_match(s))
                    .map(|s| Value::String(s.to_owned()))
                    .collect(),
                Value::String(s)
                    if s.chars().all(|c| (c as u32) >= 0x20 && c as u32 != 0x7F)
                        && ALPN_RE.is_match(s) =>
                {
                    vec![Value::String(s.clone())]
                }
                _ => Vec::new(),
            };
            if !safe.is_empty() {
                out.insert(lk, Value::Array(safe));
            }
            continue;
        }
        if ARRAY_KEYS.contains(&lk.as_str()) && !v.is_array() {
            continue;
        }
        if !ALLOWED_RAW_KEYS.contains(&lk.as_str()) {
            continue;
        }
        match lk.as_str() {
            "server" => {
                let srv = v.as_str().unwrap_or("").trim();
                out.insert(
                    lk,
                    Value::String(if is_valid_server_host(srv) {
                        srv.to_owned()
                    } else {
                        node.server.clone()
                    }),
                );
            }
            "port" => {
                let p = v
                    .as_i64()
                    .filter(|&n| (1..=65535).contains(&n))
                    .unwrap_or(node.port as i64);
                out.insert(lk, json!(p));
            }
            "mtu" => {
                if let Some(m) = v.as_i64().filter(|&n| (576..=9000).contains(&n)) {
                    out.insert(lk, json!(m));
                }
            }
            "udp-mtu" => {
                if let Some(m) = v.as_i64().filter(|&n| (576..=1420).contains(&n)) {
                    out.insert(lk, json!(m));
                }
            }
            "cwnd" => {
                if let Some(c) = v.as_i64().filter(|&n| (1..=65536).contains(&n)) {
                    out.insert(lk, json!(c));
                }
            }
            "initial-stream-receive-window"
            | "max-stream-receive-window"
            | "initial-connection-receive-window"
            | "max-connection-receive-window" => {
                let parsed_w = v
                    .as_i64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()));
                if let Some(w) = parsed_w.filter(|&n| n > 0) {
                    out.insert(lk, json!(w));
                }
            }
            _ => {
                if let Some(sv) = sanitize_json_value(v, reject_insecure, 1) {
                    out.insert(lk, sv);
                }
            }
        }
    }

    if has_flat_reality {
        let mut r = Map::new();
        let pk = lower_map
            .get("public-key")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        r.insert("public-key".into(), json!(sanitize_ctrl(pk, 256)));
        if let Some(sid) = lower_map
            .get("short-id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        {
            r.insert("short-id".into(), json!(sanitize_ctrl(sid, 128)));
        }
        out.insert("reality-opts".into(), Value::Object(r));
    }

    if has_flat_xhttp {
        let mut x = Map::new();
        for (k, lim) in [("mode", 64), ("path", 512), ("host", 256)] {
            if let Some(val) = lower_map
                .get(k)
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
            {
                x.insert(k.into(), json!(sanitize_ctrl(val, lim)));
            }
        }
        let mut reuse = Map::new();
        for rk in [
            "h-max-request-times",
            "h-max-reusable-secs",
            "max-concurrency",
            "max-connections",
            "c-max-reuse-times",
            "h-keep-alive-period",
        ] {
            if let Some(rv) = lower_map.get(rk)
                && let Some(sv) = sanitize_json_value(rv, reject_insecure, 2)
            {
                reuse.insert(rk.into(), sv);
            }
        }
        if !reuse.is_empty() {
            x.insert("reuse-settings".into(), Value::Object(reuse));
        }
        out.insert("xhttp-opts".into(), Value::Object(x));
    }

    out
}

fn apply_tcp_desync_and_mux(
    map: &mut Map<String, Value>,
    protocol_kind: &str,
    obfs_kind: Option<&str>,
    tls_enabled: bool,
    fragment_enabled: bool,
    sing_mux_enabled: bool,
) {
    let is_udp_or_quic = matches!(protocol_kind, "hysteria2" | "tuic" | "wireguard" | "vkturn")
        || obfs_kind.is_some_and(|o| o.eq_ignore_ascii_case("webrtc"));
    if is_udp_or_quic {
        return;
    }
    let has_unsupported_plugin = map.contains_key("shadow-tls-opts")
        || map.contains_key("restls-opts")
        || map.contains_key("jls-opts");
    let fragment_eligible = match protocol_kind {
        "vless" => tls_enabled,
        "trojan" | "anytls" => true,
        _ => false,
    };
    if fragment_enabled && fragment_eligible && !has_unsupported_plugin && !map.contains_key("fragment-opts") {
        map.insert(
            "fragment-opts".into(),
            json!({
                "packets": "tlshello",
                "length": "100-200",
                "delay": "10-20"
            }),
        );
    }
    if sing_mux_enabled
        && matches!(protocol_kind, "vless" | "trojan" | "ss")
        && !map.contains_key("smux")
    {
        map.insert(
            "smux".into(),
            json!({
                "enabled": true,
                "protocol": "h2mux",
                "max-connections": 4,
                "min-streams": 4
            }),
        );
    }
}

fn enforce_reject_insecure(map: &mut Map<String, Value>, ptype: &str) {
    map.remove("insecure");
    if matches!(
        ptype,
        "hysteria2" | "vless" | "trojan" | "tuic" | "anytls" | "socks5" | "http"
    ) || map.contains_key("skip-cert-verify")
    {
        map.insert("skip-cert-verify".into(), json!(false));
    }
}

fn node_to_proxy_object(
    node: &ServerNode,
    unique_name: &str,
    reject_insecure: bool,
    default_fp: &str,
    vk_turn_local_port: Option<u16>,
    fragment_enabled: bool,
    sing_mux_enabled: bool,
) -> Map<String, Value> {
    if let Some(raw) = node.raw_proxy_json.as_deref()
        && let Ok(Value::Object(parsed)) = serde_json::from_str::<Value>(raw)
    {
        let mut map = repair_legacy_flattened_raw_proxy(&parsed, node, reject_insecure);
        map.insert("name".into(), json!(sanitize_ctrl(unique_name, 128)));
        map.entry("udp").or_insert(json!(true));
        let raw_type = map
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if node.protocol_kind == "vkturn" || raw_type == "vkturn" {
            let local_port = vk_turn_local_port.unwrap_or(node.port).max(1);
            map.insert("type".into(), json!("wireguard"));
            map.insert("server".into(), json!("127.0.0.1"));
            map.insert("port".into(), json!(local_port));
            map.insert("remote-dns-resolve".into(), json!(true));
        } else {
            let srv = map.get("server").and_then(|v| v.as_str()).unwrap_or("");
            if !is_valid_server_host(srv) {
                map.insert("server".into(), json!(node.server));
            }
            let p_ok = map
                .get("port")
                .and_then(|v| v.as_i64())
                .is_some_and(|p| (1..=65535).contains(&p));
            if !p_ok {
                map.insert("port".into(), json!(node.port));
            }
        }
        let ptype = map
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        if matches!(ptype.as_str(), "vless" | "trojan" | "anytls")
            && !map.contains_key("client-fingerprint")
        {
            map.insert("client-fingerprint".into(), json!(default_fp));
        }
        let is_raw_aetheria = map
            .get("obfs")
            .and_then(|v| v.as_str())
            .is_some_and(|o| o.eq_ignore_ascii_case("webrtc"));
        if is_raw_aetheria {
            map.entry("disable-mtu-discovery").or_insert(json!(true));
            map.entry("udp-mtu").or_insert(json!(1120));
        }
        if reject_insecure {
            enforce_reject_insecure(&mut map, &ptype);
        }
        let raw_obfs = map.get("obfs").and_then(|v| v.as_str()).map(str::to_owned);
        let raw_tls = map
            .get("tls")
            .and_then(|v| v.as_bool())
            .unwrap_or(matches!(ptype.as_str(), "trojan" | "anytls"));
        let has_plugin = parsed.keys().any(|k| {
            matches!(
                k.to_ascii_lowercase().as_str(),
                "shadow-tls-opts" | "restls-opts" | "jls-opts"
            )
        });
        apply_tcp_desync_and_mux(
            &mut map,
            &ptype,
            raw_obfs.as_deref(),
            raw_tls,
            fragment_enabled && !has_plugin,
            sing_mux_enabled,
        );
        return map;
    }

    let allow_skip = node.skip_cert_verify && !reject_insecure;
    let mut m = Map::new();
    m.insert("name".into(), json!(unique_name));
    m.insert("server".into(), json!(node.server));
    m.insert("port".into(), json!(node.port));
    m.insert("udp".into(), json!(true));
    let has_sni = !node.sni.trim().is_empty() && node.sni != "—";

    match node.protocol_kind.as_str() {
        "hysteria2" => {
            m.insert("type".into(), json!("hysteria2"));
            m.insert("password".into(), json!(node.credential));
            if let Some(mp) = &node.mport {
                m.insert("ports".into(), json!(mp));
            }
            if let Some(up) = node.up_mbps {
                m.insert("up".into(), json!(format!("{up} mbps")));
            }
            if let Some(dn) = node.down_mbps {
                m.insert("down".into(), json!(format!("{dn} mbps")));
            }
            if let Some(kind) = &node.obfs_kind {
                m.insert("obfs".into(), json!(kind));
                if !node.obfs_password.is_empty() {
                    m.insert("obfs-password".into(), json!(node.obfs_password));
                }
                if let Some(st) = node.obfs_strict {
                    m.insert("obfs-strict".into(), json!(st));
                }
                if let Some(bp) = node.backup_ports.as_deref().filter(|s| !s.trim().is_empty()) {
                    m.insert("backup-ports".into(), json!(bp));
                }
                if let Some(mn) = node.obfs_min_packet_size {
                    m.insert("obfs-min-packet-size".into(), json!(mn));
                }
                if let Some(mx) = node.obfs_max_packet_size {
                    m.insert("obfs-max-packet-size".into(), json!(mx));
                }
                if kind.eq_ignore_ascii_case("webrtc") {
                    m.insert("disable-mtu-discovery".into(), json!(true));
                    m.insert("udp-mtu".into(), json!(1120));
                }
            }
            if let Some(cc) = node
                .congestion_controller
                .as_deref()
                .filter(|s| !s.trim().is_empty())
            {
                m.insert("congestion-controller".into(), json!(cc));
            }
            if has_sni {
                m.insert("sni".into(), json!(node.sni));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(pin) = &node.pin_sha256 {
                m.insert("fingerprint".into(), json!(pin));
            }
        }
        "vless" => {
            m.insert("type".into(), json!("vless"));
            m.insert("uuid".into(), json!(node.credential));
            m.insert("tls".into(), json!(node.tls));
            if let Some(f) = &node.flow {
                m.insert("flow".into(), json!(f));
            }
            if has_sni {
                m.insert("servername".into(), json!(node.sni));
            }
            m.insert(
                "client-fingerprint".into(),
                json!(node.fingerprint.as_deref().unwrap_or(default_fp)),
            );
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if let Some(pk) = &node.reality_public_key {
                let mut r = Map::new();
                r.insert("public-key".into(), json!(pk));
                if !node.reality_short_id.is_empty() {
                    r.insert("short-id".into(), json!(node.reality_short_id));
                }
                m.insert("reality-opts".into(), Value::Object(r));
            }
            m.insert("network".into(), json!(node.network));
            match node.network.as_str() {
                "ws" => {
                    let mut ws = Map::new();
                    ws.insert(
                        "path".into(),
                        json!(node.transport_path.as_deref().unwrap_or("/")),
                    );
                    if let Some(h) = &node.transport_host {
                        ws.insert("headers".into(), json!({ "Host": h }));
                    }
                    m.insert("ws-opts".into(), Value::Object(ws));
                }
                "grpc" => {
                    if let Some(sn) = &node.service_name {
                        m.insert("grpc-opts".into(), json!({ "grpc-service-name": sn }));
                    }
                }
                "xhttp" | "splithttp" => {
                    let mut x = Map::new();
                    x.insert(
                        "path".into(),
                        json!(node.transport_path.as_deref().unwrap_or("/")),
                    );
                    if let Some(h) = &node.transport_host {
                        x.insert("host".into(), json!(h));
                    }
                    if let Some(md) = &node.transport_mode {
                        x.insert("mode".into(), json!(md));
                    }
                    m.insert("xhttp-opts".into(), Value::Object(x));
                }
                _ => {}
            }
        }
        "trojan" => {
            m.insert("type".into(), json!("trojan"));
            m.insert("password".into(), json!(node.credential));
            if has_sni {
                m.insert("sni".into(), json!(node.sni));
            }
            m.insert(
                "client-fingerprint".into(),
                json!(node.fingerprint.as_deref().unwrap_or(default_fp)),
            );
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if node.network != "tcp" {
                m.insert("network".into(), json!(node.network));
            }
            if node.network == "ws" {
                let mut ws = Map::new();
                ws.insert(
                    "path".into(),
                    json!(node.transport_path.as_deref().unwrap_or("/")),
                );
                if let Some(h) = &node.transport_host {
                    ws.insert("headers".into(), json!({ "Host": h }));
                }
                m.insert("ws-opts".into(), Value::Object(ws));
            } else if node.network == "grpc"
                && let Some(sn) = &node.service_name
            {
                m.insert("grpc-opts".into(), json!({ "grpc-service-name": sn }));
            }
        }
        "ss" => {
            m.insert("type".into(), json!("ss"));
            m.insert(
                "cipher".into(),
                json!(node.cipher.as_deref().unwrap_or("aes-256-gcm")),
            );
            m.insert("password".into(), json!(node.credential));
        }
        "tuic" => {
            m.insert("type".into(), json!("tuic"));
            m.insert("uuid".into(), json!(node.credential));
            if let Some(pw) = node.cipher.as_deref().filter(|s| !s.is_empty()) {
                m.insert("password".into(), json!(pw));
            }
            if has_sni {
                m.insert("sni".into(), json!(node.sni));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            m.insert("congestion-controller".into(), json!("bbr"));
            m.insert("udp-relay-mode".into(), json!("native"));
        }
        "wireguard" => {
            m.insert("type".into(), json!("wireguard"));
            m.insert("private-key".into(), json!(node.credential));
            if let Some(pk) = &node.reality_public_key {
                m.insert("public-key".into(), json!(pk));
            }
            m.insert("remote-dns-resolve".into(), json!(true));
        }
        "vkturn" => {
            let local_port = vk_turn_local_port.unwrap_or(node.port);
            m.insert("server".into(), json!("127.0.0.1"));
            m.insert("port".into(), json!(local_port));
            m.insert("type".into(), json!("wireguard"));
            m.insert("private-key".into(), json!(node.credential));
            if let Some(pk) = &node.reality_public_key {
                m.insert("public-key".into(), json!(pk));
            }
            let ip = node
                .turn_ip
                .as_deref()
                .unwrap_or("10.66.66.2/32")
                .split('/')
                .next()
                .unwrap_or("10.66.66.2");
            m.insert("ip".into(), json!(ip));
            m.insert("mtu".into(), json!(node.turn_mtu.unwrap_or(1280)));
            m.insert("remote-dns-resolve".into(), json!(true));
            m.insert("dns".into(), json!(["1.1.1.1", "8.8.8.8"]));
        }
        "anytls" => {
            m.insert("type".into(), json!("anytls"));
            m.insert("password".into(), json!(node.credential));
            if has_sni {
                m.insert("sni".into(), json!(node.sni));
            }
            m.insert(
                "client-fingerprint".into(),
                json!(node.fingerprint.as_deref().unwrap_or(default_fp)),
            );
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
        }
        "socks5" => {
            m.insert("type".into(), json!("socks5"));
            if let Some(u) = &node.flow {
                m.insert("username".into(), json!(u));
            }
            if !node.credential.is_empty() {
                m.insert("password".into(), json!(node.credential));
            }
            if node.tls {
                m.insert("tls".into(), json!(true));
            }
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
        }
        "http" => {
            m.insert("type".into(), json!("http"));
            if let Some(u) = &node.flow {
                m.insert("username".into(), json!(u));
            }
            if !node.credential.is_empty() {
                m.insert("password".into(), json!(node.credential));
            }
            if node.tls {
                m.insert("tls".into(), json!(true));
            }
            if has_sni {
                m.insert("sni".into(), json!(node.sni));
            }
            if reject_insecure {
                m.insert("skip-cert-verify".into(), json!(false));
            } else if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
        }
        _ => {}
    }

    if let Some(extra_raw) = node.extra_params_json.as_deref()
        && let Ok(Value::Object(extra)) = serde_json::from_str::<Value>(extra_raw)
    {
        for (k, v) in extra {
            let lk = k.to_ascii_lowercase();
            if ALLOWED_RAW_KEYS.contains(&lk.as_str())
                && !(reject_insecure && (lk == "skip-cert-verify" || lk == "insecure"))
                && !m.contains_key(&lk)
                && let Some(sv) = sanitize_json_value(&v, reject_insecure, 1)
            {
                m.insert(lk, sv);
            }
        }
    }

    if reject_insecure {
        let ptype = m
            .get("type")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        enforce_reject_insecure(&mut m, &ptype);
    }

    let node_tls = node.tls
        || matches!(node.protocol_kind.as_str(), "trojan" | "anytls")
        || node.reality_public_key.is_some();
    apply_tcp_desync_and_mux(
        &mut m,
        &node.protocol_kind,
        node.obfs_kind.as_deref(),
        node_tls,
        fragment_enabled,
        sing_mux_enabled,
    );
    m
}

fn is_valid_ip_cidr(v: &str) -> bool {
    if let Some(caps) = IPV4_CIDR_RE.captures(v) {
        let octets_ok = (1..=4).all(|i| caps[i].parse::<u16>().is_ok_and(|n| n <= 255));
        let prefix_ok = caps[5].parse::<u16>().is_ok_and(|n| n <= 32);
        return octets_ok && prefix_ok;
    }
    if let Some(caps) = IPV6_CIDR_RE.captures(v) {
        let prefix_ok = caps[1].parse::<u16>().is_ok_and(|n| n <= 128);
        return prefix_ok && v.contains(':');
    }
    false
}

pub fn format_valid_rule(rule: &CustomRule) -> Option<String> {
    let v = rule.value.trim();
    if v.is_empty() || v.len() > 253 {
        return None;
    }
    if v.chars()
        .any(|c| c.is_whitespace() || (c as u32) < 0x20 || c as u32 == 0x7F || c == ',')
    {
        return None;
    }
    let kind_str = match rule.kind {
        RuleKind::DomainSuffix if DOMAIN_RE.is_match(v) => "DOMAIN-SUFFIX",
        RuleKind::Domain if DOMAIN_RE.is_match(v) => "DOMAIN",
        RuleKind::IpCidr if is_valid_ip_cidr(v) => {
            if v.contains(':') {
                "IP-CIDR6"
            } else {
                "IP-CIDR"
            }
        }
        RuleKind::ProcessName if !v.contains("..") && PROCESS_NAME_RE.is_match(v) => "PROCESS-NAME",
        _ => return None,
    };
    let extra = if rule.kind == RuleKind::IpCidr {
        ",no-resolve"
    } else {
        ""
    };
    Some(format!("{kind_str},{v},{}{extra}", rule.action.label()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::parse_single_uri;

    #[test]
    fn build_aetheria_auto_balancer_and_allow_lan_enforcement() {
        let hy2 = parse_single_uri(
            "hy2://pw123@nl.example.com:3478?obfs=webrtc&obfs-password=opw&backup-ports=3479,3480&sni=meet.example.com#NL%20WebRTC",
            "s1",
        )
        .unwrap();
        let vless = parse_single_uri(
            "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=reality&pbk=PK&sni=www.apple.com#DE%20Reality",
            "s1",
        )
        .unwrap();

        let mut st = VpnUiState {
            nodes: vec![hy2.clone(), vless],
            selected_node_id: hy2.id.clone(),
            connection_mode: ConnectionMode::VpnTun,
            auto_fastest_enabled: true,
            auto_goal: AutoGoal::Gaming,
            fragment_enabled: true,
            sing_mux_enabled: true,
            allow_lan_enabled: true,
            lan_password: "weak".into(),
            ..Default::default()
        };

        // Fail-closed: weak Allow LAN password MUST error.
        let core_dir = Path::new(".");
        assert!(build(&st, &hy2, core_dir, 17890, 19090, "secret123", 1053, None).is_err());

        // Strong CSPRNG password passes.
        let pw = generate_lan_password(24);
        assert!(pw.len() >= MIN_LAN_PASSWORD_LEN);
        st.lan_password = pw;

        let built = build(&st, &hy2, core_dir, 17890, 19090, "secret123", 1053, None).unwrap();
        assert!(built.auto_group_emitted);
        let root: Value = serde_json::from_str(&built.json_text).unwrap();
        assert_eq!(root["unified-delay"], true);
        assert_eq!(root["tun"]["mtu"], 1280);
        assert_eq!(root["tun"]["gso"], false);
        assert_eq!(root["allow-lan"], true);
        assert_eq!(root["bind-address"], "*");
        assert!(root["authentication"].as_array().unwrap().len() == 1);

        let auto_grp = root["proxy-groups"]
            .as_array()
            .unwrap()
            .iter()
            .find(|g| g["name"] == "AUTO")
            .unwrap();
        assert_eq!(auto_grp["goal"], "gaming");
        assert!(auto_grp["failover_delay"].as_i64().unwrap() >= 9);

        // Hy2 WebRTC must NOT get fragment-opts or smux; VLESS TLS must get both.
        let proxies = root["proxies"].as_array().unwrap();
        let p_hy2 = proxies.iter().find(|p| p["type"] == "hysteria2").unwrap();
        assert!(p_hy2.get("fragment-opts").is_none());
        assert!(p_hy2.get("smux").is_none());
        assert_eq!(p_hy2["disable-mtu-discovery"], true);
        assert_eq!(p_hy2["udp-mtu"], 1120);

        let p_vless = proxies.iter().find(|p| p["type"] == "vless").unwrap();
        assert!(p_vless.get("fragment-opts").is_some());
        assert!(p_vless.get("smux").is_some());
    }

    #[test]
    fn build_probe_config_is_passive_and_loopback_only() {
        let vless = parse_single_uri(
            "vless://11111111-2222-3333-4444-555555555555@de.example.com:443?security=tls#DE",
            "s1",
        )
        .unwrap();
        let st = VpnUiState {
            nodes: vec![vless],
            ..Default::default()
        };
        let built = build_probe_config(&st, 19191, "probe-secret").unwrap();
        let root: Value = serde_json::from_str(&built.json_text).unwrap();
        assert_eq!(root["tun"]["enable"], false);
        assert_eq!(root["dns"]["enable"], false);
        assert!(root.get("mixed-port").is_none());
        assert_eq!(root["external-controller"], "127.0.0.1:19191");
        assert_eq!(built.id_to_proxy_name.len(), 1);
        assert!(!built.auto_group_emitted);
    }
}
