use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::{
    AppSettings, CLASH_API_ADDR, ConnectionMode, MIXED_PROXY_PORT, Protocol, ProxyChain,
    RoutingMode, ServerNode, clash_api_secret,
};

pub const YANDEX_DOH_URL: &str = "https://common.dot.dns.yandex.net/dns-query";

pub fn normalize_perf_profile(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "low_latency" => "low_latency",
        "throughput" => "throughput",
        _ => "balanced",
    }
}

pub fn normalize_graphics_quality(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "high" => "high",
        "balanced" => "balanced",
        "lite" => "lite",
        _ => "auto",
    }
}

fn perf_tuning(profile: &str) -> (u16, u16) {
    // Returns (tun_mtu, keep_alive_interval_secs)
    match normalize_perf_profile(profile) {
        "low_latency" => (1420, 15),
        "throughput" => (9000, 60),
        _ => (1500, 30),
    }
}

/// Validates a multi-hop proxy chain (`entry != exit`, both exist, no duplicate/cycle).
pub fn is_valid_proxy_chain(chain: &ProxyChain, nodes: &[ServerNode], existing: &[ProxyChain]) -> bool {
    let name = chain.name.trim();
    if name.is_empty() || name.len() > 80 || chain.entry_node_id == chain.exit_node_id {
        return false;
    }
    if !nodes.iter().any(|n| n.id == chain.entry_node_id)
        || !nodes.iter().any(|n| n.id == chain.exit_node_id)
    {
        return false;
    }
    // Reject duplicate chain edges or 2-node reverse cycles (`A->B` + `B->A`).
    !existing.iter().any(|c| {
        (c.entry_node_id == chain.entry_node_id && c.exit_node_id == chain.exit_node_id)
            || (c.entry_node_id == chain.exit_node_id && c.exit_node_id == chain.entry_node_id)
    })
}

/// Validates a custom DoH URL (`https://` only, no userinfo/control chars/whitespace, valid host).
pub fn validate_doh_url(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 512 {
        return None;
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let parsed = url::Url::parse(trimmed).ok()?;
    if parsed.scheme() != "https" || !parsed.username().is_empty() || parsed.password().is_some() {
        return None;
    }
    let host = parsed.host_str()?;
    if !crate::subs::is_valid_server_host(host) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Validates a user routing rule (`DOMAIN-SUFFIX`/`DOMAIN`/`IP-CIDR`/`PROCESS-NAME` -> `DIRECT`/`PROXY`/`REJECT`).
pub fn validate_custom_rule(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 255 || trimmed.chars().any(char::is_control) {
        return None;
    }
    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    if parts.len() < 3 || parts.len() > 4 {
        return None;
    }
    let kind = parts[0].to_ascii_uppercase();
    let value = parts[1];
    let target = parts[2].to_ascii_uppercase();
    if !matches!(kind.as_str(), "DOMAIN-SUFFIX" | "DOMAIN" | "IP-CIDR" | "PROCESS-NAME") {
        return None;
    }
    if !matches!(target.as_str(), "DIRECT" | "PROXY" | "REJECT") {
        return None;
    }
    if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return None;
    }
    let extra = if parts.len() == 4 {
        if kind == "IP-CIDR" && parts[3].eq_ignore_ascii_case("no-resolve") {
            ",no-resolve"
        } else {
            return None;
        }
    } else {
        ""
    };
    match kind.as_str() {
        "DOMAIN-SUFFIX" | "DOMAIN" => {
            if !value.contains('.')
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return None;
            }
        }
        "IP-CIDR" => {
            let (addr_s, prefix_s) = value.split_once('/')?;
            let ip: std::net::IpAddr = addr_s.parse().ok()?;
            let prefix: u8 = prefix_s.parse().ok()?;
            let max_prefix = if ip.is_ipv4() { 32 } else { 128 };
            if prefix > max_prefix {
                return None;
            }
        }
        "PROCESS-NAME" => {
            if value.contains('/') || value.contains('\\') || value.contains("..") {
                return None;
            }
        }
        _ => return None,
    }
    Some(format!("{kind},{value},{target}{extra}"))
}

fn resolve_dns_nameservers(settings: &AppSettings) -> Vec<&'static str> {
    match settings.dns_preset.as_str() {
        "cloudflare" => vec!["https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query"],
        "quad9" => vec!["https://dns.quad9.net/dns-query", "https://9.9.9.9/dns-query"],
        "adguard" => vec![
            "https://dns.adguard-dns.com/dns-query",
            "https://94.140.14.14/dns-query",
        ],
        _ => vec![YANDEX_DOH_URL, "https://1.1.1.1/dns-query"],
    }
}

pub fn normalize_tun_stack(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "system" => "system",
        "mixed" => "mixed",
        "mips" => "mips",
        _ => "gvisor",
    }
}

pub fn normalize_client_fingerprint(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "chrome" => Some("chrome"),
        "firefox" => Some("firefox"),
        "safari" => Some("safari"),
        "random" => Some("random"),
        _ => None,
    }
}

/// Generates a clean, hardened Citrus (`getmikan/Citrus` / mihomo JSON schema) configuration
/// using default settings (kept for backwards compatibility and unit tests).
pub fn build_citrus_config(
    selected: &ServerNode,
    all_nodes: &[ServerNode],
    mode: ConnectionMode,
    routing: RoutingMode,
) -> (Value, HashMap<String, String>) {
    let settings = AppSettings {
        connection_mode: mode,
        routing_mode: routing,
        ..Default::default()
    };
    build_citrus_config_with_settings(selected, all_nodes, &settings)
}

/// Generates a clean, hardened Citrus (`getmikan/Citrus` / mihomo JSON schema) configuration
/// honoring all user security, DNS, TUN, fingerprint, adblock, auto-fastest, and custom rules settings.
/// Returns `(config_json, node_id_to_citrus_proxy_name)`.
pub fn build_citrus_config_with_settings(
    selected: &ServerNode,
    all_nodes: &[ServerNode],
    settings: &AppSettings,
) -> (Value, HashMap<String, String>) {
    let mode = settings.connection_mode;
    let routing = settings.routing_mode;
    let reject_insecure = settings.reject_insecure_tls;

    let mut proxies_json = Vec::new();
    let mut proxy_names = Vec::new();
    let mut used_names_lower: HashSet<String> = [
        "proxy",
        "auto",
        "direct",
        "reject",
        "reject-drop",
        "pass",
        "compatible",
        "global",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    let mut id_to_name = HashMap::new();

    // Selected node first, followed by remaining nodes so PROXY select group has the full list.
    let mut ordered: Vec<&ServerNode> = Vec::with_capacity(all_nodes.len().max(1));
    ordered.push(selected);
    for n in all_nodes {
        if n.id != selected.id {
            ordered.push(n);
        }
    }

    for node in ordered {
        if id_to_name.contains_key(&node.id) {
            continue;
        }
        if reject_insecure && (node.skip_cert_verify || node.insecure) {
            continue;
        }
        if node.raw_proxy_config.as_ref().is_some_and(|v| {
            v.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("vmess") || t.eq_ignore_ascii_case("direct") || t.eq_ignore_ascii_case("reject"))
        }) {
            continue;
        }
        if !crate::subs::is_valid_server_host(&node.server) {
            continue;
        }
        let base_name = if node.name.trim().is_empty() {
            format!("{}:{}", node.server, node.port)
        } else {
            node.name.trim().to_string()
        };
        let mut candidate = base_name.clone();
        let mut suffix = 2usize;
        while !used_names_lower.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("{base_name} #{suffix}");
            suffix += 1;
        }
        proxies_json.push(node_to_citrus_proxy_named_opts(node, &candidate, reject_insecure));
        proxy_names.push(candidate.clone());
        id_to_name.insert(node.id.clone(), candidate);
    }

    let tun_enable = mode == ConnectionMode::VpnTun;
    let (tun_mtu, keep_alive_interval) = perf_tuning(&settings.perf_profile);

    // Emit multi-hop ProxyChain outbounds via `dialer-proxy` (cycle-guarded).
    let nodes_by_id: HashMap<&str, &ServerNode> =
        all_nodes.iter().map(|n| (n.id.as_str(), n)).collect();
    let mut chain_names = Vec::new();
    for chain in &settings.proxy_chains {
        if chain.entry_node_id == chain.exit_node_id {
            continue;
        }
        let (Some(entry_name), Some(exit_node)) = (
            id_to_name.get(&chain.entry_node_id).cloned(),
            nodes_by_id.get(chain.exit_node_id.as_str()).copied(),
        ) else {
            continue;
        };
        if reject_insecure && (exit_node.skip_cert_verify || exit_node.insecure) {
            continue;
        }
        if !crate::subs::is_valid_server_host(&exit_node.server) {
            continue;
        }
        let base_chain = if chain.name.trim().is_empty() {
            format!("Chain {}", exit_node.name)
        } else {
            format!("Chain: {}", chain.name.trim())
        };
        let mut candidate = base_chain.clone();
        let mut suffix = 2usize;
        while !used_names_lower.insert(candidate.to_ascii_lowercase()) {
            candidate = format!("{base_chain} #{suffix}");
            suffix += 1;
        }
        let mut chain_proxy = node_to_citrus_proxy_named_opts(exit_node, &candidate, reject_insecure);
        if let Some(obj) = chain_proxy.as_object_mut() {
            obj.insert("dialer-proxy".to_string(), json!(entry_name));
        }
        proxies_json.push(chain_proxy);
        chain_names.push(candidate.clone());
        id_to_name.insert(chain.id.clone(), candidate);
    }

    let mut rules = vec![
        Value::String("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,100.64.0.0/10,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,169.254.0.0/16,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,224.0.0.0/4,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR6,::/0,REJECT,no-resolve".to_string()),
    ];

    for raw_rule in &settings.custom_rules {
        if let Some(valid) = validate_custom_rule(raw_rule) {
            rules.push(Value::String(valid));
        }
    }

    let rules_dir = crate::paths::core_dir().join("rules");
    let local_ru = rules_dir.join("category-ru.mrs");
    let local_ru_ip = rules_dir.join("ru-ip.mrs");
    let local_blocked_dom = rules_dir.join("ru-blocked-domain.mrs");
    let local_blocked_ip = rules_dir.join("ru-blocked-ip.mrs");
    let local_ads = rules_dir.join("category-ads-all.mrs");

    let mut rule_providers = Map::new();
    let use_mrs = settings.use_mrs_rules;
    let has_ru_mrs = use_mrs && local_ru.is_file();
    let has_ru_ip_mrs = use_mrs && local_ru_ip.is_file();
    let has_blocked_mrs = use_mrs && local_blocked_dom.is_file() && local_blocked_ip.is_file();
    let has_ads_mrs = use_mrs && local_ads.is_file();

    if settings.adblock_enabled {
        if has_ads_mrs {
            rule_providers.insert(
                "ads-reject".to_string(),
                json!({
                    "type": "file",
                    "behavior": "domain",
                    "format": "mrs",
                    "path": "./rules/category-ads-all.mrs"
                }),
            );
            rules.push(Value::String("RULE-SET,ads-reject,REJECT".to_string()));
        } else {
            rules.push(Value::String("GEOSITE,category-ads-all,REJECT".to_string()));
        }
    }

    let mut needs_geodata = settings.adblock_enabled && !has_ads_mrs;

    match routing {
        RoutingMode::AllExceptRu => {
            if has_ru_mrs {
                rule_providers.insert(
                    "ru-direct".to_string(),
                    json!({
                        "type": "file",
                        "behavior": "domain",
                        "format": "mrs",
                        "path": "./rules/category-ru.mrs"
                    }),
                );
                rules.push(Value::String("RULE-SET,ru-direct,DIRECT".to_string()));
            } else {
                needs_geodata = true;
                rules.push(Value::String("GEOSITE,category-ru,DIRECT".to_string()));
            }
            if has_ru_ip_mrs {
                rule_providers.insert(
                    "ru-ip".to_string(),
                    json!({
                        "type": "file",
                        "behavior": "ipcidr",
                        "format": "mrs",
                        "path": "./rules/ru-ip.mrs"
                    }),
                );
                rules.push(Value::String("RULE-SET,ru-ip,DIRECT,no-resolve".to_string()));
            } else {
                needs_geodata = true;
                rules.push(Value::String("GEOIP,RU,DIRECT".to_string()));
            }
            rules.push(Value::String("MATCH,PROXY".to_string()));
        }
        RoutingMode::RuBlocked => {
            if has_blocked_mrs {
                rule_providers.insert(
                    "ru-blocked-domain".to_string(),
                    json!({
                        "type": "file",
                        "behavior": "domain",
                        "format": "mrs",
                        "path": "./rules/ru-blocked-domain.mrs"
                    }),
                );
                rule_providers.insert(
                    "ru-blocked-ip".to_string(),
                    json!({
                        "type": "file",
                        "behavior": "ipcidr",
                        "format": "mrs",
                        "path": "./rules/ru-blocked-ip.mrs"
                    }),
                );
                rules.push(Value::String("RULE-SET,ru-blocked-domain,PROXY".to_string()));
                rules.push(Value::String("RULE-SET,ru-blocked-ip,PROXY,no-resolve".to_string()));
            } else {
                needs_geodata = true;
                rules.push(Value::String("GEOSITE,category-ru,DIRECT".to_string()));
                rules.push(Value::String("GEOIP,RU,DIRECT".to_string()));
            }
            rules.push(Value::String(
                if has_blocked_mrs { "MATCH,DIRECT" } else { "MATCH,PROXY" }.to_string(),
            ));
        }
        RoutingMode::Global => {
            rules.push(Value::String("MATCH,PROXY".to_string()));
        }
        RoutingMode::OnlyRu => {
            if has_ru_mrs {
                rule_providers.insert(
                    "ru-direct".to_string(),
                    json!({
                        "type": "file",
                        "behavior": "domain",
                        "format": "mrs",
                        "path": "./rules/category-ru.mrs"
                    }),
                );
                rules.push(Value::String("RULE-SET,ru-direct,PROXY".to_string()));
            } else {
                needs_geodata = true;
                rules.push(Value::String("GEOSITE,category-ru,PROXY".to_string()));
            }
            if has_ru_ip_mrs {
                rule_providers.insert(
                    "ru-ip".to_string(),
                    json!({
                        "type": "file",
                        "behavior": "ipcidr",
                        "format": "mrs",
                        "path": "./rules/ru-ip.mrs"
                    }),
                );
                rules.push(Value::String("RULE-SET,ru-ip,PROXY,no-resolve".to_string()));
            } else {
                needs_geodata = true;
                rules.push(Value::String("GEOIP,RU,PROXY".to_string()));
            }
            rules.push(Value::String("MATCH,DIRECT".to_string()));
        }
    }

    let mut nameserver_policy = Map::new();
    nameserver_policy.insert("*.lan".to_string(), json!("system"));
    nameserver_policy.insert("*.local".to_string(), json!("system"));
    if matches!(routing, RoutingMode::AllExceptRu | RoutingMode::RuBlocked) {
        nameserver_policy.insert(
            if has_ru_mrs { "rule-set:ru-direct" } else { "geosite:category-ru" }.to_string(),
            json!([YANDEX_DOH_URL]),
        );
    }

    let nameservers: Vec<String> = if settings.dns_preset == "custom" {
        if let Some(custom) = validate_doh_url(&settings.custom_dns_url) {
            vec![custom, "https://1.1.1.1/dns-query".to_string()]
        } else {
            resolve_dns_nameservers(settings)
                .into_iter()
                .map(str::to_string)
                .collect()
        }
    } else {
        resolve_dns_nameservers(settings)
            .into_iter()
            .map(str::to_string)
            .collect()
    };

    let enhanced_mode = if settings.fake_ip_enabled {
        "fake-ip"
    } else {
        "redir-host"
    };
    let tun_stack = normalize_tun_stack(&settings.tun_stack);

    let mut proxy_groups = Vec::new();
    let mut select_proxies = proxy_names.clone();
    select_proxies.extend(chain_names.iter().cloned());
    if settings.auto_fastest_enabled && !proxy_names.is_empty() {
        proxy_groups.push(json!({
            "name": "AUTO",
            "type": "url-test",
            "url": "https://cp.cloudflare.com/generate_204",
            "interval": 300,
            "tolerance": 50,
            "proxies": proxy_names
        }));
        select_proxies.insert(0, "AUTO".to_string());
    }
    proxy_groups.push(json!({
        "name": "PROXY",
        "type": "select",
        "proxies": select_proxies
    }));

    let mut cfg = json!({
        "mixed-port": MIXED_PROXY_PORT,
        "allow-lan": false,
        "mode": "rule",
        "log-level": if cfg!(debug_assertions) { "info" } else { "warning" },
        "ipv6": false,
        "unified-delay": true,
        "tcp-concurrent": true,
        "keep-alive-interval": keep_alive_interval,
        "external-controller": CLASH_API_ADDR,
        "secret": clash_api_secret(),
        "geodata-mode": needs_geodata,
        "geodata-loader": "memconservative",
        "geo-auto-update": false,
        "find-process-mode": "strict",
        "experimental": {
            "quic-go-disable-gso": settings.quic_disable_gso
        },
        "profile": {
            "store-selected": false,
            "store-fake-ip": true
        },
        "sniffer": {
            "enable": true,
            "force-dns-mapping": true,
            "parse-pure-ip": true,
            "override-destination": true,
            "sniff": {
                "HTTP": { "ports": [80, "8080-8880"], "override-destination": true },
                "TLS": { "ports": [443, 8443] },
                "QUIC": { "ports": [443, 8443] }
            }
        },
        "dns": {
            "enable": true,
            "listen": "127.0.0.1:1053",
            "ipv6": false,
            "respect-rules": true,
            "enhanced-mode": enhanced_mode,
            "fake-ip-range": "198.18.0.1/16",
            "fake-ip-filter-mode": "blacklist",
            "fake-ip-filter": [
                "*.lan",
                "*.local",
                "localhost.ptlogin2.qq.com",
                "+.msftconnecttest.com",
                "+.msftncsi.com",
                "time.*.com",
                "ntp.*.com"
            ],
            "proxy-server-nameserver": [
                "https://1.1.1.1/dns-query",
                "https://9.9.9.9/dns-query",
                "tls://1.1.1.1:853"
            ],
            "default-nameserver": [
                "https://1.1.1.1/dns-query",
                "https://9.9.9.9/dns-query"
            ],
            "nameserver": nameservers,
            "nameserver-policy": nameserver_policy
        },
        "tun": {
            "enable": tun_enable,
            "device": "ASTAT",
            "stack": tun_stack,
            "mtu": tun_mtu,
            "gso": true,
            "gso-max-size": 65536,
            "inet6-address": [
                "fdfe:dcba:9876::1/126"
            ],
            "auto-route": true,
            "auto-detect-interface": true,
            "strict-route": true,
            "route-exclude-address": [
                "10.0.0.0/8",
                "100.64.0.0/10",
                "169.254.0.0/16",
                "172.16.0.0/12",
                "192.168.0.0/16",
                "224.0.0.0/4"
            ],
            "dns-hijack": [
                "any:53",
                "tcp://any:53"
            ]
        },
        "proxies": proxies_json,
        "proxy-groups": proxy_groups,
        "rules": rules
    });

    if !rule_providers.is_empty() {
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("rule-providers".to_string(), Value::Object(rule_providers));
        }
    }

    if let Some(fp) = normalize_client_fingerprint(&settings.client_fingerprint) {
        if let Some(obj) = cfg.as_object_mut() {
            obj.insert("global-client-fingerprint".to_string(), json!(fp));
        }
    }

    (cfg, id_to_name)
}

fn is_allowed_raw_proxy_key(key: &str) -> bool {
    matches!(
        key,
        "type"
            | "server"
            | "port"
            | "udp"
            | "uuid"
            | "password"
            | "cipher"
            | "flow"
            | "network"
            | "tls"
            | "servername"
            | "sni"
            | "alpn"
            | "client-fingerprint"
            | "skip-cert-verify"
            | "fingerprint"
            | "packet-encoding"
            | "reality-opts"
            | "ws-opts"
            | "grpc-opts"
            | "h2-opts"
            | "http-opts"
            | "xhttp-opts"
            | "ports"
            | "mport"
            | "up"
            | "down"
            | "obfs"
            | "obfs-password"
            | "obfs-min-packet-size"
            | "obfs-max-packet-size"
            | "auth-str"
            | "hop-interval"
            | "congestion-controller"
            | "udp-relay-mode"
            | "reduce-rtt"
            | "disable-sni"
            | "heartbeat-interval"
            | "request-timeout"
            | "max-udp-relay-packet-size"
            | "fast-open"
            | "ip"
            | "ipv6"
            | "private-key"
            | "public-key"
            | "pre-shared-key"
            | "reserved"
            | "mtu"
            | "peers"
            | "remote-dns-resolve"
            | "dns"
            | "username"
            | "idle-session-check-interval"
            | "idle-session-timeout"
            | "min-idle-session"
            | "udp-over-tcp"
            | "udp-over-tcp-version"
            | "encryption"
            | "header"
            | "headers"
            | "path"
            | "host"
            | "mode"
    )
}

fn sanitize_raw_json_value(v: &Value, depth: usize) -> Option<Value> {
    if depth > 6 {
        return None;
    }
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => Some(v.clone()),
        Value::String(s) => {
            if s.len() > 4096 || s.chars().any(|c| c == '\r' || c == '\n' || c == '\0') {
                None
            } else {
                Some(Value::String(s.clone()))
            }
        }
        Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len().min(64));
            for item in arr.iter().take(64) {
                if let Some(clean) = sanitize_raw_json_value(item, depth + 1) {
                    out.push(clean);
                }
            }
            Some(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, val) in map.iter().take(64) {
                if k.chars().any(|c| c.is_control()) {
                    continue;
                }
                if let Some(clean) = sanitize_raw_json_value(val, depth + 1) {
                    out.insert(k.clone(), clean);
                }
            }
            Some(Value::Object(out))
        }
    }
}

pub fn node_to_citrus_proxy(node: &ServerNode) -> Value {
    node_to_citrus_proxy_named(node, &node.name)
}

pub fn node_to_citrus_proxy_named(node: &ServerNode, unique_name: &str) -> Value {
    node_to_citrus_proxy_named_opts(node, unique_name, false)
}

pub fn node_to_citrus_proxy_named_opts(
    node: &ServerNode,
    unique_name: &str,
    reject_insecure_tls: bool,
) -> Value {
    if let Some(Value::Object(raw_map)) = &node.raw_proxy_config {
        let mut cloned = Map::new();
        for (k, v) in raw_map {
            if !is_allowed_raw_proxy_key(k) {
                continue;
            }
            if reject_insecure_tls && k == "skip-cert-verify" {
                continue;
            }
            if k == "server" {
                if !v.as_str().is_some_and(crate::subs::is_valid_server_host) {
                    cloned.insert(k.clone(), json!(node.server));
                    continue;
                }
            }
            if k == "port" {
                if !v.as_u64().is_some_and(|p| p > 0 && p <= 65535) {
                    cloned.insert(k.clone(), json!(node.port));
                    continue;
                }
            }
            if let Some(clean) = sanitize_raw_json_value(v, 0) {
                cloned.insert(k.clone(), clean);
            }
        }
        cloned.insert("name".into(), json!(unique_name));
        if !cloned.contains_key("udp") {
            cloned.insert("udp".into(), json!(true));
        }
        return Value::Object(cloned);
    }

    let allow_skip = node.skip_cert_verify && !reject_insecure_tls;

    let mut m = Map::new();
    m.insert("name".into(), json!(unique_name));
    m.insert("server".into(), json!(node.server));
    m.insert("port".into(), json!(node.port));
    m.insert("udp".into(), json!(true));

    match node.protocol {
        Protocol::Hysteria2 => {
            m.insert("type".into(), json!("hysteria2"));
            m.insert("password".into(), json!(node.credential));
            if let Some(mport) = &node.mport {
                m.insert("ports".into(), json!(mport));
            }
            if let Some(up) = node.up_mbps {
                m.insert("up".into(), json!(format!("{up} mbps")));
            }
            if let Some(down) = node.down_mbps {
                m.insert("down".into(), json!(format!("{down} mbps")));
            }
            if let Some(obfs) = &node.obfs {
                m.insert("obfs".into(), json!(obfs.kind));
                if !obfs.password.is_empty() {
                    m.insert("obfs-password".into(), json!(obfs.password));
                }
                if let Some(min_sz) = obfs.min_packet_size {
                    m.insert("obfs-min-packet-size".into(), json!(min_sz));
                }
                if let Some(max_sz) = obfs.max_packet_size {
                    m.insert("obfs-max-packet-size".into(), json!(max_sz));
                }
            }
            if let Some(sni) = &node.sni {
                m.insert("sni".into(), json!(sni));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if let Some(pin) = &node.pin_sha256 {
                m.insert("fingerprint".into(), json!(pin));
            }
        }
        Protocol::Vless => {
            m.insert("type".into(), json!("vless"));
            m.insert("uuid".into(), json!(node.credential));
            m.insert("tls".into(), json!(node.tls));
            if let Some(flow) = &node.flow {
                m.insert("flow".into(), json!(flow));
            }
            if let Some(sni) = &node.sni {
                m.insert("servername".into(), json!(sni));
            }
            if let Some(fp) = &node.fingerprint {
                m.insert("client-fingerprint".into(), json!(fp));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if let Some(r) = &node.reality {
                let mut rm = Map::new();
                rm.insert("public-key".into(), json!(r.public_key));
                if !r.short_id.is_empty() {
                    rm.insert("short-id".into(), json!(r.short_id));
                }
                m.insert("reality-opts".into(), Value::Object(rm));
            }
            let net = node.transport.network.as_str();
            m.insert("network".into(), json!(net));
            match net {
                "ws" => {
                    let mut ws = Map::new();
                    ws.insert(
                        "path".into(),
                        json!(node.transport.path.clone().unwrap_or_else(|| "/".into())),
                    );
                    if let Some(h) = &node.transport.host {
                        ws.insert("headers".into(), json!({ "Host": h }));
                    }
                    m.insert("ws-opts".into(), Value::Object(ws));
                }
                "grpc" => {
                    if let Some(svc) = &node.transport.service_name {
                        m.insert("grpc-opts".into(), json!({ "grpc-service-name": svc }));
                    }
                }
                "xhttp" | "splithttp" => {
                    let mut xh = Map::new();
                    xh.insert(
                        "path".into(),
                        json!(node.transport.path.clone().unwrap_or_else(|| "/".into())),
                    );
                    if let Some(h) = &node.transport.host {
                        xh.insert("host".into(), json!(h));
                    }
                    if let Some(md) = &node.transport.mode {
                        xh.insert("mode".into(), json!(md));
                    }
                    m.insert("xhttp-opts".into(), Value::Object(xh));
                }
                _ => {}
            }
        }
        Protocol::Trojan => {
            m.insert("type".into(), json!("trojan"));
            m.insert("password".into(), json!(node.credential));
            if let Some(sni) = &node.sni {
                m.insert("sni".into(), json!(sni));
            }
            if let Some(fp) = &node.fingerprint {
                m.insert("client-fingerprint".into(), json!(fp));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            let net = node.transport.network.as_str();
            if net != "tcp" {
                m.insert("network".into(), json!(net));
            }
            if net == "ws" {
                let mut ws = Map::new();
                ws.insert(
                    "path".into(),
                    json!(node.transport.path.clone().unwrap_or_else(|| "/".into())),
                );
                if let Some(h) = &node.transport.host {
                    ws.insert("headers".into(), json!({ "Host": h }));
                }
                m.insert("ws-opts".into(), Value::Object(ws));
            } else if net == "grpc" {
                if let Some(svc) = &node.transport.service_name {
                    m.insert("grpc-opts".into(), json!({ "grpc-service-name": svc }));
                }
            }
        }
        Protocol::Shadowsocks => {
            m.insert("type".into(), json!("ss"));
            m.insert(
                "cipher".into(),
                json!(node.cipher.as_deref().unwrap_or("aes-256-gcm")),
            );
            m.insert("password".into(), json!(node.credential));
        }
        Protocol::Tuic => {
            m.insert("type".into(), json!("tuic"));
            m.insert("uuid".into(), json!(node.credential));
            if let Some(pw) = &node.cipher {
                if !pw.is_empty() {
                    m.insert("password".into(), json!(pw));
                }
            }
            if let Some(sni) = &node.sni {
                m.insert("sni".into(), json!(sni));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            m.insert("congestion-controller".into(), json!("bbr"));
            m.insert("udp-relay-mode".into(), json!("native"));
        }
        Protocol::WireGuard => {
            m.insert("type".into(), json!("wireguard"));
            m.insert("private-key".into(), json!(node.credential));
            if let Some(pub_k) = node
                .reality
                .as_ref()
                .map(|r| r.public_key.as_str())
                .filter(|s| !s.is_empty())
            {
                m.insert("public-key".into(), json!(pub_k));
            }
            m.insert("remote-dns-resolve".into(), json!(true));
        }
        Protocol::Anytls => {
            m.insert("type".into(), json!("anytls"));
            m.insert("password".into(), json!(node.credential));
            if let Some(sni) = &node.sni {
                m.insert("sni".into(), json!(sni));
            }
            if let Some(fp) = &node.fingerprint {
                m.insert("client-fingerprint".into(), json!(fp));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
            if !node.alpn.is_empty() {
                m.insert("alpn".into(), json!(node.alpn));
            }
        }
        Protocol::Socks5 => {
            m.insert("type".into(), json!("socks5"));
            if let Some(user) = node.flow.as_deref().filter(|s| !s.is_empty()) {
                m.insert("username".into(), json!(user));
            }
            if !node.credential.is_empty() {
                m.insert("password".into(), json!(node.credential));
            }
            if node.tls {
                m.insert("tls".into(), json!(true));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
        }
        Protocol::Http => {
            m.insert("type".into(), json!("http"));
            if let Some(user) = node.flow.as_deref().filter(|s| !s.is_empty()) {
                m.insert("username".into(), json!(user));
            }
            if !node.credential.is_empty() {
                m.insert("password".into(), json!(node.credential));
            }
            if node.tls {
                m.insert("tls".into(), json!(true));
            }
            if let Some(sni) = &node.sni {
                m.insert("sni".into(), json!(sni));
            }
            if allow_skip {
                m.insert("skip-cert-verify".into(), json!(true));
            }
        }
    }

    if let Some(extra) = &node.extra_params {
        for (k, v) in extra {
            if is_allowed_raw_proxy_key(k)
                && !(reject_insecure_tls && k == "skip-cert-verify")
                && !m.contains_key(k)
            {
                if let Some(clean) = sanitize_raw_json_value(v, 0) {
                    m.insert(k.clone(), clean);
                }
            }
        }
    }

    Value::Object(m)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::subs::parse_uri;

    #[test]
    fn builds_citrus_config_with_gecko_and_tun() {
        let node = parse_uri(
            "hysteria2://pass@1.2.3.4:443/?obfs=gecko&obfs-password=gpass&sni=test.org#FI-Gecko",
            "G",
        )
        .unwrap();
        let (cfg, _) = build_citrus_config(&node, std::slice::from_ref(&node), ConnectionMode::VpnTun, RoutingMode::AllExceptRu);
        assert_eq!(cfg["tun"]["enable"], true);
        assert_eq!(cfg["tun"]["device"], "ASTAT");
        assert_eq!(cfg["tun"]["stack"], "gvisor");
        assert_eq!(cfg["tun"]["strict-route"], true);
        assert_eq!(cfg["tun"]["dns-hijack"], json!(["any:53", "tcp://any:53"]));
        assert_eq!(cfg["dns"]["listen"], "127.0.0.1:1053");
        assert_eq!(cfg["dns"]["respect-rules"], true);
        assert_eq!(cfg["sniffer"]["enable"], true);
        assert_eq!(cfg["proxies"][0]["type"], "hysteria2");
        assert_eq!(cfg["proxies"][0]["obfs"], "gecko");
        assert_eq!(cfg["proxies"][0]["obfs-password"], "gpass");
        let rules = cfg["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r == "IP-CIDR6,::/0,REJECT,no-resolve"));
        assert!(rules.iter().any(|r| r == "GEOSITE,category-ru,DIRECT"));
        assert!(rules.iter().any(|r| r == "GEOIP,RU,DIRECT"));
    }

    #[test]
    fn builds_citrus_config_for_vless_xhttp_and_only_ru() {
        let node = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@5.6.7.8:443?security=reality&pbk=PK&sid=SID&sni=ex.com&type=xhttp&path=/api#RU-Tunnel",
            "G",
        )
        .unwrap();
        let (cfg, _) = build_citrus_config(&node, std::slice::from_ref(&node), ConnectionMode::SystemProxy, RoutingMode::OnlyRu);
        assert_eq!(cfg["tun"]["enable"], false);
        assert_eq!(cfg["proxies"][0]["network"], "xhttp");
        assert_eq!(cfg["proxies"][0]["xhttp-opts"]["path"], "/api");
        let rules = cfg["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r == "GEOSITE,category-ru,PROXY"));
        assert!(rules.iter().any(|r| r == "MATCH,DIRECT"));
    }

    #[test]
    fn builds_citrus_config_for_shadowsocks() {
        let node = parse_uri(
            "ss://aes-256-gcm:secretpass@1.2.3.4:8388#DE-SS",
            "G",
        )
        .unwrap();
        let (cfg, _) = build_citrus_config(&node, std::slice::from_ref(&node), ConnectionMode::SystemProxy, RoutingMode::AllExceptRu);
        assert_eq!(cfg["proxies"][0]["type"], "ss");
        assert_eq!(cfg["proxies"][0]["cipher"], "aes-256-gcm");
        assert_eq!(cfg["proxies"][0]["password"], "secretpass");
    }

    #[test]
    fn preserves_raw_mikan_yaml_proxy_fields_and_hardens_tun_dns() {
        let mut node = parse_uri(
            "hysteria2://pw@9.9.9.9:443/?obfs=gecko&obfs-password=gp#SE-Gecko",
            "Mikan",
        )
        .unwrap();
        node.raw_proxy_config = Some(json!({
            "name": "Original",
            "type": "hysteria2",
            "server": "9.9.9.9",
            "port": 443,
            "password": "pw",
            "obfs": "gecko",
            "obfs-password": "gp",
            "obfs-min-packet-size": 120,
            "dialer-proxy": "DIRECT",
            "interface-name": "Ethernet",
            "routing-mark": 123,
            "plugin": "evil",
            "ca-str": "-----BEGIN CERT-----"
        }));
        let (cfg, id_map) = build_citrus_config(&node, std::slice::from_ref(&node), ConnectionMode::VpnTun, RoutingMode::AllExceptRu);
        assert_eq!(cfg["proxies"][0]["obfs"], "gecko");
        assert_eq!(cfg["proxies"][0]["obfs-min-packet-size"], 120);
        assert!(cfg["proxies"][0].get("dialer-proxy").is_none());
        assert!(cfg["proxies"][0].get("interface-name").is_none());
        assert!(cfg["proxies"][0].get("routing-mark").is_none());
        assert!(cfg["proxies"][0].get("plugin").is_none());
        assert!(cfg["proxies"][0].get("ca-str").is_none());
        assert_eq!(cfg["proxies"][0]["udp"], true);
        assert_eq!(cfg["tun"]["inet6-address"], json!(["fdfe:dcba:9876::1/126"]));
        assert_eq!(id_map.get(&node.id).map(String::as_str), Some("Gecko"));
    }

    #[test]
    fn renames_reserved_proxy_names_and_scopes_dns_policy() {
        let mut p1 = parse_uri("ss://aes-256-gcm:pw@1.1.1.1:8388#PROXY", "G").unwrap();
        p1.name = "PROXY".to_string();
        let mut p2 = parse_uri("ss://aes-256-gcm:pw@2.2.2.2:8388#direct", "G").unwrap();
        p2.name = "direct".to_string();

        let (cfg_global, ids_global) = build_citrus_config(&p1, &[p1.clone(), p2.clone()], ConnectionMode::VpnTun, RoutingMode::Global);
        assert_eq!(ids_global.get(&p1.id).map(String::as_str), Some("PROXY #2"));
        assert_eq!(ids_global.get(&p2.id).map(String::as_str), Some("direct #2"));
        assert!(cfg_global["dns"]["nameserver-policy"].get("geosite:category-ru").is_none());
        assert_eq!(cfg_global["dns"]["nameserver-policy"]["*.lan"], "system");
        assert_eq!(cfg_global["dns"]["nameserver-policy"]["*.local"], "system");

        let (cfg_all, _) = build_citrus_config(&p1, &[p1.clone()], ConnectionMode::VpnTun, RoutingMode::AllExceptRu);
        assert!(cfg_all["dns"]["nameserver-policy"].get("geosite:category-ru").is_some());

        let (cfg_ru, _) = build_citrus_config(&p1, std::slice::from_ref(&p1), ConnectionMode::VpnTun, RoutingMode::OnlyRu);
        assert!(cfg_ru["dns"]["nameserver-policy"].get("geosite:category-ru").is_none());
    }

    #[test]
    fn honors_v340_dns_tun_fingerprint_adblock_auto_rules_and_reject_insecure() {
        let safe = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@safe.example.com:443?security=tls&sni=safe.example.com#Safe",
            "G",
        )
        .unwrap();
        let insecure = parse_uri(
            "trojan://pw@bad.example.com:443?sni=bad.example.com&allowInsecure=1#Bad",
            "G",
        )
        .unwrap();
        assert!(insecure.insecure);

        let settings = AppSettings {
            connection_mode: ConnectionMode::VpnTun,
            routing_mode: RoutingMode::AllExceptRu,
            dns_preset: "custom".to_string(),
            custom_dns_url: "https://dns.example.org/dns-query".to_string(),
            fake_ip_enabled: false,
            tun_stack: "mixed".to_string(),
            reject_insecure_tls: true,
            client_fingerprint: "firefox".to_string(),
            auto_fastest_enabled: true,
            adblock_enabled: true,
            custom_rules: vec![
                "domain-suffix,example.com,direct".to_string(),
                "IP-CIDR,198.51.100.0/24,PROXY,no-resolve".to_string(),
                "INVALID,bad.com,REJECT".to_string(),
                "DOMAIN,evil\r\n.com,DIRECT".to_string(),
            ],
            ..Default::default()
        };

        let (cfg, _) = build_citrus_config_with_settings(&safe, &[safe.clone(), insecure], &settings);
        assert_eq!(cfg["unified-delay"], true);
        assert_eq!(cfg["geodata-loader"], "memconservative");
        assert_eq!(cfg["global-client-fingerprint"], "firefox");
        assert_eq!(cfg["dns"]["enhanced-mode"], "redir-host");
        assert_eq!(cfg["dns"]["nameserver"][0], "https://dns.example.org/dns-query");
        assert_eq!(cfg["dns"]["default-nameserver"][0], "https://1.1.1.1/dns-query");
        assert_eq!(cfg["dns"]["nameserver-policy"]["geosite:category-ru"], json!([YANDEX_DOH_URL]));
        assert_eq!(cfg["tun"]["stack"], "mixed");
        assert_eq!(cfg["tun"]["strict-route"], true);
        assert_eq!(cfg["proxies"].as_array().unwrap().len(), 1);
        let groups = cfg["proxy-groups"].as_array().unwrap();
        assert_eq!(groups[0]["name"], "AUTO");
        assert_eq!(groups[0]["type"], "url-test");
        assert_eq!(groups[1]["proxies"][0], "AUTO");
        let rules = cfg["rules"].as_array().unwrap();
        assert!(rules.iter().any(|r| r == "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve"));
        assert!(rules.iter().any(|r| r == "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve"));
        assert!(rules.iter().any(|r| r == "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve"));
        assert!(rules.iter().any(|r| r == "DOMAIN-SUFFIX,example.com,DIRECT"));
        assert!(rules.iter().any(|r| r == "IP-CIDR,198.51.100.0/24,PROXY,no-resolve"));
        assert!(rules.iter().any(|r| r == "GEOSITE,category-ads-all,REJECT"));
        assert!(!rules.iter().any(|r| r.as_str().unwrap_or("").contains("INVALID")));
    }

    #[test]
    fn validates_doh_urls_and_custom_rules() {
        assert!(validate_doh_url("https://dns.quad9.net/dns-query").is_some());
        assert!(validate_doh_url("http://1.1.1.1/dns-query").is_none());
        assert!(validate_doh_url("https://127.0.0.1/dns-query").is_none());
        assert!(validate_doh_url("https://user:pw@dns.example.com/q").is_none());

        assert_eq!(
            validate_custom_rule("process-name,Telegram.exe,proxy"),
            Some("PROCESS-NAME,Telegram.exe,PROXY".to_string())
        );
        assert!(validate_custom_rule("IP-CIDR,999.0.0.1/24,DIRECT").is_none());
        assert!(validate_custom_rule("DOMAIN,example.com,ALLOW").is_none());
        assert!(validate_custom_rule("PROCESS-NAME,..\\evil.exe,DIRECT").is_none());
    }

    #[test]
    fn builds_perf_profile_mrs_providers_and_proxy_chains() {
        let entry = parse_uri(
            "vless://11111111-2222-3333-4444-555555555555@entry.example.com:443?security=tls&sni=entry.example.com#Entry",
            "G",
        )
        .unwrap();
        let exit = parse_uri(
            "trojan://pw@exit.example.com:443?sni=exit.example.com#Exit",
            "G",
        )
        .unwrap();
        let chain = ProxyChain {
            id: "chain-1".to_string(),
            name: "DoubleHop".to_string(),
            entry_node_id: entry.id.clone(),
            exit_node_id: exit.id.clone(),
        };
        assert!(is_valid_proxy_chain(&chain, &[entry.clone(), exit.clone()], &[]));
        let reverse = ProxyChain {
            id: "chain-2".to_string(),
            name: "Loop".to_string(),
            entry_node_id: exit.id.clone(),
            exit_node_id: entry.id.clone(),
        };
        assert!(!is_valid_proxy_chain(&reverse, &[entry.clone(), exit.clone()], std::slice::from_ref(&chain)));

        let settings = AppSettings {
            connection_mode: ConnectionMode::VpnTun,
            perf_profile: "throughput".to_string(),
            use_mrs_rules: true,
            adblock_enabled: true,
            proxy_chains: vec![chain],
            ..Default::default()
        };
        let (cfg, map) = build_citrus_config_with_settings(&entry.clone(), &[entry, exit], &settings);
        assert_eq!(cfg["tun"]["mtu"], 9000);
        assert_eq!(cfg["tun"]["gso"], true);
        assert_eq!(cfg["tun"]["gso-max-size"], 65536);
        assert_eq!(cfg["keep-alive-interval"], 60);
        assert_eq!(cfg["tcp-concurrent"], true);
        assert_eq!(cfg["profile"]["store-fake-ip"], true);
        // No unverified HTTP rule-providers emitted when local .mrs files aren't staged in unit tests:
        assert!(cfg.get("rule-providers").is_none() || cfg["rule-providers"]["ru-direct"]["type"] == "file");
        assert_eq!(normalize_tun_stack("mips"), "mips");
        let chain_name = map.get("chain-1").expect("chain mapped");
        let chain_obj = cfg["proxies"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == chain_name.as_str())
            .expect("chain outbound");
        assert_eq!(chain_obj["dialer-proxy"], "Entry");
    }
}
