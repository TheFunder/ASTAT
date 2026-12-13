use std::collections::{HashMap, HashSet};

use serde_json::{Map, Value, json};

use crate::{
    CLASH_API_ADDR, clash_api_secret, ConnectionMode, MIXED_PROXY_PORT, Protocol, RoutingMode,
    ServerNode,
};

/// Generates a clean, hardened Citrus (`getmikan/Citrus` / mihomo JSON schema) configuration
/// containing all available nodes in `PROXY` (selected node first) for hot-switching and API delay probes.
/// Returns `(config_json, node_id_to_citrus_proxy_name)`.
pub fn build_citrus_config(
    selected: &ServerNode,
    all_nodes: &[ServerNode],
    mode: ConnectionMode,
    routing: RoutingMode,
) -> (Value, HashMap<String, String>) {
    let mut proxies_json = Vec::new();
    let mut proxy_names = Vec::new();
    let mut used_names_lower: HashSet<String> = [
        "proxy",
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
        if node.raw_proxy_config.as_ref().is_some_and(|v| {
            v.get("type")
                .and_then(Value::as_str)
                .is_some_and(|t| t.eq_ignore_ascii_case("vmess"))
        }) {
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
        proxies_json.push(node_to_citrus_proxy_named(node, &candidate));
        proxy_names.push(candidate.clone());
        id_to_name.insert(node.id.clone(), candidate);
    }

    let tun_enable = mode == ConnectionMode::VpnTun;

    let rules = &mut vec![
        Value::String("IP-CIDR,127.0.0.0/8,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,172.16.0.0/12,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve".to_string()),
        Value::String("IP-CIDR6,::/0,REJECT,no-resolve".to_string()),
    ];

    match routing {
        RoutingMode::AllExceptRu => {
            rules.push(Value::String("GEOSITE,category-ru,DIRECT".to_string()));
            rules.push(Value::String("GEOIP,RU,DIRECT".to_string()));
            rules.push(Value::String("MATCH,PROXY".to_string()));
        }
        RoutingMode::Global => {
            rules.push(Value::String("MATCH,PROXY".to_string()));
        }
        RoutingMode::OnlyRu => {
            rules.push(Value::String("GEOSITE,category-ru,PROXY".to_string()));
            rules.push(Value::String("GEOIP,RU,PROXY".to_string()));
            rules.push(Value::String("MATCH,DIRECT".to_string()));
        }
    }

    let mut nameserver_policy = Map::new();
    nameserver_policy.insert("*.lan".to_string(), json!("system"));
    nameserver_policy.insert("*.local".to_string(), json!("system"));
    if routing == RoutingMode::AllExceptRu {
        nameserver_policy.insert(
            "geosite:category-ru".to_string(),
            json!(["77.88.8.8", "77.88.8.1"]),
        );
    }

    let cfg = json!({
        "mixed-port": MIXED_PROXY_PORT,
        "allow-lan": false,
        "mode": "rule",
        "log-level": if cfg!(debug_assertions) { "info" } else { "warning" },
        "ipv6": false,
        "external-controller": CLASH_API_ADDR,
        "secret": clash_api_secret(),
        "geodata-mode": true,
        "geo-auto-update": false,
        "find-process-mode": "always",
        "profile": {
            "store-selected": false,
            "store-fake-ip": false
        },
        "sniffer": {
            "enable": true,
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
            "enhanced-mode": "fake-ip",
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
                "1.1.1.1",
                "9.9.9.9"
            ],
            "nameserver": [
                "https://dns.quad9.net/dns-query",
                "https://1.1.1.1/dns-query"
            ],
            "nameserver-policy": nameserver_policy
        },
        "tun": {
            "enable": tun_enable,
            "device": "ASTAT",
            "stack": "gvisor",
            "inet6-address": [
                "fdfe:dcba:9876::1/126"
            ],
            "auto-route": true,
            "auto-detect-interface": true,
            "strict-route": true,
            "dns-hijack": [
                "any:53",
                "tcp://any:53"
            ]
        },
        "proxies": proxies_json,
        "proxy-groups": [
            {
                "name": "PROXY",
                "type": "select",
                "proxies": proxy_names
            }
        ],
        "rules": rules
    });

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

pub fn node_to_citrus_proxy(node: &ServerNode) -> Value {
    node_to_citrus_proxy_named(node, &node.name)
}

pub fn node_to_citrus_proxy_named(node: &ServerNode, unique_name: &str) -> Value {
    if let Some(Value::Object(raw_map)) = &node.raw_proxy_config {
        let mut cloned = Map::new();
        for (k, v) in raw_map {
            if is_allowed_raw_proxy_key(k) {
                cloned.insert(k.clone(), v.clone());
            }
        }
        cloned.insert("name".into(), json!(unique_name));
        if !cloned.contains_key("udp") {
            cloned.insert("udp".into(), json!(true));
        }
        return Value::Object(cloned);
    }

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
            if node.skip_cert_verify {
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
            if node.skip_cert_verify {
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
            if node.skip_cert_verify {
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
            if node.skip_cert_verify {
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
            if node.skip_cert_verify {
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
            if node.skip_cert_verify {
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
            if node.skip_cert_verify {
                m.insert("skip-cert-verify".into(), json!(true));
            }
        }
    }

    if let Some(extra) = &node.extra_params {
        for (k, v) in extra {
            if is_allowed_raw_proxy_key(k) && !m.contains_key(k) {
                m.insert(k.clone(), v.clone());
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
}
