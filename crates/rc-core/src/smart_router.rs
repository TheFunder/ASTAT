//! Pure Rust EWMA Smart Router with automatic QUIC/UDP → TCP fallback.
//! Zero external ML models, zero disk bloat, deterministic sub-microsecond ranking.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use crate::{Protocol, ServerNode};

#[derive(Debug, Clone)]
pub struct NodeHealth {
    pub ewma_rtt_ms: f64,
    pub jitter_ms: f64,
    pub successes: u32,
    pub failures: u32,
    pub fail_streak: u32,
    pub udp_throttled_until: Option<Instant>,
}

impl Default for NodeHealth {
    fn default() -> Self {
        Self {
            ewma_rtt_ms: 150.0,
            jitter_ms: 0.0,
            successes: 0,
            failures: 0,
            fail_streak: 0,
            udp_throttled_until: None,
        }
    }
}

pub fn is_udp_protocol(proto: Protocol) -> bool {
    matches!(proto, Protocol::Hysteria2 | Protocol::Tuic | Protocol::WireGuard)
}

#[derive(Debug, Default)]
pub struct SmartRouter {
    stats: HashMap<String, NodeHealth>,
    global_udp_penalty_until: Option<Instant>,
    udp_fail_window: u32,
}

impl SmartRouter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record_sample(&mut self, node_id: &str, proto: Protocol, delay_ms: Option<u32>, now: Instant) {
        let entry = self.stats.entry(node_id.to_string()).or_default();
        match delay_ms {
            Some(rtt) => {
                let r = rtt as f64;
                if entry.successes == 0 {
                    entry.ewma_rtt_ms = r;
                    entry.jitter_ms = 0.0;
                } else {
                    let delta = (r - entry.ewma_rtt_ms).abs();
                    entry.jitter_ms = entry.jitter_ms * 0.7 + delta * 0.3;
                    entry.ewma_rtt_ms = entry.ewma_rtt_ms * 0.65 + r * 0.35;
                }
                entry.successes = entry.successes.saturating_add(1);
                entry.fail_streak = 0;
                if is_udp_protocol(proto) {
                    self.udp_fail_window = 0;
                    entry.udp_throttled_until = None;
                }
            }
            None => {
                entry.failures = entry.failures.saturating_add(1);
                entry.fail_streak = entry.fail_streak.saturating_add(1);
                if is_udp_protocol(proto) {
                    self.udp_fail_window = self.udp_fail_window.saturating_add(1);
                    if entry.fail_streak >= 2 {
                        entry.udp_throttled_until = Some(now + Duration::from_secs(600));
                    }
                    if self.udp_fail_window >= 2 {
                        self.global_udp_penalty_until = Some(now + Duration::from_secs(600));
                    }
                }
            }
        }
    }

    pub fn is_udp_penalized(&self, now: Instant) -> bool {
        self.global_udp_penalty_until.is_some_and(|t| now < t)
    }

    pub fn score(&self, node: &ServerNode, now: Instant) -> f64 {
        let h = self.stats.get(&node.id);
        let base_rtt = h
            .filter(|e| e.successes > 0)
            .map(|e| e.ewma_rtt_ms)
            .or_else(|| node.delay_ms.map(|d| d as f64))
            .unwrap_or(1800.0);

        let jitter = h.map(|e| e.jitter_ms).unwrap_or(0.0);
        let total = h.map(|e| e.successes + e.failures).unwrap_or(0);
        let loss_rate = if total > 0 {
            h.map(|e| e.failures as f64 / total as f64).unwrap_or(0.0)
        } else {
            0.0
        };
        let streak = h.map(|e| e.fail_streak).unwrap_or(0) as f64;
        let proto_penalty = if is_udp_protocol(node.protocol)
            && (self.is_udp_penalized(now)
                || h.and_then(|e| e.udp_throttled_until)
                    .is_some_and(|t| now < t))
        {
            850.0
        } else {
            0.0
        };
        let insecure_penalty = if node.insecure { 120.0 } else { 0.0 };

        0.55 * base_rtt + 0.30 * jitter + loss_rate * 900.0 + streak * 450.0 + proto_penalty + insecure_penalty
    }

    /// Picks the highest-ranked healthy node (excluding `exclude_id`).
    /// Returns `(node_id, score, used_tcp_fallback)`.
    pub fn pick_best<'a>(
        &self,
        nodes: &'a [ServerNode],
        exclude_id: Option<&str>,
        now: Instant,
    ) -> Option<(&'a ServerNode, f64, bool)> {
        let udp_penalized = self.is_udp_penalized(now);
        nodes
            .iter()
            .filter(|n| exclude_id.map_or(true, |ex| n.id != ex))
            .map(|n| (n, self.score(n, now)))
            .min_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal))
            .map(|(n, s)| (n, s, udp_penalized && !is_udp_protocol(n.protocol)))
    }

    pub fn status_label(&self, now: Instant) -> Option<String> {
        if self.is_udp_penalized(now) {
            Some("Сеть ограничивает UDP — предпочтение отдано TCP".to_string())
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::TransportParams;

    fn node(id: &str, proto: Protocol, delay: Option<u32>) -> ServerNode {
        ServerNode {
            id: id.into(),
            name: id.into(),
            group: "G".into(),
            sub_id: None,
            country_code: None,
            protocol: proto,
            server: "1.1.1.1".into(),
            port: 443,
            mport: None,
            credential: "x".into(),
            flow: None,
            tls: true,
            sni: None,
            alpn: vec![],
            fingerprint: None,
            skip_cert_verify: false,
            insecure: false,
            pin_sha256: None,
            reality: None,
            obfs: None,
            up_mbps: None,
            down_mbps: None,
            transport: TransportParams::default(),
            cipher: None,
            raw_proxy_config: None,
            extra_params: None,
            delay_ms: delay,
            raw_uri: None,
        }
    }

    #[test]
    fn ewma_prefers_stable_low_jitter_and_falls_back_from_udp_to_tcp() {
        let now = Instant::now();
        let mut r = SmartRouter::new();
        let hy2 = node("hy2", Protocol::Hysteria2, Some(25));
        let vless = node("vless", Protocol::Vless, Some(45));

        r.record_sample("hy2", Protocol::Hysteria2, Some(25), now);
        r.record_sample("vless", Protocol::Vless, Some(45), now);
        assert_eq!(r.pick_best(&[hy2.clone(), vless.clone()], None, now).unwrap().0.id, "hy2");

        // Two consecutive UDP failures trigger UDP penalty -> automatic TCP fallback!
        r.record_sample("hy2", Protocol::Hysteria2, None, now);
        r.record_sample("hy2", Protocol::Hysteria2, None, now);
        let nodes = [hy2, vless];
        let (picked, _, used_fallback) = r.pick_best(&nodes, None, now).unwrap();
        assert_eq!(picked.id, "vless");
        assert!(used_fallback);
        assert!(r.is_udp_penalized(now));
    }
}
