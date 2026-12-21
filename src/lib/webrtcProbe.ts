export interface WebRtcProbeResult {
  ips: string[];
  error: string | null;
}

const STUN_SERVERS = [
  "stun:stun.cloudflare.com:3478",
  "stun:stun.l.google.com:19302",
];

const IP_RE =
  /((?:\d{1,3}\.){3}\d{1,3}|(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4})/gi;

function isPublicCandidateIp(ip: string): boolean {
  const low = ip.toLowerCase();
  if (low.endsWith(".local")) return false;
  // IPv4 private/loopback/link-local/CGNAT
  if (/^(127\.|10\.|0\.|169\.254\.|192\.168\.)/.test(low)) return false;
  if (/^172\.(1[6-9]|2\d|3[0-1])\./.test(low)) return false;
  if (/^100\.(6[4-9]|[7-9]\d|1[0-1]\d|12[0-7])\./.test(low)) return false;
  // IPv6 loopback/link-local/ULA
  if (low === "::1" || low.startsWith("fe80:") || low.startsWith("fc") || low.startsWith("fd")) {
    return false;
  }
  return true;
}

/**
 * Lightweight client-side WebRTC STUN probe via RTCPeerConnection.
 * Collects reflexive/public IP candidates within `timeoutMs` and immediately closes the connection.
 */
export function runWebRtcStunProbe(timeoutMs = 2600): Promise<WebRtcProbeResult> {
  if (typeof window === "undefined" || typeof window.RTCPeerConnection !== "function") {
    return Promise.resolve({ ips: [], error: null });
  }

  return new Promise((resolve) => {
    const found = new Set<string>();
    let finished = false;
    let pc: RTCPeerConnection | null = null;
    let timer = 0;

    const done = (error: string | null = null) => {
      if (finished) return;
      finished = true;
      if (timer) window.clearTimeout(timer);
      try {
        pc?.close();
      } catch {
        // ignore
      }
      pc = null;
      resolve({ ips: Array.from(found), error });
    };

    try {
      pc = new RTCPeerConnection({
        iceServers: STUN_SERVERS.map((urls) => ({ urls })),
      });
      pc.createDataChannel("astat-probe");

      pc.onicecandidate = (event) => {
        if (!event.candidate) {
          done();
          return;
        }
        const cand = event.candidate.candidate ?? "";
        const parts = cand.split(/\s+/);
        // RFC 5245 candidate field index 4 is connection address
        const addr = parts[4];
        if (addr && isPublicCandidateIp(addr)) {
          found.add(addr);
        } else {
          const matches = cand.match(IP_RE);
          if (matches) {
            for (const m of matches) {
              if (isPublicCandidateIp(m)) found.add(m);
            }
          }
        }
      };

      pc.onicegatheringstatechange = () => {
        if (pc?.iceGatheringState === "complete") done();
      };

      timer = window.setTimeout(() => done(), timeoutMs);

      pc.createOffer()
        .then((offer) => pc?.setLocalDescription(offer))
        .catch(() => done("Не удалось выполнить WebRTC STUN проверку"));
    } catch {
      done("WebRTC недоступен");
    }
  });
}
