package app.astat.liquid.core

import app.astat.liquid.model.AutoGoal
import app.astat.liquid.model.ClientFingerprint
import app.astat.liquid.model.ConnectionMode
import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.DnsPreset
import app.astat.liquid.model.RoutingMode
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.TunStack
import app.astat.liquid.model.VpnUiState
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonObject
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import java.util.Locale

data class BuiltCitrusConfig(
    val jsonText: String,
    val idToProxyName: Map<String, String>,
    val autoGroupEmitted: Boolean = false,
)

/**
 * Generates hardened Citrus (`getmikan/Citrus` / mihomo JSON schema) configs
 * compatible with `citrus.exe` v1.0.0-beta.4, using compact local `.mrs` rule-sets
 * with automatic `GeoIP.dat`/`GeoSite.dat` fallback.
 */
object CitrusConfigBuilder {
    private const val YANDEX_DOH = "https://common.dot.dns.yandex.net/dns-query"
    private const val MAX_JSON_DEPTH = 6
    private const val MAX_JSON_STRING_LEN = 4096
    private const val MAX_JSON_ARRAY_LEN = 128
    private const val MAX_JSON_OBJECT_KEYS = 64

    private val domainRegex = Regex("""^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$""")
    private val ipv4CidrRegex = Regex("""^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$""")
    private val ipv6CidrRegex = Regex("""^[0-9a-fA-F:]+/(\d{1,3})$""")
    private val processNameRegex = Regex("""^[A-Za-z0-9._()\-]{1,128}$""")
    private val alpnRegex = Regex("""^[A-Za-z0-9.\-_/]{1,32}$""")

    private val reservedNames = setOf(
        "proxy", "auto", "direct", "reject", "reject-drop", "pass", "compatible", "global",
    )

    const val MIN_LAN_PASSWORD_LEN = 12
    const val LAN_AUTH_USERNAME = "astat"
    private val csprng = SecureRandom()
    private val passwordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"

    fun generateLanPassword(length: Int = 24): String {
        val len = length.coerceIn(16, 64)
        return buildString(len) {
            repeat(len) { append(passwordAlphabet[csprng.nextInt(passwordAlphabet.length)]) }
        }
    }

    /**
     * Security invariant: REFUSE `allow-lan: true` without a strong CSPRNG password.
     */
    fun validateAllowLan(allowLanEnabled: Boolean, lanPassword: String) {
        if (!allowLanEnabled) return
        val pw = lanPassword.trim()
        require(pw.length >= MIN_LAN_PASSWORD_LEN) {
            "Allow LAN требует пароль длиной не менее $MIN_LAN_PASSWORD_LEN символов"
        }
        require(pw.none { it.code < 0x20 || it.code == 0x7F || it == ':' || it.isWhitespace() }) {
            "Пароль Allow LAN содержит недопустимые символы"
        }
    }

    private data class AutoGoalSpec(
        val type: String,
        val intervalSec: Int,
        val toleranceMs: Int,
        val toleranceRatio: Double,
    )

    private fun autoGoalSpec(goal: AutoGoal): AutoGoalSpec = when (goal) {
        AutoGoal.Fastest -> AutoGoalSpec("url-test", 120, 50, 0.10)
        AutoGoal.Stable -> AutoGoalSpec("fallback", 180, 500, 0.25)
        AutoGoal.Gaming -> AutoGoalSpec("url-test", 60, 30, 0.10)
        AutoGoal.Streaming -> AutoGoalSpec("url-test", 180, 100, 0.15)
        AutoGoal.Balance -> AutoGoalSpec("load-balance", 120, 80, 0.15)
    }

    private val allowedRawKeys = setOf(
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
    )

    fun build(
        state: VpnUiState,
        selected: ServerNode,
        coreDir: Path,
        mixedPort: Int,
        controllerPort: Int,
        controllerSecret: String,
        dnsPort: Int = 1053,
        vkTurnLocalPort: Int? = null,
    ): BuiltCitrusConfig {
        require(mixedPort in 1..65535) { "Недопустимый mixedPort" }
        require(controllerPort in 1..65535) { "Недопустимый controllerPort" }
        require(dnsPort in 1..65535) { "Недопустимый dnsPort" }
        require(controllerSecret.isNotEmpty() && controllerSecret.none { it.code < 0x20 }) { "Недопустимый secret" }
        // Fail-closed: refuse Allow LAN without a strong CSPRNG password
        validateAllowLan(state.allowLanEnabled, state.lanPassword)
        val rejectInsecure = state.rejectInsecureTls
        val ordered = buildList {
            add(selected)
            state.nodes.forEach { if (it.id != selected.id) add(it) }
        }

        val usedNames = reservedNames.toMutableSet()
        val idToName = linkedMapOf<String, String>()
        val proxyNames = mutableListOf<String>()
        val autoProxyNames = mutableListOf<String>()
        val proxiesArray = mutableListOf<JsonObject>()

        val defaultFp = when (state.fingerprint) {
            ClientFingerprint.Chrome -> "chrome"
            ClientFingerprint.Firefox -> "firefox"
            ClientFingerprint.Safari -> "safari"
            ClientFingerprint.Random -> "random"
        }

        for (node in ordered) {
            if (node.id in idToName || node.server.isBlank()) continue
            if (!SubscriptionParser.isValidServerHost(node.server)) continue
            if (node.protocolKind == "vmess" || node.protocolKind == "direct" || node.protocolKind == "reject") continue
            if (node.protocolKind == "vkturn" && (node.id != selected.id || vkTurnLocalPort == null)) continue
            if (node.protocolKind == "hysteria2" && node.credential.isBlank() &&
                !(node.rawProxyJson?.contains("\"password\"") == true)
            ) {
                continue
            }

            val base = node.city.trim().ifEmpty { "${node.server}:${node.port}" }
            var candidate = base
            var suffix = 2
            while (!usedNames.add(candidate.lowercase(Locale.ROOT))) {
                candidate = "$base #$suffix"
                suffix++
            }
            proxiesArray += nodeToProxyObject(
                node = node,
                uniqueName = candidate,
                rejectInsecure = rejectInsecure,
                defaultFp = defaultFp,
                vkTurnLocalPort = vkTurnLocalPort,
                fragmentEnabled = state.fragmentEnabled,
                singMuxEnabled = state.singMuxEnabled,
            )
            proxyNames += candidate
            // Exclude vkturn from AUTO due to singleton sidecar limitation
            if (node.protocolKind != "vkturn") {
                autoProxyNames += candidate
            }
            idToName[node.id] = candidate
        }

        require(proxiesArray.isNotEmpty()) {
            "Нет валидных серверов для запуска ядра Citrus"
        }

        val rulesDir = coreDir.resolve("rules")
        val hasRuMrs = Files.isRegularFile(rulesDir.resolve("category-ru.mrs"))
        val hasRuIpMrs = Files.isRegularFile(rulesDir.resolve("ru-ip.mrs"))
        val hasBlockedMrs = Files.isRegularFile(rulesDir.resolve("ru-blocked-domain.mrs")) &&
            Files.isRegularFile(rulesDir.resolve("ru-blocked-ip.mrs"))
        val hasAdsMrs = Files.isRegularFile(rulesDir.resolve("category-ads-all.mrs"))

        val rules = mutableListOf(
            "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
            "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
            "IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
            "IP-CIDR6,::/0,REJECT,no-resolve",
        )

        state.rules.filter { it.enabled }.forEach { rule ->
            formatValidRule(rule)?.let(rules::add)
        }

        val ruleProviders = linkedMapOf<String, JsonObject>()
        var needsGeodata = false

        if (state.adblockEnabled) {
            if (hasAdsMrs) {
                ruleProviders["ads-reject"] = fileProvider("domain", "./rules/category-ads-all.mrs")
                rules += "RULE-SET,ads-reject,REJECT"
            } else {
                needsGeodata = true
                rules += "GEOSITE,category-ads-all,REJECT"
            }
        }

        when (state.routingMode) {
            RoutingMode.AllExceptRu -> {
                if (hasRuMrs) {
                    ruleProviders["ru-direct"] = fileProvider("domain", "./rules/category-ru.mrs")
                    rules += "RULE-SET,ru-direct,DIRECT"
                } else {
                    needsGeodata = true
                    rules += "GEOSITE,category-ru,DIRECT"
                }
                if (hasRuIpMrs) {
                    ruleProviders["ru-ip"] = fileProvider("ipcidr", "./rules/ru-ip.mrs")
                    rules += "RULE-SET,ru-ip,DIRECT,no-resolve"
                } else {
                    needsGeodata = true
                    rules += "GEOIP,RU,DIRECT"
                }
                rules += "MATCH,PROXY"
            }
            RoutingMode.RuBlocked -> {
                if (hasBlockedMrs) {
                    ruleProviders["ru-blocked-domain"] = fileProvider("domain", "./rules/ru-blocked-domain.mrs")
                    ruleProviders["ru-blocked-ip"] = fileProvider("ipcidr", "./rules/ru-blocked-ip.mrs")
                    rules += "RULE-SET,ru-blocked-domain,PROXY"
                    rules += "RULE-SET,ru-blocked-ip,PROXY,no-resolve"
                    rules += "MATCH,DIRECT"
                } else {
                    needsGeodata = true
                    rules += "GEOSITE,category-ru,DIRECT"
                    rules += "GEOIP,RU,DIRECT"
                    rules += "MATCH,PROXY"
                }
            }
            RoutingMode.Global -> {
                rules += "MATCH,PROXY"
            }
            RoutingMode.OnlyRu -> {
                if (hasRuMrs) {
                    ruleProviders["ru-direct"] = fileProvider("domain", "./rules/category-ru.mrs")
                    rules += "RULE-SET,ru-direct,PROXY"
                } else {
                    needsGeodata = true
                    rules += "GEOSITE,category-ru,PROXY"
                }
                if (hasRuIpMrs) {
                    ruleProviders["ru-ip"] = fileProvider("ipcidr", "./rules/ru-ip.mrs")
                    rules += "RULE-SET,ru-ip,PROXY,no-resolve"
                } else {
                    needsGeodata = true
                    rules += "GEOIP,RU,PROXY"
                }
                rules += "MATCH,DIRECT"
            }
        }

        val baseDnsServers = when (state.dnsPreset) {
            DnsPreset.Cloudflare -> listOf("https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query")
            DnsPreset.Quad9 -> listOf("https://dns.quad9.net/dns-query", "https://9.9.9.9/dns-query")
            DnsPreset.AdGuard -> listOf("https://dns.adguard-dns.com/dns-query", "https://94.140.14.14/dns-query")
            DnsPreset.YandexDoh -> listOf(YANDEX_DOH, "https://1.1.1.1/dns-query")
        }
        val validatedCustomDoh = state.customDohUrl.trim().takeIf { it.isNotEmpty() }?.let { raw ->
            runCatching { SubscriptionParser.validateCustomDohUrl(raw, skipDnsLookup = true).toString() }.getOrNull()
        }
        val dnsServers = if (validatedCustomDoh != null) {
            listOf(validatedCustomDoh) + baseDnsServers
        } else {
            baseDnsServers
        }

        val isAetheria = selected.protocolKind == "hysteria2" && selected.obfsKind.equals("webrtc", ignoreCase = true)
        val tunEnable = state.connectionMode == ConnectionMode.VpnTun
        val tunStack = when (state.tunStack) {
            TunStack.System -> "system"
            TunStack.Gvisor -> "gvisor"
            TunStack.Mixed -> "mixed"
        }

        val selectList = proxyNames.toMutableList()
        val autoGroupEmitted = state.autoFastestEnabled && autoProxyNames.size > 1
        val goalSpec = autoGoalSpec(state.autoGoal)
        val proxyGroups = buildJsonArray {
            if (autoGroupEmitted) {
                add(buildJsonObject {
                    put("name", JsonPrimitive("AUTO"))
                    put("type", JsonPrimitive(goalSpec.type))
                    put("goal", JsonPrimitive(state.autoGoal.wireValue))
                    if (state.autoGoal == AutoGoal.Balance) {
                        put("strategy", JsonPrimitive("consistent-hashing"))
                    }
                    put("url", JsonPrimitive("https://cp.cloudflare.com/generate_204"))
                    put("urls", buildJsonArray {
                        add(JsonPrimitive("https://www.gstatic.com/generate_204"))
                        add(JsonPrimitive("https://cp.cloudflare.com/generate_204"))
                        add(JsonPrimitive("https://captive.apple.com/hotspot-detect.html"))
                    })
                    put("interval", JsonPrimitive(goalSpec.intervalSec))
                    put("tolerance", JsonPrimitive(goalSpec.toleranceMs))
                    put("tolerance_ratio", JsonPrimitive(goalSpec.toleranceRatio))
                    put("delay_acceptable_ratio", JsonPrimitive(2.0))
                    // >= 9s so Aetheria Hy2/WebRTC 8s TOTP backup-port hopping fires before failover race
                    put("failover_delay", JsonPrimitive(9))
                    put("failover_members", JsonPrimitive(3))
                    put("failover_invalid_after", JsonPrimitive(5))
                    put("site_failures", JsonPrimitive(2))
                    put("lazy", JsonPrimitive(false))
                    if (state.transferCheckEnabled) {
                        put("transfer_check", JsonPrimitive(true))
                    }
                    put("proxies", JsonArray(autoProxyNames.map(::JsonPrimitive)))
                })
                selectList.add(0, "AUTO")
            }
            add(buildJsonObject {
                put("name", JsonPrimitive("PROXY"))
                put("type", JsonPrimitive("select"))
                put("proxies", JsonArray(selectList.map(::JsonPrimitive)))
            })
        }

        val cfg = buildJsonObject {
            put("mixed-port", JsonPrimitive(mixedPort))
            put("allow-lan", JsonPrimitive(state.allowLanEnabled))
            put("bind-address", JsonPrimitive(if (state.allowLanEnabled) "*" else "127.0.0.1"))
            if (state.allowLanEnabled) {
                put("authentication", buildJsonArray {
                    add(JsonPrimitive("$LAN_AUTH_USERNAME:${state.lanPassword.trim()}"))
                })
                put("skip-auth-prefixes", buildJsonArray {
                    add(JsonPrimitive("127.0.0.1/32"))
                })
            }
            put("mode", JsonPrimitive("rule"))
            put("log-level", JsonPrimitive("info"))
            put("ipv6", JsonPrimitive(false))
            put("unified-delay", JsonPrimitive(true))
            put("tcp-concurrent", JsonPrimitive(true))
            put("keep-alive-interval", JsonPrimitive(30))
            put("external-controller", JsonPrimitive("127.0.0.1:$controllerPort"))
            put("secret", JsonPrimitive(controllerSecret))
            put("geodata-mode", JsonPrimitive(needsGeodata))
            put("geodata-loader", JsonPrimitive("memconservative"))
            put("geo-auto-update", JsonPrimitive(false))
            put("find-process-mode", JsonPrimitive("strict"))
            put("profile", buildJsonObject {
                put("store-selected", JsonPrimitive(false))
                put("store-fake-ip", JsonPrimitive(true))
            })
            put("sniffer", buildJsonObject {
                put("enable", JsonPrimitive(true))
                put("force-dns-mapping", JsonPrimitive(true))
                put("parse-pure-ip", JsonPrimitive(true))
                put("override-destination", JsonPrimitive(true))
                put("sniff", buildJsonObject {
                    put("HTTP", buildJsonObject {
                        put("ports", buildJsonArray { add(JsonPrimitive(80)); add(JsonPrimitive("8080-8880")) })
                        put("override-destination", JsonPrimitive(true))
                    })
                    put("TLS", buildJsonObject {
                        put("ports", buildJsonArray { add(JsonPrimitive(443)); add(JsonPrimitive(8443)) })
                    })
                    put("QUIC", buildJsonObject {
                        put("ports", buildJsonArray { add(JsonPrimitive(443)); add(JsonPrimitive(8443)) })
                    })
                })
            })
            put("dns", buildJsonObject {
                put("enable", JsonPrimitive(true))
                put("listen", JsonPrimitive("127.0.0.1:$dnsPort"))
                put("ipv6", JsonPrimitive(false))
                put("respect-rules", JsonPrimitive(true))
                put("enhanced-mode", JsonPrimitive(if (state.fakeIpEnabled) "fake-ip" else "redir-host"))
                put("fake-ip-range", JsonPrimitive("198.18.0.1/16"))
                put("fake-ip-filter-mode", JsonPrimitive("blacklist"))
                put("fake-ip-filter", buildJsonArray {
                    listOf("*.lan", "*.local", "+.home.arpa", "localhost.ptlogin2.qq.com", "+.msftconnecttest.com", "+.msftncsi.com", "time.*.com", "ntp.*.com")
                        .forEach { add(JsonPrimitive(it)) }
                })
                put("proxy-server-nameserver", buildJsonArray {
                    add(JsonPrimitive("https://1.1.1.1/dns-query"))
                    add(JsonPrimitive("https://9.9.9.9/dns-query"))
                    add(JsonPrimitive("tls://1.1.1.1:853"))
                    add(JsonPrimitive("1.1.1.1"))
                    add(JsonPrimitive("9.9.9.9"))
                })
                put("default-nameserver", buildJsonArray {
                    add(JsonPrimitive("1.1.1.1"))
                    add(JsonPrimitive("9.9.9.9"))
                    add(JsonPrimitive("https://1.1.1.1/dns-query"))
                })
                put("nameserver", JsonArray(dnsServers.map(::JsonPrimitive)))
                put("nameserver-policy", buildJsonObject {
                    put("*.lan", JsonPrimitive("system"))
                    put("*.local", JsonPrimitive("system"))
                    if (state.routingMode == RoutingMode.AllExceptRu || state.routingMode == RoutingMode.RuBlocked) {
                        put(if (hasRuMrs) "rule-set:ru-direct" else "geosite:category-ru", buildJsonArray { add(JsonPrimitive(YANDEX_DOH)) })
                    }
                })
            })
            put("tun", buildJsonObject {
                put("enable", JsonPrimitive(tunEnable))
                put("device", JsonPrimitive("ASTAT"))
                put("stack", JsonPrimitive(tunStack))
                put("mtu", JsonPrimitive(when {
                    selected.protocolKind == "vkturn" -> selected.turnMtu ?: 1280
                    isAetheria -> 1280
                    else -> 1500
                }))
                put("gso", JsonPrimitive(!isAetheria))
                put("gso-max-size", JsonPrimitive(65536))
                put("inet6-address", buildJsonArray { add(JsonPrimitive("fdfe:dcba:9876::1/126")) })
                put("auto-route", JsonPrimitive(true))
                put("auto-detect-interface", JsonPrimitive(true))
                put("strict-route", JsonPrimitive(state.killSwitchEnabled))
                put("route-exclude-address", buildJsonArray {
                    listOf("10.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4")
                        .forEach { add(JsonPrimitive(it)) }
                })
                put("dns-hijack", buildJsonArray {
                    add(JsonPrimitive("any:53"))
                    add(JsonPrimitive("tcp://any:53"))
                })
            })
            if (ruleProviders.isNotEmpty()) {
                put("rule-providers", JsonObject(ruleProviders))
            }
            put("proxies", JsonArray(proxiesArray))
            put("proxy-groups", proxyGroups)
            put("rules", JsonArray(rules.map(::JsonPrimitive)))
        }

        return BuiltCitrusConfig(
            jsonText = SubscriptionParser.json.encodeToString(JsonObject.serializer(), cfg),
            idToProxyName = idToName,
            autoGroupEmitted = autoGroupEmitted,
        )
    }

    /**
     * Builds a passive, loopback-only headless probe config (no TUN, no mixed-port,
     * no system proxy, no DNS hijack) so disconnected health checks test REAL end-to-end
     * protocol handshakes (VLESS REALITY, XHTTP, gRPC, Hysteria2, WebRTC, WG/AWG).
     */
    fun buildProbeConfig(
        state: VpnUiState,
        controllerPort: Int,
        controllerSecret: String,
    ): BuiltCitrusConfig {
        require(controllerPort in 1..65535) { "Недопустимый controllerPort" }
        require(controllerSecret.isNotEmpty() && controllerSecret.none { it.code < 0x20 }) { "Недопустимый secret" }
        val rejectInsecure = state.rejectInsecureTls
        val usedNames = reservedNames.toMutableSet()
        val idToName = linkedMapOf<String, String>()
        val proxiesArray = mutableListOf<JsonObject>()
        val defaultFp = when (state.fingerprint) {
            ClientFingerprint.Chrome -> "chrome"
            ClientFingerprint.Firefox -> "firefox"
            ClientFingerprint.Safari -> "safari"
            ClientFingerprint.Random -> "random"
        }

        for (node in state.nodes) {
            if (node.id in idToName || node.server.isBlank()) continue
            if (!SubscriptionParser.isValidServerHost(node.server)) continue
            if (node.protocolKind == "vmess" || node.protocolKind == "direct" || node.protocolKind == "reject") continue
            if (node.protocolKind == "vkturn") continue
            if (node.protocolKind == "hysteria2" && node.credential.isBlank() &&
                !(node.rawProxyJson?.contains("\"password\"") == true)
            ) {
                continue
            }
            val base = node.city.trim().ifEmpty { "${node.server}:${node.port}" }
            var candidate = base
            var suffix = 2
            while (!usedNames.add(candidate.lowercase(Locale.ROOT))) {
                candidate = "$base #$suffix"
                suffix++
            }
            proxiesArray += nodeToProxyObject(
                node = node,
                uniqueName = candidate,
                rejectInsecure = rejectInsecure,
                defaultFp = defaultFp,
                vkTurnLocalPort = null,
                fragmentEnabled = state.fragmentEnabled,
                singMuxEnabled = state.singMuxEnabled,
            )
            idToName[node.id] = candidate
        }

        val cfg = buildJsonObject {
            put("mode", JsonPrimitive("rule"))
            put("log-level", JsonPrimitive("error"))
            put("ipv6", JsonPrimitive(false))
            put("unified-delay", JsonPrimitive(true))
            put("tcp-concurrent", JsonPrimitive(true))
            put("keep-alive-interval", JsonPrimitive(30))
            put("external-controller", JsonPrimitive("127.0.0.1:$controllerPort"))
            put("secret", JsonPrimitive(controllerSecret))
            put("geo-auto-update", JsonPrimitive(false))
            put("find-process-mode", JsonPrimitive("off"))
            put("profile", buildJsonObject {
                put("store-selected", JsonPrimitive(false))
                put("store-fake-ip", JsonPrimitive(false))
            })
            put("dns", buildJsonObject {
                put("enable", JsonPrimitive(false))
                put("proxy-server-nameserver", buildJsonArray {
                    add(JsonPrimitive("https://1.1.1.1/dns-query"))
                    add(JsonPrimitive("https://9.9.9.9/dns-query"))
                    add(JsonPrimitive("1.1.1.1"))
                    add(JsonPrimitive("9.9.9.9"))
                })
                put("default-nameserver", buildJsonArray {
                    add(JsonPrimitive("1.1.1.1"))
                    add(JsonPrimitive("9.9.9.9"))
                })
            })
            put("tun", buildJsonObject {
                put("enable", JsonPrimitive(false))
            })
            put("proxies", JsonArray(proxiesArray))
            put("proxy-groups", buildJsonArray {})
            put("rules", buildJsonArray { add(JsonPrimitive("MATCH,DIRECT")) })
        }

        return BuiltCitrusConfig(
            jsonText = SubscriptionParser.json.encodeToString(JsonObject.serializer(), cfg),
            idToProxyName = idToName,
            autoGroupEmitted = false,
        )
    }

    private fun fileProvider(behavior: String, path: String) = buildJsonObject {
        put("type", JsonPrimitive("file"))
        put("behavior", JsonPrimitive(behavior))
        put("format", JsonPrimitive("mrs"))
        put("path", JsonPrimitive(path))
    }

    private fun sanitizeControlChars(s: String, maxLen: Int = MAX_JSON_STRING_LEN): String =
        s.filter { it.code >= 0x20 && it.code != 0x7F }.take(maxLen)

    private fun sanitizeJsonElement(el: JsonElement, rejectInsecure: Boolean, depth: Int = 0): JsonElement? {
        if (depth > MAX_JSON_DEPTH) return null
        return when (el) {
            is JsonPrimitive -> {
                if (el.isString) JsonPrimitive(sanitizeControlChars(el.content)) else el
            }
            is JsonArray -> {
                val items = el.take(MAX_JSON_ARRAY_LEN).mapNotNull { sanitizeJsonElement(it, rejectInsecure, depth + 1) }
                JsonArray(items)
            }
            is JsonObject -> {
                val out = linkedMapOf<String, JsonElement>()
                el.entries.take(MAX_JSON_OBJECT_KEYS).forEach { (k, v) ->
                    val lk = k.lowercase(Locale.ROOT)
                    if (rejectInsecure && (lk == "skip-cert-verify" || lk == "insecure")) return@forEach
                    val cleanKey = sanitizeControlChars(k, 128)
                    if (cleanKey.isNotEmpty()) {
                        sanitizeJsonElement(v, rejectInsecure, depth + 1)?.let { out[cleanKey] = it }
                    }
                }
                JsonObject(out)
            }
        }
    }

    private val objectKeys = setOf(
        "reality-opts", "ws-opts", "grpc-opts", "h2-opts", "http-opts", "xhttp-opts",
        "reuse-settings", "headers", "amnezia-wg-option", "smux", "fragment-opts",
    )
    private val arrayKeys = setOf("alpn", "reserved", "peers", "dns")

    private fun repairLegacyFlattenedRawProxy(
        parsed: JsonObject,
        node: ServerNode,
        rejectInsecure: Boolean,
    ): JsonObject {
        val out = linkedMapOf<String, JsonElement>()
        val lowerMap = parsed.entries.associate { it.key.lowercase(Locale.ROOT) to it.value }
        val pType = (lowerMap["type"] as? JsonPrimitive)?.content?.lowercase(Locale.ROOT) ?: node.protocolKind
        val network = (lowerMap["network"] as? JsonPrimitive)?.content?.lowercase(Locale.ROOT) ?: node.network

        // Detect legacy flattened nested YAML keys created by older flat parser
        val hasFlatReality = (lowerMap["reality-opts"] !is JsonObject) &&
            (lowerMap["public-key"] as? JsonPrimitive)?.content?.isNotBlank() == true &&
            pType == "vless"
        val hasFlatXhttp = (network == "xhttp" || network == "splithttp") &&
            (lowerMap["xhttp-opts"] !is JsonObject) &&
            listOf("mode", "path", "host", "h-max-request-times", "h-max-reusable-secs", "max-concurrency")
                .any { (lowerMap[it] as? JsonPrimitive)?.content?.isNotBlank() == true }

        val skipFlatKeys = buildSet {
            if (hasFlatReality) {
                add("public-key")
                add("short-id")
            }
            if (hasFlatXhttp) {
                add("mode")
                add("path")
                add("host")
                add("reuse-settings")
                add("h-max-request-times")
                add("h-max-reusable-secs")
                add("max-concurrency")
                add("max-connections")
                add("c-max-reuse-times")
                add("h-keep-alive-period")
            }
        }

        parsed.forEach { (k, v) ->
            val lk = k.lowercase(Locale.ROOT)
            if (lk in skipFlatKeys) return@forEach
            if (rejectInsecure && (lk == "skip-cert-verify" || lk == "insecure")) return@forEach
            if (lk in objectKeys && v !is JsonObject) return@forEach
            if (lk == "alpn") {
                val safeAlpn = when (v) {
                    is JsonArray -> v.take(8).mapNotNull { el ->
                        val s = (el as? JsonPrimitive)?.takeIf { it.isString }?.content ?: return@mapNotNull null
                        if (s.any { it.code < 0x20 || it.code == 0x7F }) null
                        else s.takeIf { alpnRegex.matches(it) }?.let(::JsonPrimitive)
                    }
                    is JsonPrimitive -> if (v.isString) {
                        val s = v.content
                        if (s.none { it.code < 0x20 || it.code == 0x7F } && alpnRegex.matches(s)) {
                            listOf(JsonPrimitive(s))
                        } else emptyList()
                    } else emptyList()
                    else -> emptyList()
                }
                if (safeAlpn.isNotEmpty()) out[lk] = JsonArray(safeAlpn)
                return@forEach
            }
            if (lk in arrayKeys && v !is JsonArray) return@forEach
            if (lk in allowedRawKeys) {
                when (lk) {
                    "server" -> {
                        val srv = (v as? JsonPrimitive)?.takeIf { it.isString }?.content?.trim().orEmpty()
                        out[lk] = JsonPrimitive(if (SubscriptionParser.isValidServerHost(srv)) srv else node.server)
                    }
                    "port" -> {
                        val p = (v as? JsonPrimitive)?.intOrNull
                        out[lk] = JsonPrimitive(if (p != null && p in 1..65535) p else node.port)
                    }
                    "mtu" -> {
                        val m = (v as? JsonPrimitive)?.intOrNull
                        if (m != null && m in 576..9000) out[lk] = JsonPrimitive(m)
                    }
                    "udp-mtu" -> {
                        val m = (v as? JsonPrimitive)?.intOrNull
                        if (m != null && m in 576..1420) out[lk] = JsonPrimitive(m)
                    }
                    "cwnd" -> {
                        val c = (v as? JsonPrimitive)?.intOrNull
                        if (c != null && c in 1..65536) out[lk] = JsonPrimitive(c)
                    }
                    "initial-stream-receive-window", "max-stream-receive-window",
                    "initial-connection-receive-window", "max-connection-receive-window" -> {
                        val w = (v as? JsonPrimitive)?.content?.toLongOrNull()
                        if (w != null && w > 0L) out[lk] = JsonPrimitive(w)
                    }
                    else -> sanitizeJsonElement(v, rejectInsecure, depth = 1)?.let { out[lk] = it }
                }
            }
        }

        if (hasFlatReality) {
            val pk = (lowerMap["public-key"] as? JsonPrimitive)?.content.orEmpty()
            val sid = (lowerMap["short-id"] as? JsonPrimitive)?.content.orEmpty()
            out["reality-opts"] = buildJsonObject {
                put("public-key", JsonPrimitive(sanitizeControlChars(pk, 256)))
                if (sid.isNotEmpty()) put("short-id", JsonPrimitive(sanitizeControlChars(sid, 128)))
            }
        }
        if (hasFlatXhttp) {
            val reuseMap = linkedMapOf<String, JsonElement>()
            listOf("h-max-request-times", "h-max-reusable-secs", "max-concurrency", "max-connections", "c-max-reuse-times", "h-keep-alive-period")
                .forEach { rk ->
                    val rv = lowerMap[rk] as? JsonPrimitive ?: return@forEach
                    if (rv.content.isNotBlank()) reuseMap[rk] = sanitizeJsonElement(rv, rejectInsecure, 2) ?: rv
                }
            out["xhttp-opts"] = buildJsonObject {
                (lowerMap["mode"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }?.let {
                    put("mode", JsonPrimitive(sanitizeControlChars(it, 64)))
                }
                (lowerMap["path"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }?.let {
                    put("path", JsonPrimitive(sanitizeControlChars(it, 512)))
                }
                (lowerMap["host"] as? JsonPrimitive)?.content?.takeIf { it.isNotBlank() }?.let {
                    put("host", JsonPrimitive(sanitizeControlChars(it, 256)))
                }
                if (reuseMap.isNotEmpty()) put("reuse-settings", JsonObject(reuseMap))
            }
        }
        return JsonObject(out)
    }

    private fun applyTcpDesyncAndMux(
        map: MutableMap<String, JsonElement>,
        protocolKind: String,
        obfsKind: String?,
        tlsEnabled: Boolean,
        fragmentEnabled: Boolean,
        singMuxEnabled: Boolean,
    ) {
        // Strictly skip fragment-opts/smux on UDP/QUIC protocols (Hysteria2, WebRTC, TUIC, WireGuard, vkturn)
        val isUdpOrQuic = protocolKind in setOf("hysteria2", "tuic", "wireguard", "vkturn") ||
            obfsKind.equals("webrtc", ignoreCase = true)
        if (isUdpOrQuic) return
        // Exclude plugin wrappers incompatible with fragment-opts
        val hasUnsupportedPlugin = map.containsKey("shadow-tls-opts") ||
            map.containsKey("restls-opts") ||
            map.containsKey("jls-opts")
        // fragment-opts in Citrus Go requires TLS (always true for trojan/anytls; explicit check for vless!)
        val fragmentEligible = when (protocolKind) {
            "vless" -> tlsEnabled
            "trojan", "anytls" -> true
            else -> false
        }
        if (fragmentEnabled && fragmentEligible && !hasUnsupportedPlugin && "fragment-opts" !in map) {
            map["fragment-opts"] = buildJsonObject {
                put("packets", JsonPrimitive("tlshello"))
                put("length", JsonPrimitive("100-200"))
                put("delay", JsonPrimitive("10-20"))
            }
        }
        // smux (SingMuxOption) is supported on TCP vless/trojan/ss
        if (singMuxEnabled && protocolKind in setOf("vless", "trojan", "ss") && "smux" !in map) {
            map["smux"] = buildJsonObject {
                put("enabled", JsonPrimitive(true))
                put("protocol", JsonPrimitive("h2mux"))
                put("max-connections", JsonPrimitive(4))
                put("min-streams", JsonPrimitive(4))
            }
        }
    }

    private fun nodeToProxyObject(
        node: ServerNode,
        uniqueName: String,
        rejectInsecure: Boolean,
        defaultFp: String,
        vkTurnLocalPort: Int? = null,
        fragmentEnabled: Boolean = false,
        singMuxEnabled: Boolean = false,
    ): JsonObject {
        node.rawProxyJson?.let { raw ->
            val parsed = runCatching { SubscriptionParser.json.parseToJsonElement(raw).jsonObject }.getOrNull()
            if (parsed != null) {
                val repaired = repairLegacyFlattenedRawProxy(parsed, node, rejectInsecure)
                val map = repaired.toMutableMap()
                map["name"] = JsonPrimitive(sanitizeControlChars(uniqueName, 128))
                if ("udp" !in map) map["udp"] = JsonPrimitive(true)
                val rawType = (map["type"] as? JsonPrimitive)?.content?.lowercase(Locale.ROOT).orEmpty()
                if (node.protocolKind == "vkturn" || rawType == "vkturn") {
                    // Always pin vkturn sidecar traffic strictly to loopback listener (M-10)
                    val localPort = (vkTurnLocalPort ?: node.port).coerceIn(1, 65535)
                    map["type"] = JsonPrimitive("wireguard")
                    map["server"] = JsonPrimitive("127.0.0.1")
                    map["port"] = JsonPrimitive(localPort)
                    map["remote-dns-resolve"] = JsonPrimitive(true)
                } else {
                    val srv = (map["server"] as? JsonPrimitive)?.content?.trim().orEmpty()
                    if (!SubscriptionParser.isValidServerHost(srv)) {
                        map["server"] = JsonPrimitive(node.server)
                    }
                    val p = (map["port"] as? JsonPrimitive)?.intOrNull
                    if (p == null || p !in 1..65535) {
                        map["port"] = JsonPrimitive(node.port)
                    }
                }
                val pType = (map["type"] as? JsonPrimitive)?.content.orEmpty()
                if (pType in setOf("vless", "trojan", "anytls") && "client-fingerprint" !in map) {
                    map["client-fingerprint"] = JsonPrimitive(defaultFp)
                }
                val isRawAetheria = (map["obfs"] as? JsonPrimitive)?.content?.equals("webrtc", ignoreCase = true) == true
                if (isRawAetheria) {
                    if ("disable-mtu-discovery" !in map) map["disable-mtu-discovery"] = JsonPrimitive(true)
                    if ("udp-mtu" !in map) map["udp-mtu"] = JsonPrimitive(1120)
                }
                if (rejectInsecure) {
                    map.remove("insecure")
                    if (pType in setOf("hysteria2", "vless", "trojan", "tuic", "anytls", "socks5", "http") ||
                        "skip-cert-verify" in map
                    ) {
                        map["skip-cert-verify"] = JsonPrimitive(false)
                    }
                }
                val rawObfs = (map["obfs"] as? JsonPrimitive)?.contentOrNull
                val rawTls = (map["tls"] as? JsonPrimitive)?.booleanOrNull ?: (pType in setOf("trojan", "anytls"))
                val hasRawPlugin = parsed.keys.any { k ->
                    val lk = k.lowercase(Locale.ROOT)
                    lk == "shadow-tls-opts" || lk == "restls-opts" || lk == "jls-opts"
                }
                applyTcpDesyncAndMux(map, pType, rawObfs, rawTls, fragmentEnabled && !hasRawPlugin, singMuxEnabled)
                return JsonObject(map)
            }
        }

        val allowSkip = node.skipCertVerify && !rejectInsecure
        val m = linkedMapOf<String, JsonElement>()
        m["name"] = JsonPrimitive(uniqueName)
        m["server"] = JsonPrimitive(node.server)
        m["port"] = JsonPrimitive(node.port)
        m["udp"] = JsonPrimitive(true)

        when (node.protocolKind) {
            "hysteria2" -> {
                m["type"] = JsonPrimitive("hysteria2")
                m["password"] = JsonPrimitive(node.credential)
                node.mport?.let { m["ports"] = JsonPrimitive(it) }
                node.upMbps?.let { m["up"] = JsonPrimitive("$it mbps") }
                node.downMbps?.let { m["down"] = JsonPrimitive("$it mbps") }
                node.obfsKind?.let { kind ->
                    m["obfs"] = JsonPrimitive(kind)
                    if (node.obfsPassword.isNotEmpty()) m["obfs-password"] = JsonPrimitive(node.obfsPassword)
                    node.obfsStrict?.let { m["obfs-strict"] = JsonPrimitive(it) }
                    node.backupPorts?.takeIf { it.isNotBlank() }?.let { m["backup-ports"] = JsonPrimitive(it) }
                    node.obfsMinPacketSize?.let { m["obfs-min-packet-size"] = JsonPrimitive(it) }
                    node.obfsMaxPacketSize?.let { m["obfs-max-packet-size"] = JsonPrimitive(it) }
                    if (kind.equals("webrtc", ignoreCase = true)) {
                        m["disable-mtu-discovery"] = JsonPrimitive(true)
                        m["udp-mtu"] = JsonPrimitive(1120)
                    }
                }
                node.congestionController?.takeIf { it.isNotBlank() }?.let { m["congestion-controller"] = JsonPrimitive(it) }
                node.sni.takeIf { it.isNotBlank() && it != "—" }?.let { m["sni"] = JsonPrimitive(it) }
                if (node.alpn.isNotEmpty()) m["alpn"] = JsonArray(node.alpn.map(::JsonPrimitive))
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
                node.pinSha256?.let { m["fingerprint"] = JsonPrimitive(it) }
            }
            "vless" -> {
                m["type"] = JsonPrimitive("vless")
                m["uuid"] = JsonPrimitive(node.credential)
                m["tls"] = JsonPrimitive(node.tls)
                node.flow?.let { m["flow"] = JsonPrimitive(it) }
                node.sni.takeIf { it.isNotBlank() && it != "—" }?.let { m["servername"] = JsonPrimitive(it) }
                node.fingerprint?.let { m["client-fingerprint"] = JsonPrimitive(it) }
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
                if (node.alpn.isNotEmpty()) m["alpn"] = JsonArray(node.alpn.map(::JsonPrimitive))
                node.realityPublicKey?.let { pk ->
                    m["reality-opts"] = buildJsonObject {
                        put("public-key", JsonPrimitive(pk))
                        if (node.realityShortId.isNotEmpty()) put("short-id", JsonPrimitive(node.realityShortId))
                    }
                }
                m["network"] = JsonPrimitive(node.network)
                if ("client-fingerprint" !in m) m["client-fingerprint"] = JsonPrimitive(defaultFp)
                when (node.network) {
                    "ws" -> m["ws-opts"] = buildJsonObject {
                        put("path", JsonPrimitive(node.transportPath ?: "/"))
                        node.transportHost?.let { put("headers", buildJsonObject { put("Host", JsonPrimitive(it)) }) }
                    }
                    "grpc" -> node.serviceName?.let {
                        m["grpc-opts"] = buildJsonObject { put("grpc-service-name", JsonPrimitive(it)) }
                    }
                    "xhttp", "splithttp" -> m["xhttp-opts"] = buildJsonObject {
                        put("path", JsonPrimitive(node.transportPath ?: "/"))
                        node.transportHost?.let { put("host", JsonPrimitive(it)) }
                        node.transportMode?.let { put("mode", JsonPrimitive(it)) }
                    }
                }
            }
            "trojan" -> {
                m["type"] = JsonPrimitive("trojan")
                m["password"] = JsonPrimitive(node.credential)
                node.sni.takeIf { it.isNotBlank() && it != "—" }?.let { m["sni"] = JsonPrimitive(it) }
                node.fingerprint?.let { m["client-fingerprint"] = JsonPrimitive(it) }
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
                if (node.alpn.isNotEmpty()) m["alpn"] = JsonArray(node.alpn.map(::JsonPrimitive))
                if (node.network != "tcp") m["network"] = JsonPrimitive(node.network)
                if ("client-fingerprint" !in m) m["client-fingerprint"] = JsonPrimitive(defaultFp)
                if (node.network == "ws") m["ws-opts"] = buildJsonObject {
                    put("path", JsonPrimitive(node.transportPath ?: "/"))
                    node.transportHost?.let { put("headers", buildJsonObject { put("Host", JsonPrimitive(it)) }) }
                } else if (node.network == "grpc" && node.serviceName != null) {
                    m["grpc-opts"] = buildJsonObject { put("grpc-service-name", JsonPrimitive(node.serviceName)) }
                }
            }
            "ss" -> {
                m["type"] = JsonPrimitive("ss")
                m["cipher"] = JsonPrimitive(node.cipher ?: "aes-256-gcm")
                m["password"] = JsonPrimitive(node.credential)
            }
            "tuic" -> {
                m["type"] = JsonPrimitive("tuic")
                m["uuid"] = JsonPrimitive(node.credential)
                node.cipher?.takeIf { it.isNotEmpty() }?.let { m["password"] = JsonPrimitive(it) }
                node.sni.takeIf { it.isNotBlank() && it != "—" }?.let { m["sni"] = JsonPrimitive(it) }
                if (node.alpn.isNotEmpty()) m["alpn"] = JsonArray(node.alpn.map(::JsonPrimitive))
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
                m["congestion-controller"] = JsonPrimitive("bbr")
                m["udp-relay-mode"] = JsonPrimitive("native")
            }
            "wireguard" -> {
                m["type"] = JsonPrimitive("wireguard")
                m["private-key"] = JsonPrimitive(node.credential)
                node.realityPublicKey?.let { m["public-key"] = JsonPrimitive(it) }
                m["remote-dns-resolve"] = JsonPrimitive(true)
            }
            "vkturn" -> {
                val localPort = vkTurnLocalPort ?: node.port
                m["server"] = JsonPrimitive("127.0.0.1")
                m["port"] = JsonPrimitive(localPort)
                m["type"] = JsonPrimitive("wireguard")
                m["private-key"] = JsonPrimitive(node.credential)
                node.realityPublicKey?.let { m["public-key"] = JsonPrimitive(it) }
                m["ip"] = JsonPrimitive((node.turnIp ?: "10.66.66.2/32").substringBefore("/"))
                m["mtu"] = JsonPrimitive(node.turnMtu ?: 1280)
                m["udp"] = JsonPrimitive(true)
                m["remote-dns-resolve"] = JsonPrimitive(true)
                m["dns"] = buildJsonArray {
                    add(JsonPrimitive("1.1.1.1"))
                    add(JsonPrimitive("8.8.8.8"))
                }
            }
            "anytls" -> {
                m["type"] = JsonPrimitive("anytls")
                m["password"] = JsonPrimitive(node.credential)
                node.sni.takeIf { it.isNotBlank() && it != "—" }?.let { m["sni"] = JsonPrimitive(it) }
                m["client-fingerprint"] = JsonPrimitive(node.fingerprint ?: defaultFp)
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
            }
            "socks5" -> {
                m["type"] = JsonPrimitive("socks5")
                node.flow?.let { m["username"] = JsonPrimitive(it) }
                if (node.credential.isNotEmpty()) m["password"] = JsonPrimitive(node.credential)
                if (node.tls) m["tls"] = JsonPrimitive(true)
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
            }
            "http" -> {
                m["type"] = JsonPrimitive("http")
                node.flow?.let { m["username"] = JsonPrimitive(it) }
                if (node.credential.isNotEmpty()) m["password"] = JsonPrimitive(node.credential)
                if (node.tls) m["tls"] = JsonPrimitive(true)
                node.sni.takeIf { it.isNotBlank() && it != "—" }?.let { m["sni"] = JsonPrimitive(it) }
                if (rejectInsecure) m["skip-cert-verify"] = JsonPrimitive(false)
                else if (allowSkip) m["skip-cert-verify"] = JsonPrimitive(true)
            }
        }

        node.extraParamsJson?.let { extraRaw ->
            runCatching { SubscriptionParser.json.parseToJsonElement(extraRaw).jsonObject }.getOrNull()?.forEach { (k, v) ->
                val lk = k.lowercase(Locale.ROOT)
                if (lk in allowedRawKeys && !(rejectInsecure && (lk == "skip-cert-verify" || lk == "insecure")) && lk !in m) {
                    sanitizeJsonElement(v, rejectInsecure, depth = 1)?.let { m[lk] = it }
                }
            }
        }
        if (rejectInsecure) {
            m.remove("insecure")
            val pType = (m["type"] as? JsonPrimitive)?.content.orEmpty()
            if (pType in setOf("hysteria2", "vless", "trojan", "tuic", "anytls", "socks5", "http") ||
                "skip-cert-verify" in m
            ) {
                m["skip-cert-verify"] = JsonPrimitive(false)
            }
        }
        val nodeTls = node.tls || node.protocolKind in setOf("trojan", "anytls") || !node.realityPublicKey.isNullOrBlank()
        applyTcpDesyncAndMux(m, node.protocolKind, node.obfsKind, nodeTls, fragmentEnabled, singMuxEnabled)
        return JsonObject(m)
    }

    private fun isValidIpCidr(v: String): Boolean {
        val m4 = ipv4CidrRegex.matchEntire(v)
        if (m4 != null) {
            val octetsOk = (1..4).all { (m4.groupValues[it].toIntOrNull() ?: 999) in 0..255 }
            val prefixOk = (m4.groupValues[5].toIntOrNull() ?: 99) in 0..32
            return octetsOk && prefixOk
        }
        val m6 = ipv6CidrRegex.matchEntire(v)
        if (m6 != null) {
            val prefixOk = (m6.groupValues[1].toIntOrNull() ?: 999) in 0..128
            return prefixOk && v.contains(':')
        }
        return false
    }

    internal fun formatValidRule(rule: CustomRule): String? {
        val v = rule.value.trim()
        if (v.isEmpty() || v.length > 253) return null
        if (v.any { it.isWhitespace() || it.code < 0x20 || it.code == 0x7F || it == ',' }) return null
        val kindStr = when (rule.kind) {
            RuleKind.DomainSuffix -> if (domainRegex.matches(v)) "DOMAIN-SUFFIX" else return null
            RuleKind.Domain -> if (domainRegex.matches(v)) "DOMAIN" else return null
            RuleKind.IpCidr -> if (isValidIpCidr(v)) {
                if (v.contains(':')) "IP-CIDR6" else "IP-CIDR"
            } else return null
            RuleKind.ProcessName -> if (!v.contains("..") && processNameRegex.matches(v)) "PROCESS-NAME" else return null
        }
        val extra = if (rule.kind == RuleKind.IpCidr) ",no-resolve" else ""
        return "$kindStr,$v,${rule.action.label}$extra"
    }

    private val uriRegex = Regex("""(vless|vmess|hysteria2|hysteria|hy2|aetheria|vkturn|turn|trojan|ssr|ss|ssconf|tuic|wireguard|wg|awg|anytls|socks5|socks4|socks|warp)://\S+""", RegexOption.IGNORE_CASE)
    private val httpUrlWithPathOrCredsRegex = Regex("""(https?)://(?:[^\s/@]+@)?([A-Za-z0-9.\-:\[\]]+)(/[^\s"'<>&#)]*|\?[^\s"'<>&#)]+)""", RegexOption.IGNORE_CASE)
    private val httpUserInfoRegex = Regex("""(https?)://[^\s/@]+@([A-Za-z0-9.\-:\[\]]+)""", RegexOption.IGNORE_CASE)
    private val vkCallRegex = Regex("""https?://(?:www\.|m\.)?vk\.(?:com|ru)/call/join/[^\s"'<>&#)]+""", RegexOption.IGNORE_CASE)
    private val brokerUrlKvRegex = Regex("""(?i)\b(broker(?:[-_]?url)?)(?:\\?"?\s*[:=]\s*\\?"?)(?:https?%3A%2F%2F|https?://)[^\s&,;"')\\]+""")
    private val uuidRegex = Regex("""\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b""")
    private val hyphenlessUuidRegex = Regex("""(?<![0-9a-fA-F])[0-9a-fA-F]{32}(?![0-9a-fA-F])""")
    private val secretKeyAlt = """password|obfs[-_]?password|public[-_]?key|private[-_]?key|privatekey|pre[-_]?shared[-_]?key|presharedkey|short[-_]?id|auth[-_]?str|psk|pinsha256|client[-_]?secret|authorization|secret|token|bearer|uuid|vk[-_]?link|wg[-_]?pub|wg[-_]?key|broker[-_]?key|broker[-_]?token|refresh[-_]?token|lan[-_]?password|authentication"""
    private val secretYamlKeyAlt = """password|obfs[-_]?password|public[-_]?key|private[-_]?key|privatekey|pre[-_]?shared[-_]?key|presharedkey|short[-_]?id|auth[-_]?str|psk|pinsha256|client[-_]?secret|secret|token|bearer|uuid|vk[-_]?link|wg[-_]?pub|wg[-_]?key|broker[-_]?key|broker[-_]?token|refresh[-_]?token|lan[-_]?password|authentication"""
    private val bearerRegex = Regex("""Bearer\s+[A-Za-z0-9._\-+/=]+""", RegexOption.IGNORE_CASE)
    private val authHeaderValueRegex = Regex("""(?i)\b(authorization|proxy-authorization|set-cookie|cookie)\s*:(?!\s*(?:Bearer\s+)?\[REDACTED\])\s*[^,;\r\n}]+""")
    private val secretKvRegex = Regex("""(?i)\b($secretKeyAlt)=(?!\[(?:UUID|REDACTED)\])[^\s&,;"')\\]+""")
    private val secretJsonYamlRegex = Regex("""(?i)(?:\\?"|\b)($secretKeyAlt)(?:\\?")\s*:\s*(?:\\?")(?!\[(?:UUID|REDACTED)\])([^"\\\r\n]+)(?:\\?")""")
    private val secretYamlUnquotedRegex = Regex("""(?i)(?<=^|[\s,{])($secretYamlKeyAlt)\s*:(?!\s*\[(?:UUID|REDACTED)\])\s*[^\s,}"'\\]+""")

    fun redactSensitive(input: String): String =
        input
            .replace(uriRegex) { "${it.groupValues[1]}://[REDACTED]" }
            .replace(vkCallRegex, "https://vk.com/call/join/[REDACTED]")
            .replace(brokerUrlKvRegex) { "${it.groupValues[1]}=[REDACTED]" }
            .replace(httpUrlWithPathOrCredsRegex) { "${it.groupValues[1]}://${it.groupValues[2]}/[REDACTED]" }
            .replace(httpUserInfoRegex) { "${it.groupValues[1]}://[REDACTED]@${it.groupValues[2]}" }
            .replace(uuidRegex, "[UUID]")
            .replace(bearerRegex, "Bearer [REDACTED]")
            .replace(authHeaderValueRegex) { "${it.groupValues[1]}: [REDACTED]" }
            .replace(secretKvRegex) { "${it.groupValues[1]}=[REDACTED]" }
            .replace(secretJsonYamlRegex) { "\"${it.groupValues[1]}\":\"[REDACTED]\"" }
            .replace(secretYamlUnquotedRegex) { "${it.groupValues[1]}: [REDACTED]" }
            .replace(hyphenlessUuidRegex, "[HEX32]")
}
