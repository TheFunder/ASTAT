package app.astat.liquid.core

import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.VpnUiState
import java.nio.file.Files
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class CoreSecurityTest {

    // -------------------------------------------------------------------------
    // SubscriptionParser: SSRF & URL validation
    // -------------------------------------------------------------------------

    @Test
    fun subscriptionUriRejectsUnsafeSchemesAndSsrfTargets() {
        val blocked = listOf(
            "file:///C:/Windows/win.ini",
            "ftp://example.com/sub.txt",
            "http://localhost/sub",
            "https://sub.localhost/sub",
            "https://router.local/sub",
            "http://127.0.0.1:8080/sub",
            "http://10.0.0.1/sub",
            "http://172.16.0.5/sub",
            "http://192.168.1.1/sub",
            "http://169.254.169.254/latest/meta-data/",
            "http://[::1]/sub",
            "http://[fc00::1]/sub",
            "https://user:pass@example.com/sub",
            "https://example.com/sub\r\nX-Injected: 1",
            "https://example.com\\evil",
        )
        for (url in blocked) {
            assertFailsWith<IllegalArgumentException>("Expected rejection for: $url") {
                SubscriptionParser.validateSubscriptionUri(url)
            }
        }
    }

    @Test
    fun subscriptionParserParsesVlessHysteria2GeckoYamlAndBase64() {
        val vless = "vless://11111111-2222-3333-4444-555555555555@vless.example.com:443?security=reality&pbk=PUBKEY123&sid=abcd&fp=chrome&type=tcp#NL%20Amsterdam"
        val hy2 = "hy2://secretPass@hy2.example.com:8443?sni=hy2.example.com&obfs=gecko&obfs-password=geckoPw#DE%20Frankfurt"

        val parsedDirect = SubscriptionParser.parsePayload("$vless\n$hy2", "sub-1")
        assertEquals(2, parsedDirect.size)
        val nVless = parsedDirect.first { it.protocolKind == "vless" }
        assertEquals("vless.example.com", nVless.server)
        assertEquals(443, nVless.port)
        assertEquals("PUBKEY123", nVless.realityPublicKey)
        val nHy2 = parsedDirect.first { it.protocolKind == "hysteria2" }
        assertEquals("gecko", nHy2.obfsKind)
        assertEquals("Hysteria 2 + Gecko", nHy2.protocolLabel)

        val b64 = Base64.getEncoder().encodeToString("$vless\n$hy2".toByteArray(Charsets.UTF_8))
        val parsedB64 = SubscriptionParser.parsePayload(b64, "sub-b64")
        assertEquals(2, parsedB64.size)

        val yaml = """
            proxies:
              - name: "FI Helsinki"
                type: hysteria2
                server: fi.example.com
                port: 443
                password: testpassword
                sni: fi.example.com
                obfs: gecko
        """.trimIndent()
        val parsedYaml = SubscriptionParser.parsePayload(yaml, "sub-yaml")
        assertEquals(1, parsedYaml.size)
        assertEquals("hysteria2", parsedYaml.first().protocolKind)
        assertEquals("fi.example.com", parsedYaml.first().server)
        assertEquals(443, parsedYaml.first().port)
    }

    // -------------------------------------------------------------------------
    // CitrusConfigBuilder: schema & security hardening
    // -------------------------------------------------------------------------

    @Test
    fun citrusConfigOmitsGlobalFingerprintAndStripsInsecureFields() {
        val tempDir = Files.createTempDirectory("astat-citrus-test")
        try {
            val safeNode = ServerNode(
                id = "n1",
                code = "NL",
                countryCode = "NL",
                city = "Amsterdam",
                country = "Нидерланды",
                protocolKind = "vless",
                protocolLabel = "VLESS TLS",
                transport = "TCP",
                security = "TLS 1.3",
                sni = "nl.example.com",
                endpoint = "nl.example.com:443",
                server = "nl.example.com",
                port = 443,
                basePingMs = 20,
                loadPercent = 10,
                subscriptionId = "sub1",
                credential = "11111111-2222-3333-4444-555555555555",
                tls = true,
                rawProxyJson = """{"type":"vless","server":"nl.example.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"skip-cert-verify":true,"insecure":true}""",
            )
            val insecureNode = safeNode.copy(
                id = "n2",
                city = "Insecure",
                skipCertVerify = true,
                insecure = true,
            )
            val state = VpnUiState(
                nodes = listOf(safeNode, insecureNode),
                selectedNodeId = safeNode.id,
                rejectInsecureTls = true,
            )
            val built = CitrusConfigBuilder.build(
                state = state,
                selected = safeNode,
                coreDir = tempDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            assertFalse(built.jsonText.contains("global-client-fingerprint"), "global-client-fingerprint must not be emitted")
            assertTrue(built.jsonText.contains("\"client-fingerprint\""), "per-proxy client-fingerprint must be present")
            assertFalse(built.jsonText.contains("skip-cert-verify"), "skip-cert-verify must be stripped when rejectInsecureTls=true")
            assertFalse(built.jsonText.contains("\"insecure\""), "insecure must be stripped when rejectInsecureTls=true")
            assertFalse(built.idToProxyName.containsKey("n2"), "insecure node must be filtered out when rejectInsecureTls=true")
        } finally {
            Files.deleteIfExists(tempDir)
        }
    }

    @Test
    fun formatValidRuleEnforcesStrictValidation() {
        // Valid rules
        assertEquals(
            "DOMAIN-SUFFIX,example.com,DIRECT",
            CitrusConfigBuilder.formatValidRule(CustomRule("1", RuleKind.DomainSuffix, "example.com", RuleAction.Direct)),
        )
        assertEquals(
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            CitrusConfigBuilder.formatValidRule(CustomRule("2", RuleKind.IpCidr, "10.0.0.0/8", RuleAction.Direct)),
        )
        assertEquals(
            "PROCESS-NAME,chrome.exe,PROXY",
            CitrusConfigBuilder.formatValidRule(CustomRule("3", RuleKind.ProcessName, "chrome.exe", RuleAction.Proxy)),
        )

        // Rejected rules (traversal, comma injection, bad CIDR, bad domain)
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("4", RuleKind.ProcessName, "..\\evil.exe", RuleAction.Direct)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("5", RuleKind.ProcessName, "C:\\Windows\\evil.exe", RuleAction.Direct)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("6", RuleKind.ProcessName, "sub/evil.exe", RuleAction.Direct)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("7", RuleKind.DomainSuffix, "example.com,DIRECT", RuleAction.Proxy)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("8", RuleKind.Domain, "not a domain", RuleAction.Reject)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("9", RuleKind.IpCidr, "999.0.0.1/24", RuleAction.Direct)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("10", RuleKind.IpCidr, "10.0.0.0/99", RuleAction.Direct)))
        assertNull(CitrusConfigBuilder.formatValidRule(CustomRule("11", RuleKind.DomainSuffix, "bad\nline.com", RuleAction.Direct)))
    }

    // -------------------------------------------------------------------------
    // WindowsSystemBridge: presetId traversal safety
    // -------------------------------------------------------------------------

    @Test
    fun zapretPresetIdRejectsTraversalAndAbsolutePaths() {
        assertTrue(WindowsSystemBridge.isSafeZapretPresetId("general (ALT)"))
        assertTrue(WindowsSystemBridge.isSafeZapretPresetId("general (FAKE TLS)"))

        assertFalse(WindowsSystemBridge.isSafeZapretPresetId(""))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("   "))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("../evil"))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("..\\evil"))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("C:\\Windows\\System32\\cmd"))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("sub/preset"))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("service"))
        assertFalse(WindowsSystemBridge.isSafeZapretPresetId("bad\u0000name"))
    }

    @Test
    fun extractWinwsArgsStripsUnexpandedYoutubeVarsAndHandlesBlankLines() {
        val dir = Files.createTempDirectory("astat-zapret-test")
        try {
            val bat = dir.resolve("general-test.bat")
            Files.writeString(
                bat,
                """
                @echo off
                start "zapret: test" /min "%BIN%winws2.exe" --wf-tcp-out=80,443,%GameFilterTCP% %YoutubeWSOptions% ^

                --lua-init=@"%LUA%blobs.lua" ^
                %YoutubeWSProfile% ^
                --name="Domain TLS" --filter-tcp=443 %UnknownCustomVar%
                """.trimIndent(),
            )
            val args = WindowsSystemBridge.extractWinwsArgs(bat, dir)
            assertTrue(args.any { it == "--wf-tcp-out=80,443,1024-65535" })
            assertTrue(args.any { it.startsWith("--lua-init=@") && it.endsWith("blobs.lua") })
            assertFalse(args.any { it.contains("%YoutubeWSOptions%") })
            assertFalse(args.any { it.contains("%YoutubeWSProfile%") })
            assertFalse(args.any { it.contains("%UnknownCustomVar%") })
        } finally {
            Files.deleteIfExists(dir.resolve("general-test.bat"))
            Files.deleteIfExists(dir)
        }
    }

    @Test
    fun nestedClashYamlParsesRealityXhttpAndAlpnProperly() {
        val yaml = """
            proxies:
              - name: "SE Stockholm XHTTP"
                type: vless
                server: se.example.com
                port: 433
                uuid: 11111111-2222-3333-4444-555555555555
                tls: true
                udp: true
                network: xhttp
                servername: sni.example.com
                client-fingerprint: chrome
                reality-opts:
                  public-key: PUBKEY_XYZ
                  short-id: 0123abcd
                xhttp-opts:
                  mode: stream-one
                  path: /secret-path
                  reuse-settings:
                    h-max-request-times: 600-900
                    h-max-reusable-secs: 1800-3000
                    max-concurrency: 16-32
              - name: "DE Frankfurt Hy2"
                type: hysteria2
                server: de.example.com
                port: 443
                password: testpassword
                sni: de.example.com
                alpn:
                  - h3
        """.trimIndent()
        val parsed = SubscriptionParser.parsePayload(yaml, "sub-nested")
        assertEquals(2, parsed.size)
        val vl = parsed.first { it.protocolKind == "vless" }
        assertEquals("PUBKEY_XYZ", vl.realityPublicKey)
        assertEquals("0123abcd", vl.realityShortId)
        assertEquals("stream-one", vl.transportMode)
        assertEquals("/secret-path", vl.transportPath)
        assertEquals("VLESS REALITY XHTTP", vl.protocolLabel)
        assertTrue(vl.rawProxyJson.orEmpty().contains("\"reality-opts\":{"))
        assertTrue(vl.rawProxyJson.orEmpty().contains("\"xhttp-opts\":{"))
        assertTrue(vl.rawProxyJson.orEmpty().contains("\"reuse-settings\":{"))

        val hy = parsed.first { it.protocolKind == "hysteria2" }
        assertEquals(listOf("h3"), hy.alpn)
        assertTrue(hy.rawProxyJson.orEmpty().contains("\"alpn\":[\"h3\"]"))
    }

    @Test
    fun citrusConfigRepairsLegacyFlattenedRawProxyJsonAndSkipsPasswordlessHy2() {
        val tempDir = Files.createTempDirectory("astat-repair-test")
        try {
            val flattenedVless = ServerNode(
                id = "vl1",
                code = "SE",
                countryCode = "SE",
                city = "Stockholm XHTTP",
                country = "Швеция",
                protocolKind = "vless",
                protocolLabel = "VLESS REALITY",
                transport = "XHTTP",
                security = "REALITY",
                sni = "sni.example.com",
                endpoint = "se.example.com:433",
                server = "se.example.com",
                port = 433,
                basePingMs = 50,
                loadPercent = 0,
                subscriptionId = "sub1",
                credential = "11111111-2222-3333-4444-555555555555",
                tls = true,
                network = "xhttp",
                rawProxyJson = """{"name":"SE","type":"vless","server":"se.example.com","port":433,"client-fingerprint":"chrome","network":"xhttp","reality-opts":"","public-key":"PUBKEY_ABC","short-id":"abcd","servername":"sni.example.com","tls":true,"udp":true,"uuid":"11111111-2222-3333-4444-555555555555","xhttp-opts":"","mode":"stream-one","path":"/p","reuse-settings":"","h-max-request-times":"600-900","h-max-reusable-secs":"1800-3000","max-concurrency":"16-32"}""",
            )
            val brokenHy2 = flattenedVless.copy(
                id = "hy-bad",
                city = "Broken Hy2",
                protocolKind = "hysteria2",
                credential = "",
                rawProxyJson = """{"name":"Broken","type":"hysteria2","server":"de.example.com","port":443,"alpn":""}""",
            )
            val state = VpnUiState(nodes = listOf(flattenedVless, brokenHy2), selectedNodeId = flattenedVless.id)
            val built = CitrusConfigBuilder.build(
                state = state,
                selected = flattenedVless,
                coreDir = tempDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            val root = SubscriptionParser.json.parseToJsonElement(built.jsonText) as kotlinx.serialization.json.JsonObject
            val proxies = root["proxies"] as kotlinx.serialization.json.JsonArray
            assertEquals(1, proxies.size)
            val proxy = proxies[0] as kotlinx.serialization.json.JsonObject
            val reality = proxy["reality-opts"] as kotlinx.serialization.json.JsonObject
            assertEquals("PUBKEY_ABC", (reality["public-key"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertEquals("abcd", (reality["short-id"] as kotlinx.serialization.json.JsonPrimitive).content)
            val xhttp = proxy["xhttp-opts"] as kotlinx.serialization.json.JsonObject
            assertEquals("stream-one", (xhttp["mode"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertEquals("/p", (xhttp["path"] as kotlinx.serialization.json.JsonPrimitive).content)
            val reuse = xhttp["reuse-settings"] as kotlinx.serialization.json.JsonObject
            assertEquals("600-900", (reuse["h-max-request-times"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertEquals("1800-3000", (reuse["h-max-reusable-secs"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertEquals("16-32", (reuse["max-concurrency"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertFalse(proxy.containsKey("public-key"))
            assertFalse(proxy.containsKey("reuse-settings"))
            assertFalse(proxy.containsKey("alpn"))
            assertFalse(built.idToProxyName.containsKey("hy-bad"))
        } finally {
            Files.deleteIfExists(tempDir)
        }
    }

    // -------------------------------------------------------------------------
    // Log redaction
    // -------------------------------------------------------------------------

    @Test
    fun redactSensitiveMasksUrisUuidsPasswordsAndBearerTokens() {
        val raw = "Connecting vless://11111111-2222-3333-4444-555555555555@example.com:443?password=mySecretValue " +
            "Authorization: Bearer abc123.def456-xyz uuid=11111111-2222-3333-4444-555555555555"
        val redacted = CitrusConfigBuilder.redactSensitive(raw)
        assertNotNull(redacted)
        assertFalse(redacted.contains("11111111-2222-3333-4444-555555555555"))
        assertFalse(redacted.contains("mySecretValue"))
        assertFalse(redacted.contains("abc123.def456-xyz"))
        assertTrue(redacted.contains("vless://[REDACTED]"))
        assertTrue(redacted.contains("Bearer [REDACTED]"))
        assertTrue(redacted.contains("[UUID]"))
    }
}
