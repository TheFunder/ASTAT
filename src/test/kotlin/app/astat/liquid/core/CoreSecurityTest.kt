package app.astat.liquid.core

import app.astat.liquid.model.CustomRule
import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.VpnUiState
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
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
            val parsedRoot = SubscriptionParser.json.parseToJsonElement(built.jsonText) as kotlinx.serialization.json.JsonObject
            val parsedProxies = parsedRoot["proxies"] as kotlinx.serialization.json.JsonArray
            assertEquals(2, parsedProxies.size, "insecure node must stay present with skip-cert-verify forced to false")
            parsedProxies.forEach { el ->
                val p = el as kotlinx.serialization.json.JsonObject
                assertEquals("false", (p["skip-cert-verify"] as kotlinx.serialization.json.JsonPrimitive).content, "skip-cert-verify must be forced to false when rejectInsecureTls=true")
                assertFalse(p.containsKey("insecure"), "insecure must be stripped when rejectInsecureTls=true")
            }
            assertTrue(built.idToProxyName.containsKey("n2"), "insecure node must stay present with skip-cert-verify forced to false")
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
            val luaDir = dir.resolve("lua").also { Files.createDirectories(it) }
            Files.writeString(luaDir.resolve("blobs.lua"), "-- dummy lua\n")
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
            dir.toFile().deleteRecursively()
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

    // -------------------------------------------------------------------------
    // v6.2.3 Security Hardening Regression Tests
    // -------------------------------------------------------------------------

    @Test
    fun subscriptionUriDefaultsToHttpsOnlyAndBlocksTransitionalAndNonCanonicalIps() {
        // Default HTTPS-only rejects plaintext http://
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateSubscriptionUri("http://93.184.216.34/sub")
        }
        // Allowed only when user explicitly opts in
        val allowedHttp = SubscriptionParser.validateSubscriptionUri("http://93.184.216.34/sub", allowInsecureHttp = true)
        assertEquals("http", allowedHttp.scheme)

        // Non-canonical IPv4 literals & transitional IPv6 SSRF ranges must be blocked
        val blocked = listOf(
            "https://2130706433/sub",          // decimal 127.0.0.1
            "https://0x7f000001/sub",          // hex 127.0.0.1
            "https://0177.0.0.1/sub",          // octal 127.0.0.1
            "https://127.1/sub",               // shorthand 127.0.0.1
            "https://[64:ff9b::7f00:1]/sub",   // NAT64
            "https://[2002:7f00:0001::]/sub",  // 6to4
            "https://[2001:0000::1]/sub",      // Teredo
            "https://[2001:db8::1]/sub",       // documentation
            "https://[fe80::1]/sub",           // link-local
            "https://[::ffff:127.0.0.1]/sub",  // IPv4-mapped loopback
            "https://100.64.0.1/sub",          // CGNAT
            "https://198.18.0.1/sub",          // benchmarking / fake-ip
            "https://nonexistent.invalid.astat-test-domain-does-not-exist/sub", // fail-closed DNS
        )
        for (url in blocked) {
            assertFailsWith<IllegalArgumentException>("Expected SSRF/validation rejection for: $url") {
                SubscriptionParser.validateSubscriptionUri(url, allowInsecureHttp = true)
            }
        }
    }

    @Test
    fun brokerUrlBlocksHttpLoopbackAndPrivateIps() {
        assertFalse(SubscriptionParser.isValidBrokerUrl("http://localhost:8080/room"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("http://127.0.0.1:8080/room"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("http://[::1]:8080/room"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("https://127.0.0.1/room"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("https://169.254.169.254/latest"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("https://192.168.1.1/room"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("https://2130706433/room"))
        assertFalse(SubscriptionParser.isValidBrokerUrl("https://user:pass@93.184.216.34/room"))
        assertTrue(SubscriptionParser.isValidBrokerUrl("https://93.184.216.34/room"))
    }

    @Test
    fun formatValidRuleEmitsIpCidr6ForIpv6Rules() {
        assertEquals(
            "IP-CIDR6,2001:db8::/32,REJECT,no-resolve",
            CitrusConfigBuilder.formatValidRule(CustomRule("ip6", RuleKind.IpCidr, "2001:db8::/32", RuleAction.Reject)),
        )
        assertEquals(
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            CitrusConfigBuilder.formatValidRule(CustomRule("ip4", RuleKind.IpCidr, "192.168.0.0/16", RuleAction.Direct)),
        )
    }

    @Test
    fun redactSensitiveCoversExpandedSchemesJsonYamlAndHyphenlessUuids() {
        val sample = listOf(
            "https://sub.example.com/api/v1/SECRET_SUB_TOKEN?key=abc",
            "socks5://alice:s3cr3t@proxy.example.com:1080",
            """{"password":"jsonPwValue","brokerKey":"bk_999","private-key":"privXYZ"}""",
            """\"obfs-password\":\"escapedPw\"""",
            "token: yamlTokValue",
            "Authorization: Bearer headerBearerTok.xyz",
            "Authorization: Basic dXNlcjpzZWNyZXQ=",
            "Cookie: session=cookieSecretVal; theme=dark",
            "id=0123456789abcdef0123456789abcdef",
            "vmess://eyJhZGQiOiIxLjIuMy40In0=",
        ).joinToString(" | ")
        val out = CitrusConfigBuilder.redactSensitive(sample)
        assertFalse(out.contains("SECRET_SUB_TOKEN"))
        assertFalse(out.contains("s3cr3t"))
        assertFalse(out.contains("jsonPwValue"))
        assertFalse(out.contains("bk_999"))
        assertFalse(out.contains("privXYZ"))
        assertFalse(out.contains("escapedPw"))
        assertFalse(out.contains("yamlTokValue"))
        assertFalse(out.contains("headerBearerTok"))
        assertFalse(out.contains("dXNlcjpzZWNyZXQ="))
        assertFalse(out.contains("cookieSecretVal"))
        assertTrue(out.contains("Bearer [REDACTED]"))
        assertFalse(out.contains("0123456789abcdef0123456789abcdef"))
        assertFalse(out.contains("eyJhZGQiOiIxLjIuMy40In0="))
        assertTrue(out.contains("[HEX32]"))
    }

    @Test
    fun extractWinwsArgsEnforcesAllowlistEmbeddedVarsAndLuaSafety() {
        val dir = Files.createTempDirectory("astat-zapret-sec-test")
        try {
            val badFlag = dir.resolve("bad-flag.bat")
            Files.writeString(badFlag, "@echo off\nwinws2.exe --unknown-flag=1 --wf-tcp-out=443")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(badFlag, dir).isEmpty())

            val embeddedVar = dir.resolve("embedded-var.bat")
            Files.writeString(embeddedVar, "@echo off\nwinws2.exe --hostlist=%EVIL_PATH%")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(embeddedVar, dir).isEmpty())

            val inlineLua = dir.resolve("inline-lua.bat")
            Files.writeString(inlineLua, """@echo off
winws2.exe --lua-init="os.execute('whoami')" --wf-tcp-out=443""")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(inlineLua, dir).isEmpty())

            val condCode = dir.resolve("cond-code.bat")
            Files.writeString(condCode, """@echo off
winws2.exe --lua-desync=fake:cond_code="return true" --wf-tcp-out=443""")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(condCode, dir).isEmpty())

            val validZero256 = dir.resolve("valid-zero.bat")
            Files.writeString(validZero256, """@echo off
winws2.exe --lua-init="zero256=string.rep(string.char(0),256)" --wf-tcp-out=443""")
            val args = WindowsSystemBridge.extractWinwsArgs(validZero256, dir)
            assertEquals(2, args.size)
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun citrusConfigSanitizesAlpnAndPinsVkTurnLoopbackFromRawProxyJson() {
        val tempDir = Files.createTempDirectory("astat-m10-test")
        try {
            val node = ServerNode(
                id = "turn1",
                code = "FI",
                countryCode = "FI",
                city = "TurnPinned",
                country = "Finland",
                protocolKind = "vkturn",
                protocolLabel = "VK · TURN",
                transport = "TURN",
                security = "WG",
                sni = "—",
                endpoint = "203.0.113.10:56000",
                server = "203.0.113.10",
                port = 56000,
                basePingMs = 10,
                loadPercent = 0,
                subscriptionId = "sub1",
                credential = "dummyPriv==",
                rawProxyJson = """{"type":"wireguard","server":"8.8.8.8","port":51820,"alpn":["h3","bad\nvalue"],"mtu":99999}""",
            )
            val built = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = listOf(node), selectedNodeId = node.id),
                selected = node,
                coreDir = tempDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
                vkTurnLocalPort = 45678,
            )
            val root = SubscriptionParser.json.parseToJsonElement(built.jsonText) as kotlinx.serialization.json.JsonObject
            val proxy = (root["proxies"] as kotlinx.serialization.json.JsonArray)[0] as kotlinx.serialization.json.JsonObject
            assertEquals("127.0.0.1", (proxy["server"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertEquals("45678", (proxy["port"] as kotlinx.serialization.json.JsonPrimitive).content)
            assertFalse(proxy.containsKey("mtu"), "out-of-range mtu must be dropped")
            val alpn = proxy["alpn"] as kotlinx.serialization.json.JsonArray
            assertEquals(1, alpn.size)
            assertEquals("h3", (alpn[0] as kotlinx.serialization.json.JsonPrimitive).content)
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun assetIntegrityVerifiesAndRejectsTamperedAssets() {
        val dir = Files.createTempDirectory("astat-integrity-test")
        try {
            val file = dir.resolve("citrus.exe")
            Files.writeString(file, "good-binary-bytes")
            val digest = AssetIntegrity.sha256Hex(file)
            val manifest = AssetIntegrity.parseManifestText("$digest  core/citrus.exe\n")
            AssetIntegrity.verifyFile("core/citrus.exe", file, manifest)

            // Tampering must fail closed
            Files.writeString(file, "tampered-bytes")
            assertFailsWith<SecurityException> {
                AssetIntegrity.verifyFile("core/citrus.exe", file, manifest)
            }
            // Unlisted file must fail closed
            assertFailsWith<SecurityException> {
                AssetIntegrity.verifyFile("core/unknown.exe", file, manifest)
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun ed25519VerifierValidatesRfc8032VectorAndRejectsTampering() {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        val pubHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        val sigHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
            "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
        fun hex(s: String) = ByteArray(s.length / 2) { i -> s.substring(i * 2, i * 2 + 2).toInt(16).toByte() }
        val pub = hex(pubHex)
        val sig = hex(sigHex)

        assertTrue(Ed25519Verifier.verify(ByteArray(0), sig, pub))
        assertTrue(Ed25519Verifier.verifyPureKotlin(ByteArray(0), sig, pub))
        assertFalse(Ed25519Verifier.verify(byteArrayOf(1), sig, pub))
        assertFalse(Ed25519Verifier.verifyPureKotlin(byteArrayOf(1), sig, pub))

        val badSig = sig.copyOf().also { it[0] = (it[0].toInt() xor 0xFF).toByte() }
        assertFalse(Ed25519Verifier.verify(ByteArray(0), badSig, pub))
        assertFalse(Ed25519Verifier.verifyPureKotlin(ByteArray(0), badSig, pub))
    }

    @Test
    fun updateVersionCheckRejectsPrereleases() {
        assertTrue(CitrusCoreEngine.isNewerSemver("v6.3.2", "6.3.1"))
        assertFalse(CitrusCoreEngine.isNewerSemver("v6.3.1", "6.3.1"))
        assertFalse(CitrusCoreEngine.isNewerSemver("v6.3.0", "6.3.1"))
        assertFalse(CitrusCoreEngine.isNewerSemver("v6.4.0-alpha.1", "6.3.1"))
    }

    // -------------------------------------------------------------------------
    // v6.2.4 Leak / Security Hardening Regression Tests
    // -------------------------------------------------------------------------

    @Test
    fun dpapiRoundTripHandlesPayloadOver512KbWithoutPipeDeadlock() {
        if (!System.getProperty("os.name").orEmpty().contains("win", ignoreCase = true)) return
        val sb = StringBuilder(620 * 1024)
        repeat(7200) { i ->
            sb.append("""{"idx":$i,"pad":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},""")
        }
        val payload = sb.toString()
        assertTrue(payload.length > 512 * 1024)
        val enc = WindowsDpapiStorage.protectUtf8(payload)
        assertNotNull(enc, "DPAPI protectUtf8 must succeed on >512KB payload")
        assertTrue(WindowsDpapiStorage.isEncrypted(enc))
        val dec = WindowsDpapiStorage.unprotectUtf8(enc)
        assertEquals(payload, dec)
    }

    @Test
    fun saveStateIsFailClosedAndPreservesExistingEncryptedFile() {
        val dir = Files.createTempDirectory("astat-failclosed-state")
        try {
            val statePath = dir.resolve("state.json")
            val sentinel = "ASTAT-DPAPI-V1:PREVIOUS_ENCRYPTED_BLOB"
            Files.writeString(statePath, sentinel)
            val data = PersistedAppData(selectedNodeId = "secret-node-1")

            assertFalse(SubscriptionParser.saveStateWithProtector(statePath, data) { null })
            assertEquals(sentinel, Files.readString(statePath), "Existing encrypted file must remain untouched")

            assertFalse(SubscriptionParser.saveStateWithProtector(statePath, data) { "{\"plaintext\":true}" })
            assertEquals(sentinel, Files.readString(statePath), "Unencrypted return value must be rejected")

            assertTrue(SubscriptionParser.saveStateWithProtector(statePath, data) { "ASTAT-DPAPI-V1:NEW_BLOB" })
            assertEquals("ASTAT-DPAPI-V1:NEW_BLOB", Files.readString(statePath))
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun subscriptionRefreshNeverResurrectsDeletedSubscription() {
        val keptNode = ServerNode("n-kept", "DE", "DE", "Frankfurt", "DE", "VLESS", "TCP", "TLS", "de.test", "de.test:443", 20, 0, "sub-kept")
        val keptSub = app.astat.liquid.model.Subscription("sub-kept", "Kept", "url", "now", 1, 0f, 0f, "—")
        val state = VpnUiState(subscriptions = listOf(keptSub), nodes = listOf(keptNode), selectedNodeId = "n-kept")
        val staleNode = keptNode.copy(id = "n-deleted", subscriptionId = "sub-deleted")
        val fetched = SubscriptionFetchOutput(nodes = listOf(staleNode), title = "Zombie", usedBytes = 1L, totalBytes = 2L, expireTs = null)

        val after = CitrusCoreEngine.applySubscriptionRefreshResult(state, "sub-deleted", fetched, "12:00")
        assertEquals(state, after)
        assertTrue(after.nodes.none { it.id == "n-deleted" })
        assertTrue(after.subscriptions.none { it.id == "sub-deleted" })
    }

    @Test
    fun updateRedirectAllowlistEnforcesHttpsGithubHostsAndHopLimit() {
        assertTrue(CitrusCoreEngine.isAllowedUpdateUrl("https://api.github.com/repos/TheFunder/ASTAT/releases/latest", allowApiHost = true))
        assertFalse(CitrusCoreEngine.isAllowedUpdateUrl("https://api.github.com/repos/EvilOrg/Repo/releases/latest", allowApiHost = true))
        assertTrue(CitrusCoreEngine.isAllowedUpdateUrl("https://github.com/TheFunder/ASTAT/releases/download/v6.3.0/manifest.json"))
        assertTrue(CitrusCoreEngine.isAllowedUpdateUrl("https://objects.githubusercontent.com/github-production-release-asset/123"))
        assertTrue(CitrusCoreEngine.isAllowedUpdateUrl("https://release-assets.githubusercontent.com/github-production-release-asset/456"))

        val rejected = listOf(
            "http://github.com/TheFunder/ASTAT/releases/latest",
            "https://evil.example.com/manifest.json",
            "https://github.com/EvilOrg/ASTAT/releases/latest",
            "https://user:pass@objects.githubusercontent.com/x",
            "https://objects.githubusercontent.com:8443/x",
        )
        for (url in rejected) {
            assertFalse(CitrusCoreEngine.isAllowedUpdateUrl(url), "Should reject update URL: $url")
        }

        // Valid redirect chain
        val hops = mutableListOf<String>()
        val body = CitrusCoreEngine.fetchWithAllowlistedRedirects(
            initialUrl = "https://github.com/TheFunder/ASTAT/releases/download/v6.2.4/manifest.json",
            execute = { u ->
                hops += u
                if (u.startsWith("https://github.com/")) {
                    302 to mapOf("Location" to "https://objects.githubusercontent.com/asset/1")
                } else {
                    200 to emptyMap()
                }
            },
            readBody = { "OK:$it" },
        )
        assertEquals(2, hops.size)
        assertEquals("OK:https://objects.githubusercontent.com/asset/1", body)

        // Blocked redirect host
        assertFailsWith<SecurityException> {
            CitrusCoreEngine.fetchWithAllowlistedRedirects(
                initialUrl = "https://github.com/TheFunder/ASTAT/releases/download/v6.2.4/manifest.json",
                execute = { 302 to mapOf("Location" to "https://attacker.example/evil") },
                readBody = { "bad" },
            )
        }

        // Excessive redirects (>5)
        var counter = 0
        assertFailsWith<IllegalStateException> {
            CitrusCoreEngine.fetchWithAllowlistedRedirects(
                initialUrl = "https://github.com/TheFunder/ASTAT/releases/download/v6.2.4/manifest.json",
                execute = {
                    counter++
                    302 to mapOf("Location" to "https://objects.githubusercontent.com/hop/$counter")
                },
                readBody = { "never" },
            )
        }
    }

    @Test
    fun extractWinwsArgsValidatesImportTemplatesAndRealPaths() {
        val dir = Files.createTempDirectory("astat-zapret-import-test")
        try {
            val listsDir = dir.resolve("lists").also { Files.createDirectories(it) }
            val binDir = dir.resolve("bin").also { Files.createDirectories(it) }
            val luaDir = dir.resolve("lua").also { Files.createDirectories(it) }
            Files.writeString(listsDir.resolve("list-general.txt"), "example.com\n")
            Files.writeString(binDir.resolve("stun.bin"), "bin")
            Files.writeString(luaDir.resolve("blobs.lua"), "-- ok")

            val validBat = dir.resolve("valid.bat")
            Files.writeString(
                validBat,
                """
                @echo off
                winws2.exe --template=i --hostlist="%LISTS%list-general.txt" --blob=s1:@"%BIN%stun.bin" --lua-init=@"%LUA%blobs.lua" --new --import=i --wf-tcp-out=443
                """.trimIndent(),
            )
            val parsed = WindowsSystemBridge.extractWinwsArgs(validBat, dir)
            assertTrue(parsed.contains("--import=i"))

            // Undeclared template rejected
            val undeclared = dir.resolve("undeclared.bat")
            Files.writeString(undeclared, "@echo off\nwinws2.exe --import=missing --wf-tcp-out=443")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(undeclared, dir).isEmpty())

            // Path-like --import rejected
            val pathImport = dir.resolve("path-import.bat")
            Files.writeString(pathImport, "@echo off\nwinws2.exe --import=C:\\evil.txt --wf-tcp-out=443")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(pathImport, dir).isEmpty())

            // Traversal / outside directory rejected
            val outsideFile = Files.createTempFile("astat-outside", ".txt")
            try {
                val escapeBat = dir.resolve("escape.bat")
                Files.writeString(escapeBat, "@echo off\nwinws2.exe --hostlist=\"$outsideFile\" --wf-tcp-out=443")
                assertTrue(WindowsSystemBridge.extractWinwsArgs(escapeBat, dir).isEmpty())
            } finally {
                Files.deleteIfExists(outsideFile)
            }

            // Missing file rejected (fail-closed)
            val missingBat = dir.resolve("missing.bat")
            Files.writeString(missingBat, "@echo off\nwinws2.exe --hostlist=\"%LISTS%does-not-exist.txt\" --wf-tcp-out=443")
            assertTrue(WindowsSystemBridge.extractWinwsArgs(missingBat, dir).isEmpty())
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun allBundledZapretPresetsParseCleanly() {
        val zapretDir = WindowsSystemBridge.findZapretDir() ?: return
        val bats = Files.list(zapretDir).use { stream ->
            stream.filter { Files.isRegularFile(it) && it.fileName.toString().endsWith(".bat", true) && !it.fileName.toString().equals("service.bat", true) }
                .toList()
        }
        assertTrue(bats.isNotEmpty(), "Expected bundled zapret presets")
        for (bat in bats) {
            val args = WindowsSystemBridge.extractWinwsArgs(bat, zapretDir)
            assertTrue(args.isNotEmpty(), "Bundled zapret preset failed strict validation: ${bat.fileName}")
        }
    }

    @Test
    fun clipboardSecretComparisonUsesSha256HashOnly() {
        val secret = "vless://super-secret-token@example.com:443#Test"
        val digest = WindowsSystemBridge.sha256HexString(secret)
        assertEquals(64, digest.length)
        assertFalse(digest.contains("super-secret"))
        assertTrue(WindowsSystemBridge.shouldClearClipboardByHash(digest, secret))
        assertFalse(WindowsSystemBridge.shouldClearClipboardByHash(digest, "different text"))
        assertFalse(WindowsSystemBridge.shouldClearClipboardByHash(null, secret))
    }

    @Test
    fun assetIntegrityWalksNestedSubdirectoriesAndRejectsTampering() {
        val dir = Files.createTempDirectory("astat-walk-test")
        try {
            val nested = dir.resolve("sub").also { Files.createDirectories(it) }
            val f1 = dir.resolve("a.lua").also { Files.writeString(it, "lua1") }
            val f2 = nested.resolve("b.lua").also { Files.writeString(it, "lua2") }
            val manifest = AssetIntegrity.parseManifestText(
                "${AssetIntegrity.sha256Hex(f1)}  zapret/lua/a.lua\n" +
                    "${AssetIntegrity.sha256Hex(f2)}  zapret/lua/sub/b.lua\n",
            )
            AssetIntegrity.verifyDirectoryFiles(dir, "zapret/lua", ".lua", manifest)

            // Tampering inside nested directory must fail closed
            Files.writeString(f2, "tampered")
            assertFailsWith<SecurityException> {
                AssetIntegrity.verifyDirectoryFiles(dir, "zapret/lua", ".lua", manifest)
            }
            Files.writeString(f2, "lua2")

            // Unlisted drop-in inside nested directory must fail closed
            Files.writeString(nested.resolve("evil.lua"), "os.execute('calc')")
            assertFailsWith<SecurityException> {
                AssetIntegrity.verifyDirectoryFiles(dir, "zapret/lua", ".lua", manifest)
            }
        } finally {
            dir.toFile().deleteRecursively()
        }
    }

    @Test
    fun autostartTaskXmlEscapesSpecialCharsAndUsesUtf16LeBom() {
        val xml = WindowsSystemBridge.buildAutostartTaskXml(
            userId = "S-1-5-21-123-456-789-1001",
            exePath = """C:\Program Files\A&B <Test> "App"\ASTAT.exe""",
            workDir = """C:\Program Files\A&B's Dir""",
        )
        assertTrue(xml.contains("""encoding="UTF-16""""))
        assertTrue(xml.contains("<Arguments>--minimized</Arguments>"))
        assertTrue(xml.contains("A&amp;B &lt;Test&gt; &quot;App&quot;"))
        assertTrue(xml.contains("A&amp;B&apos;s Dir"))
        assertTrue(xml.contains("<RunLevel>HighestAvailable</RunLevel>"))

        val bytes = WindowsSystemBridge.encodeUtf16LeWithBom(xml)
        assertEquals(0xFF.toByte(), bytes[0])
        assertEquals(0xFE.toByte(), bytes[1])

        assertFailsWith<IllegalArgumentException> {
            WindowsSystemBridge.buildAutostartTaskXml("S-1-5-18", """C:\a\..\ASTAT.exe""", """C:\a""")
        }
        assertFailsWith<IllegalArgumentException> {
            WindowsSystemBridge.buildAutostartTaskXml("bad\nuser", """C:\a\ASTAT.exe""", """C:\a""")
        }
    }

    @Test
    fun concurrentGenerationMutexTransitionsNeverOverlapOrReverseOrder() {
        kotlinx.coroutines.runBlocking {
            val mutex = kotlinx.coroutines.sync.Mutex()
            val gen = java.util.concurrent.atomic.AtomicLong(0L)
            val active = java.util.concurrent.atomic.AtomicInteger(0)
            val maxOverlap = java.util.concurrent.atomic.AtomicInteger(0)
            val lastWinner = java.util.concurrent.atomic.AtomicLong(-1L)

            val jobs = (1..80).map {
                val myGen = gen.incrementAndGet()
                this@runBlocking.launch(kotlinx.coroutines.Dispatchers.Default) {
                    mutex.lock()
                    try {
                        val cur = active.incrementAndGet()
                        maxOverlap.accumulateAndGet(cur, ::maxOf)
                        if (myGen == gen.get()) {
                            lastWinner.set(myGen)
                        }
                        kotlinx.coroutines.delay(1L)
                    } finally {
                        active.decrementAndGet()
                        mutex.unlock()
                    }
                }
            }
            jobs.forEach { it.join() }
            assertEquals(1, maxOverlap.get(), "Critical section must never overlap")
            assertEquals(gen.get(), lastWinner.get(), "Latest generation must win")
        }
    }

    @Test
    fun staleAstatProxyDetectionHandlesLegacyMigrationAndPreservesExternalProxy() {
        val markers = setOf("127.0.0.1:64048", "127.0.0.1:17890")
        // Matches current or legacy marker
        assertTrue(WindowsSystemBridge.isStaleAstatProxy(1, "127.0.0.1:64048", markers, legacyPortListening = true))
        assertTrue(WindowsSystemBridge.isStaleAstatProxy(1, "127.0.0.1:17890", markers, legacyPortListening = true))
        // Dead legacy v6.2.0 port even if marker file was already removed
        assertTrue(WindowsSystemBridge.isStaleAstatProxy(1, "127.0.0.1:17890", emptySet(), legacyPortListening = false))
        // Live listener on 17890 without any ASTAT marker is preserved (may belong to another tool)
        assertFalse(WindowsSystemBridge.isStaleAstatProxy(1, "127.0.0.1:17890", emptySet(), legacyPortListening = true))
        // Unrelated user proxy is preserved
        assertFalse(WindowsSystemBridge.isStaleAstatProxy(1, "127.0.0.1:8080", markers, legacyPortListening = false))
        // Disabled proxy needs no reset
        assertFalse(WindowsSystemBridge.isStaleAstatProxy(0, "127.0.0.1:17890", markers, legacyPortListening = false))
    }
}
