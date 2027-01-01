package app.astat.liquid.core

import app.astat.liquid.model.AutoGoal
import app.astat.liquid.model.ConnectionMode
import app.astat.liquid.model.NodeHealth
import app.astat.liquid.model.NodeSort
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import app.astat.liquid.model.VpnUiState
import app.astat.liquid.ui.sortNodesForPrism
import app.astat.liquid.ui.subscriptionWarningPill
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import kotlinx.serialization.json.double
import kotlinx.serialization.json.int
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.time.LocalDate
import java.util.Base64
import java.util.concurrent.atomic.AtomicInteger
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class PrismV7Test {

    private fun sampleNode(
        id: String,
        kind: String = "vless",
        ping: Int = 30,
        city: String = "Node-$id",
        obfs: String? = null,
    ) = ServerNode(
        id = id,
        code = "NL",
        countryCode = "NL",
        city = city,
        country = "Нидерланды",
        protocolKind = kind,
        protocolLabel = kind.uppercase(),
        transport = if (kind == "hysteria2") "QUIC · UDP" else "TCP",
        security = "TLS 1.3",
        sni = "edge.example.com",
        endpoint = "edge.example.com:443",
        server = "edge.example.com",
        port = 443,
        basePingMs = ping,
        loadPercent = 0,
        subscriptionId = "sub1",
        credential = if (kind == "vless" || kind == "tuic") "11111111-2222-3333-4444-555555555555" else "secretPass123",
        tls = kind != "ss" && kind != "wireguard",
        obfsKind = obfs,
    )

    @Test
    fun versionIsPrism700AndLegacyStateJsonLoadsSafely() {
        assertEquals("7.0.0", CitrusCoreEngine.APP_VERSION)
        assertEquals("Prism", CitrusCoreEngine.APP_CODENAME)

        val legacy = """{"selectedNodeId":"n1","connectionMode":"VpnTun","autoFastestEnabled":true}"""
        val parsed = SubscriptionParser.json.decodeFromString<PersistedAppData>(legacy)
        assertEquals("Fastest", parsed.autoGoal)
        assertFalse(parsed.manualNodePinned)
        assertTrue(parsed.allowLanInKillSwitch)
        assertFalse(parsed.allowLanEnabled)
        assertEquals(0, parsed.fixedMixedPort)
        assertEquals("", parsed.customDohUrl)
        assertFalse(parsed.fragmentEnabled)
        assertFalse(parsed.singMuxEnabled)
        assertFalse(parsed.transferCheckEnabled)
    }

    @Test
    fun autoGoalEmitsPrismBalancerAndExcludesVkTurn() {
        val tempDir = Files.createTempDirectory("astat-prism-auto-test")
        try {
            val n1 = sampleNode("n1", "vless", 20, "AMS")
            val n2 = sampleNode("n2", "hysteria2", 35, "HEL", obfs = "webrtc")
            val nTurn = sampleNode("t1", "vkturn", 50, "TURN-WB")
            val state = VpnUiState(
                nodes = listOf(n1, n2, nTurn),
                selectedNodeId = n1.id,
                autoFastestEnabled = true,
                autoGoal = AutoGoal.Gaming,
                transferCheckEnabled = false,
            )
            val built = CitrusConfigBuilder.build(state, n1, tempDir, 17890, 19090, "secret")
            assertTrue(built.autoGroupEmitted)
            val root = SubscriptionParser.json.parseToJsonElement(built.jsonText) as JsonObject
            val groups = root["proxy-groups"] as JsonArray
            val autoGroup = groups.map { it as JsonObject }.first { (it["name"] as JsonPrimitive).content == "AUTO" }
            val proxyGroup = groups.map { it as JsonObject }.first { (it["name"] as JsonPrimitive).content == "PROXY" }

            assertEquals("gaming", (autoGroup["goal"] as JsonPrimitive).content)
            assertEquals("url-test", (autoGroup["type"] as JsonPrimitive).content)
            assertEquals(60, (autoGroup["interval"] as JsonPrimitive).int)
            assertEquals(2.0, (autoGroup["delay_acceptable_ratio"] as JsonPrimitive).double)
            assertTrue((autoGroup["failover_delay"] as JsonPrimitive).int >= 9, "failover_delay must be >= 9s for WebRTC/Hy2")
            assertEquals(3, (autoGroup["failover_members"] as JsonPrimitive).int)
            assertEquals(5, (autoGroup["failover_invalid_after"] as JsonPrimitive).int)
            assertEquals(2, (autoGroup["site_failures"] as JsonPrimitive).int)
            assertEquals(false, (autoGroup["lazy"] as JsonPrimitive).boolean)
            assertFalse(autoGroup.containsKey("transfer_check"))
            assertTrue((autoGroup["urls"] as JsonArray).size >= 3)
            val autoMembers = (autoGroup["proxies"] as JsonArray).map { (it as JsonPrimitive).content }
            assertFalse(autoMembers.any { it.contains("TURN") }, "vkturn must be excluded from AUTO")
            assertEquals("AUTO", ((proxyGroup["proxies"] as JsonArray)[0] as JsonPrimitive).content)

            // Balance + transfer_check opt-in
            val balBuilt = CitrusConfigBuilder.build(
                state.copy(autoGoal = AutoGoal.Balance, transferCheckEnabled = true),
                n1, tempDir, 17890, 19090, "secret",
            )
            val balAuto = ((SubscriptionParser.json.parseToJsonElement(balBuilt.jsonText) as JsonObject)["proxy-groups"] as JsonArray)
                .map { it as JsonObject }.first { (it["name"] as JsonPrimitive).content == "AUTO" }
            assertEquals("load-balance", (balAuto["type"] as JsonPrimitive).content)
            assertEquals("balance", (balAuto["goal"] as JsonPrimitive).content)
            assertEquals("consistent-hashing", (balAuto["strategy"] as JsonPrimitive).content)
            assertEquals(true, (balAuto["transfer_check"] as JsonPrimitive).boolean)
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun allowLanRefusesMissingOrWeakPasswordAndAcceptsCsprng() {
        val tempDir = Files.createTempDirectory("astat-prism-lan-test")
        try {
            val node = sampleNode("n1")
            assertFailsWith<IllegalArgumentException> {
                CitrusConfigBuilder.build(
                    VpnUiState(nodes = listOf(node), allowLanEnabled = true, lanPassword = ""),
                    node, tempDir, 17890, 19090, "secret",
                )
            }
            assertFailsWith<IllegalArgumentException> {
                CitrusConfigBuilder.build(
                    VpnUiState(nodes = listOf(node), allowLanEnabled = true, lanPassword = "short"),
                    node, tempDir, 17890, 19090, "secret",
                )
            }
            val pw = CitrusConfigBuilder.generateLanPassword(24)
            assertTrue(pw.length == 24)
            val built = CitrusConfigBuilder.build(
                VpnUiState(nodes = listOf(node), allowLanEnabled = true, lanPassword = pw),
                node, tempDir, 17890, 19090, "secret",
            )
            val root = SubscriptionParser.json.parseToJsonElement(built.jsonText) as JsonObject
            assertEquals(true, (root["allow-lan"] as JsonPrimitive).boolean)
            assertEquals("*", (root["bind-address"] as JsonPrimitive).content)
            val auth = (root["authentication"] as JsonArray).map { (it as JsonPrimitive).content }
            assertEquals(listOf("astat:$pw"), auth)
            val skip = (root["skip-auth-prefixes"] as JsonArray).map { (it as JsonPrimitive).content }
            assertEquals(listOf("127.0.0.1/32"), skip)
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun fragmentAndSingMuxApplyOnlyToTcpProtocols() {
        val tempDir = Files.createTempDirectory("astat-prism-mux-test")
        try {
            val vl = sampleNode("vl", "vless")
            val vlPlain = sampleNode("vl-plain", "vless").copy(tls = false)
            val vlPlugin = sampleNode("vl-plugin", "vless").copy(
                rawProxyJson = """{"type":"vless","server":"edge.example.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"shadow-tls-opts":{"version":3,"password":"p"}}""",
            )
            val any = sampleNode("any", "anytls")
            val ss = sampleNode("ss", "ss")
            val hy = sampleNode("hy", "hysteria2", obfs = "webrtc")
            val wg = sampleNode("wg", "wireguard")
            val state = VpnUiState(
                nodes = listOf(vl, vlPlain, vlPlugin, any, ss, hy, wg),
                fragmentEnabled = true,
                singMuxEnabled = true,
            )
            val built = CitrusConfigBuilder.build(state, vl, tempDir, 17890, 19090, "secret")
            val proxiesByName = ((SubscriptionParser.json.parseToJsonElement(built.jsonText) as JsonObject)["proxies"] as JsonArray)
                .map { it as JsonObject }
                .associateBy { (it["name"] as JsonPrimitive).content }
            val vlessFrag = proxiesByName.getValue(built.idToProxyName.getValue("vl"))["fragment-opts"] as JsonObject
            assertEquals("tlshello", (vlessFrag["packets"] as JsonPrimitive).content)
            assertEquals("10-20", (vlessFrag["delay"] as JsonPrimitive).content)
            assertFalse(vlessFrag.containsKey("interval"), "Go FragmentOption uses 'delay', not 'interval'")
            assertFalse(vlessFrag.containsKey("enabled"), "Go FragmentOption has no 'enabled' key")
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("vl-plain")).containsKey("fragment-opts"), "non-TLS VLESS must skip fragment-opts")
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("vl-plugin")).containsKey("fragment-opts"), "plugin-wrapped VLESS must skip fragment-opts")
            assertTrue(proxiesByName.getValue(built.idToProxyName.getValue("vl")).containsKey("smux"))
            assertTrue(proxiesByName.getValue(built.idToProxyName.getValue("any")).containsKey("fragment-opts"))
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("any")).containsKey("smux"))
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("ss")).containsKey("fragment-opts"))
            assertTrue(proxiesByName.getValue(built.idToProxyName.getValue("ss")).containsKey("smux"))
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("hy")).containsKey("fragment-opts"))
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("hy")).containsKey("smux"))
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("wg")).containsKey("fragment-opts"))
            assertFalse(proxiesByName.getValue(built.idToProxyName.getValue("wg")).containsKey("smux"))
        } finally {
            tempDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun sortNodesPutsDeadAndUntestedAtEndAndHonorsPinnedLock() {
        val dead = sampleNode("dead", ping = -1, city = "AAA")
        val untested = sampleNode("untested", ping = 0, city = "BBB")
        val slow = sampleNode("slow", ping = 140, city = "CCC")
        val fast = sampleNode("fast", ping = 20, city = "DDD")
        val list = listOf(dead, untested, slow, fast)

        val sorted = sortNodesForPrism(list, NodeSort.Ping, emptyList(), pingingAll = false)
        assertEquals(listOf("fast", "slow", "dead", "untested"), sorted.map { it.id })

        val pinnedOrder = listOf("untested", "slow", "dead", "fast")
        val locked = sortNodesForPrism(list, NodeSort.Ping, pinnedOrder, pingingAll = true)
        assertEquals(pinnedOrder, locked.map { it.id })
    }

    @Test
    fun delayJsonAndInUseParsersWorkWithLegacyAndV7Payloads() {
        val plain = CitrusCoreEngine.parseDelayResponseJson("""{"delay":42}""")
        assertNotNull(plain)
        assertEquals(42, plain.delayMs)
        assertEquals(0, plain.jitterMs)
        assertFalse(plain.cached)

        val rich = CitrusCoreEngine.parseDelayResponseJson("""{"delay":58,"jitterMs":7,"cached":true}""")
        assertNotNull(rich)
        assertEquals(58, rich.delayMs)
        assertEquals(7, rich.jitterMs)
        assertTrue(rich.cached)

        assertNull(CitrusCoreEngine.parseDelayResponseJson("""{"delay":0}"""))
        assertNull(CitrusCoreEngine.parseDelayResponseJson("""{"message":"timeout"}"""))

        val proxiesRoot = SubscriptionParser.json.parseToJsonElement(
            """{"proxies":{"AMS":{"inUse":true},"AUTO":{"inUse":["HEL"]},"FRA":{"inUse":false}}}""",
        ) as JsonObject
        val inUse = CitrusCoreEngine.parseInUseNames(proxiesRoot)
        assertEquals(setOf("AMS", "HEL"), inUse)
    }

    @Test
    fun newUriAndAmneziaWgParsersAndSubscriptionDistinction() {
        val anytls = SubscriptionParser.parseSingleUri(
            "anytls://myPw@any.example.com:443?sni=any.example.com&fp=chrome#DE%20AnyTLS",
            "s1",
        )
        assertNotNull(anytls)
        assertEquals("anytls", anytls.protocolKind)
        assertEquals("AnyTLS", anytls.protocolLabel)

        val socks = SubscriptionParser.parseSingleUri(
            "socks5://alice:bob@proxy.example.com:1080#NL%20SOCKS",
            "s1",
        )
        assertNotNull(socks)
        assertEquals("socks5", socks.protocolKind)
        assertEquals("alice", socks.flow)
        assertEquals("bob", socks.credential)

        val httpProxy = "http://alice:bob@proxy.example.com:8080#FI%20HTTP"
        assertFalse(CitrusCoreEngine.isSubscriptionFeedInput(httpProxy))
        assertTrue(CitrusCoreEngine.isSubscriptionFeedInput("https://sub.example.com/feed"))
        val httpNode = SubscriptionParser.parseSingleUri(httpProxy, "s1")
        assertNotNull(httpNode)
        assertEquals("http", httpNode.protocolKind)
        assertEquals("alice", httpNode.flow)

        val ini = """
            # FI Amnezia
            [Interface]
            PrivateKey = cHJpdktleQ==
            Address = 10.8.1.2/32
            DNS = 1.1.1.1
            MTU = 1280
            Jc = 4
            Jmin = 50
            Jmax = 1000
            S1 = 15
            S2 = 25
            H1 = 101-120
            H2 = 102
            H3 = 103
            H4 = 104-200

            [Peer]
            PublicKey = cHViS2V5==
            PresharedKey = cHNrS2V5==
            Endpoint = 198.51.100.10:51820
        """.trimIndent()
        val parsedIni = SubscriptionParser.parsePayload(ini, "s1").firstOrNull()
        assertNotNull(parsedIni)
        assertEquals("wireguard", parsedIni.protocolKind)
        assertEquals("AmneziaWG", parsedIni.protocolLabel)
        assertTrue(parsedIni.extraParamsJson.orEmpty().contains("amnezia-wg-option"))
        assertTrue(parsedIni.extraParamsJson.orEmpty().contains("\"h1\":\"101-120\""))
        assertTrue(parsedIni.extraParamsJson.orEmpty().contains("\"h4\":\"104-200\""))

        val awgB64 = Base64.getUrlEncoder().withoutPadding().encodeToString(ini.toByteArray(StandardCharsets.UTF_8))
        val parsedAwg = SubscriptionParser.parseSingleUri("awg://$awgB64#DE%20AWG", "s1")
        assertNotNull(parsedAwg)
        assertEquals("AmneziaWG", parsedAwg.protocolLabel)

        val redacted = CitrusConfigBuilder.redactSensitive(
            "awg://secretPriv@198.51.100.1:51820 http://alice:s3cr3t@198.51.100.2:8080 privatekey=privVal lanPassword=lanVal123456",
        )
        assertFalse(redacted.contains("secretPriv"))
        assertFalse(redacted.contains("s3cr3t"))
        assertFalse(redacted.contains("privVal"))
        assertFalse(redacted.contains("lanVal123456"))
    }

    @Test
    fun customDohEnforcesHttpsAndSsrfGuards() {
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateCustomDohUrl("http://1.1.1.1/dns-query")
        }
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateCustomDohUrl("https://127.0.0.1/dns-query")
        }
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateCustomDohUrl("https://192.168.1.1/dns-query")
        }
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateCustomDohUrl("https://169.254.169.254/dns-query")
        }
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateCustomDohUrl("https://100.64.0.1/dns-query")
        }
        assertFailsWith<IllegalArgumentException> {
            SubscriptionParser.validateCustomDohUrl("https://user:pass@1.1.1.1/dns-query")
        }
        val ok = SubscriptionParser.validateCustomDohUrl("https://1.1.1.1/dns-query", skipDnsLookup = true)
        assertEquals("https", ok.scheme)
    }

    @Test
    fun multiUaSubscriptionFallbackKeepsLargerResult() {
        val requests = AtomicInteger(0)
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { server ->
            val port = server.localPort
            val worker = thread(isDaemon = true) {
                repeat(2) {
                    server.accept().use { sock ->
                        val br = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                        while (true) {
                            val line = br.readLine() ?: break
                            if (line.isEmpty()) break
                        }
                        val idx = requests.incrementAndGet()
                        val body = if (idx == 1) {
                            "vless://11111111-2222-3333-4444-555555555555@n1.example.com:443#N1"
                        } else {
                            listOf(
                                "vless://11111111-2222-3333-4444-555555555555@n1.example.com:443#N1",
                                "vless://11111111-2222-3333-4444-555555555555@n2.example.com:443#N2",
                                "vless://11111111-2222-3333-4444-555555555555@n3.example.com:443#N3",
                            ).joinToString("\n")
                        }
                        val bytes = body.toByteArray(StandardCharsets.UTF_8)
                        val resp = "HTTP/1.1 200 OK\r\nContent-Length: ${bytes.size}\r\nConnection: close\r\n\r\n"
                        sock.getOutputStream().write(resp.toByteArray(StandardCharsets.UTF_8))
                        sock.getOutputStream().write(bytes)
                        sock.getOutputStream().flush()
                    }
                }
            }
            val fetched = SubscriptionParser.fetchSubscription(
                url = "http://fallback-ua.invalid.test/sub",
                subId = "sub-ua",
                allowInsecureHttp = true,
                proxyPort = port,
            )
            worker.join(3000L)
            assertEquals(3, fetched.nodes.size)
            assertEquals(2, requests.get())
        }
    }

    @Test
    fun backupCryptoAstatBak1RoundTripAndTamperRejection() {
        val plaintext = """{"selectedNodeId":"n1","autoGoal":"Gaming"}""".toByteArray(StandardCharsets.UTF_8)
        val pass = "StrongPassphrase!123"
        val container = BackupCrypto.encrypt(plaintext, pass, iterations = BackupCrypto.MIN_ITERATIONS)
        assertTrue(container.copyOfRange(0, 9).contentEquals(BackupCrypto.MAGIC))
        assertEquals(BackupCrypto.FORMAT_VERSION, container[9])

        val decrypted = BackupCrypto.decrypt(container, pass)
        assertEquals(plaintext.toString(StandardCharsets.UTF_8), decrypted.toString(StandardCharsets.UTF_8))

        assertFailsWith<IllegalArgumentException> {
            BackupCrypto.decrypt(container, "WrongPassphrase!123")
        }
        assertFailsWith<IllegalArgumentException> {
            BackupCrypto.encrypt(plaintext, "short")
        }
        val tampered = container.copyOf().also { it[10] = (it[10].toInt() xor 1).toByte() }
        assertFailsWith<IllegalArgumentException> {
            BackupCrypto.decrypt(tampered, pass)
        }
    }

    @Test
    fun qrHelperOfflineRoundTripAndStunParserAndErrorHumanizer() {
        val uri = "vless://11111111-2222-3333-4444-555555555555@qr.example.com:443?security=reality&pbk=KEY#NL"
        val img = QrHelper.renderQr(uri, 280)
        assertEquals(uri, QrHelper.decodeQrFromImage(img))

        val txId = ByteArray(12) { (it + 1).toByte() }
        val req = PulseEngine.buildStunBindingRequest(txId)
        assertEquals(20, req.size)
        // Build mock Binding Success Response with XOR-MAPPED-ADDRESS 203.0.113.42
        val resp = ByteArray(32)
        resp[0] = 0x01; resp[1] = 0x01 // Binding Success
        resp[2] = 0x00; resp[3] = 0x0C // 12 bytes attrs
        System.arraycopy(req, 4, resp, 4, 16) // cookie + txId
        resp[20] = 0x00; resp[21] = 0x20 // XOR-MAPPED-ADDRESS
        resp[22] = 0x00; resp[23] = 0x08 // len 8
        resp[24] = 0x00; resp[25] = 0x01 // IPv4
        val ipBytes = byteArrayOf(203.toByte(), 0, 113, 42)
        for (i in 0..3) resp[28 + i] = (ipBytes[i].toInt() xor resp[4 + i].toInt()).toByte()
        assertEquals("203.0.113.42", PulseEngine.parseStunMappedAddress(resp, resp.size, txId))
        assertEquals("203.•••.•••.42", PulseEngine.maskIp("203.0.113.42"))
        assertFalse(PulseEngine.redactPublicIps("IP is 203.0.113.42").contains("203.0.113.42"))

        val err = ErrorHumanizer.humanize("HTTP 403 for vless://secret@host:443")
        assertEquals(ErrorKind.SUBSCRIPTION, err.kind)
        assertFalse((err.message + err.detail.orEmpty()).contains("secret"))

        val today = LocalDate.of(2027, 1, 1)
        val expiring = Subscription("s", "S", "h", "now", 1, 90f, 100f, "до 05.01.2027")
        assertEquals("90%", subscriptionWarningPill(expiring, today)?.first)
        val expOnly = Subscription("s", "S", "h", "now", 1, 10f, 100f, "до 05.01.2027")
        assertEquals("ост. 4д", subscriptionWarningPill(expOnly, today)?.first)
        val expired = Subscription("s", "S", "h", "now", 1, 10f, 100f, "до 20.12.2026")
        assertEquals("истекла", subscriptionWarningPill(expired, today)?.first)
    }

    @Test
    fun rescuePillShowsOnlyWhenManualPickDeadAndAutoAlive() {
        val dead = sampleNode("n1", ping = -1)
        val alive = sampleNode("n2", ping = 25)
        val state = VpnUiState(
            nodes = listOf(dead, alive),
            selectedNodeId = dead.id,
            manualNodePinned = true,
            autoFastestEnabled = true,
            nodeHealthMap = mapOf(
                dead.id to NodeHealth.Dead("тайм-аут"),
                alive.id to NodeHealth.Alive(25),
            ),
        )
        assertTrue(state.shouldShowAutoRescuePill)
        assertFalse(state.copy(manualNodePinned = false).shouldShowAutoRescuePill)
        assertFalse(state.copy(nodeHealthMap = mapOf(dead.id to NodeHealth.Dead("x"), alive.id to NodeHealth.Dead("y"))).shouldShowAutoRescuePill)
    }

    @Test
    fun sanitizeRunningProcessEntriesDedupsExcludesNoiseAndProtectsCore() {
        val raw = sequenceOf(
            "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
            "c:\\other\\CHROME.EXE",
            "C:\\Windows\\System32\\svchost.exe",
            "System",
            "Idle",
            "Registry",
            "C:\\Windows\\System32\\dwm.exe",
            "C:\\Program Files\\Remontyash Relay\\ASTAT.exe",
            "C:\\Program Files\\Remontyash Relay\\core\\citrus.exe",
            "C:\\Program Files\\Remontyash Relay\\zapret\\bin\\winws2.exe",
            "C:\\Program Files\\Remontyash Relay\\core\\vkturn-client.exe",
            "D:\\Games\\Steam.exe",
            "evil,comma.exe",
            "..\\traversal.exe",
            "notes.txt",
        )
        val entries = WindowsSystemBridge.sanitizeRunningProcessEntries(raw)
        val names = entries.map { it.exeName.lowercase() }
        assertEquals(listOf("chrome.exe", "steam.exe", "astat.exe", "citrus.exe", "vkturn-client.exe", "winws2.exe"), names)
        assertEquals(1, entries.count { it.exeName.equals("chrome.exe", true) })
        assertFalse(entries.first { it.exeName.equals("chrome.exe", true) }.isProtectedCore)
        assertTrue(entries.first { it.exeName.equals("astat.exe", true) }.isProtectedCore)
        assertTrue(entries.first { it.exeName.equals("citrus.exe", true) }.isProtectedCore)
        assertTrue(entries.first { it.exeName.equals("winws2.exe", true) }.isProtectedCore)
        assertTrue(entries.first { it.exeName.equals("vkturn-client.exe", true) }.isProtectedCore)
    }
}
