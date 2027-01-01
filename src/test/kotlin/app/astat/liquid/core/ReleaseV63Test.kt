package app.astat.liquid.core

import app.astat.liquid.engine.GlassRect
import app.astat.liquid.engine.evaluateShapeTransition
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.Subscription
import app.astat.liquid.model.VpnUiState
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.boolean
import java.io.BufferedReader
import java.io.InputStreamReader
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.Paths
import java.security.KeyPairGenerator
import java.security.Signature
import java.util.Base64
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread
import kotlin.math.abs
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class ReleaseV63Test {

    // -------------------------------------------------------------------------
    // 1. Unified rejectInsecureTls across all TLS protocols + rawProxyJson/extra
    // -------------------------------------------------------------------------

    @Test
    fun rejectInsecureTlsKeepsAllNodesAndForcesSkipCertVerifyFalse() {
        val tempDir = Files.createTempDirectory("astat-v63-tls-test")
        try {
            fun makeNode(id: String, kind: String, cred: String = "pw123", extra: String? = null, raw: String? = null) =
                ServerNode(
                    id = id,
                    code = "FI",
                    countryCode = "FI",
                    city = "Node-$id",
                    country = "Финляндия",
                    protocolKind = kind,
                    protocolLabel = kind.uppercase(),
                    transport = "TLS",
                    security = "TLS",
                    sni = "sni.example.com",
                    endpoint = "sni.example.com:443",
                    server = "sni.example.com",
                    port = 443,
                    basePingMs = 25,
                    loadPercent = 0,
                    subscriptionId = "sub1",
                    credential = cred,
                    tls = true,
                    skipCertVerify = true,
                    insecure = true,
                    rawProxyJson = raw,
                    extraParamsJson = extra,
                )

            val nodes = listOf(
                makeNode("vless", "vless", "11111111-2222-3333-4444-555555555555", extra = """{"skip-cert-verify":true,"insecure":true}"""),
                makeNode("hy2", "hysteria2", "hy2pass"),
                makeNode("trojan", "trojan", "trpass"),
                makeNode("tuic", "tuic", "11111111-2222-3333-4444-555555555555"),
                makeNode("anytls", "anytls", "anypass"),
                makeNode("socks5", "socks5", "spass"),
                makeNode("http", "http", "hpass"),
                makeNode(
                    "raw",
                    "vless",
                    raw = """{"type":"vless","server":"sni.example.com","port":443,"uuid":"11111111-2222-3333-4444-555555555555","tls":true,"skip-cert-verify":true,"insecure":true}""",
                ),
            )
            val builtStrict = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = nodes, selectedNodeId = nodes.first().id, rejectInsecureTls = true),
                selected = nodes.first(),
                coreDir = tempDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
            )
            val root = SubscriptionParser.json.parseToJsonElement(builtStrict.jsonText) as JsonObject
            val proxies = root["proxies"] as JsonArray
            assertEquals(nodes.size, proxies.size, "No node must be silently dropped when rejectInsecureTls=true")
            for (n in nodes) {
                assertTrue(builtStrict.idToProxyName.containsKey(n.id), "Expected node ${n.id} to remain in config")
            }
            for (el in proxies) {
                val p = el as JsonObject
                assertEquals(false, (p["skip-cert-verify"] as JsonPrimitive).boolean, "Proxy ${p["name"]} must force skip-cert-verify=false")
                assertFalse(p.containsKey("insecure"), "Proxy ${p["name"]} must strip insecure flag")
            }

            // When user disables rejectInsecureTls, skip-cert-verify=true is preserved
            val builtRelaxed = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = listOf(nodes[1]), selectedNodeId = nodes[1].id, rejectInsecureTls = false),
                selected = nodes[1],
                coreDir = tempDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
            )
            val relaxedRoot = SubscriptionParser.json.parseToJsonElement(builtRelaxed.jsonText) as JsonObject
            val relaxedProxy = (relaxedRoot["proxies"] as JsonArray)[0] as JsonObject
            assertEquals(true, (relaxedProxy["skip-cert-verify"] as JsonPrimitive).boolean)
        } finally {
            Files.deleteIfExists(tempDir)
        }
    }

    // -------------------------------------------------------------------------
    // 2. Subscription fetch through local loopback HTTP proxy + SSRF preservation
    // -------------------------------------------------------------------------

    @Test
    fun subscriptionFetchRoutesThroughLocalTunnelProxyAndParsesInterval() {
        val capturedRequestLine = AtomicReference<String?>(null)
        ServerSocket(0, 4, InetAddress.getLoopbackAddress()).use { server ->
            val proxyPort = server.localPort
            val worker = thread(isDaemon = true) {
                server.accept().use { sock ->
                    val br = BufferedReader(InputStreamReader(sock.getInputStream(), StandardCharsets.UTF_8))
                    val reqLine = br.readLine()
                    capturedRequestLine.set(reqLine)
                    while (true) {
                        val line = br.readLine() ?: break
                        if (line.isEmpty()) break
                    }
                    val body = "vless://11111111-2222-3333-4444-555555555555@tunnel.example.com:443?security=reality&pbk=PK&type=tcp#FI%20Helsinki"
                    val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
                    val resp = buildString {
                        append("HTTP/1.1 200 OK\r\n")
                        append("Content-Type: text/plain; charset=utf-8\r\n")
                        append("Profile-Update-Interval: 48\r\n")
                        append("Content-Length: ${bodyBytes.size}\r\n")
                        append("Connection: close\r\n\r\n")
                    }.toByteArray(StandardCharsets.UTF_8)
                    sock.getOutputStream().write(resp)
                    sock.getOutputStream().write(bodyBytes)
                    sock.getOutputStream().flush()
                }
            }

            // Domain does NOT exist in local ISP DNS, verifying proxy skipDnsLookup works
            val fetched = SubscriptionParser.fetchSubscription(
                url = "http://blocked-sub.invalid.test/feed",
                subId = "sub-proxy",
                allowInsecureHttp = true,
                proxyPort = proxyPort,
            )
            worker.join(3000L)
            assertEquals("GET http://blocked-sub.invalid.test/feed HTTP/1.1", capturedRequestLine.get())
            assertEquals(1, fetched.nodes.size)
            assertEquals(24, fetched.updateIntervalHours, "Interval 48h must clamp to 24h")

            // Direct IP literal SSRF targets must STILL be rejected even with proxyPort set
            assertFailsWith<IllegalArgumentException> {
                SubscriptionParser.fetchSubscription(
                    url = "http://127.0.0.1:8080/sub",
                    subId = "sub-ssrf",
                    allowInsecureHttp = true,
                    proxyPort = proxyPort,
                )
            }
            assertFailsWith<IllegalArgumentException> {
                SubscriptionParser.fetchSubscription(
                    url = "http://169.254.169.254/latest/meta-data/",
                    subId = "sub-ssrf2",
                    allowInsecureHttp = true,
                    proxyPort = proxyPort,
                )
            }
        }
    }

    // -------------------------------------------------------------------------
    // 3. Auto-update interval parsing & overdue logic
    // -------------------------------------------------------------------------

    @Test
    fun autoUpdateIntervalClampingAndDueCalculation() {
        assertNull(SubscriptionParser.parseProfileUpdateIntervalHours(null))
        assertNull(SubscriptionParser.parseProfileUpdateIntervalHours("0"))
        assertNull(SubscriptionParser.parseProfileUpdateIntervalHours("-5"))
        assertNull(SubscriptionParser.parseProfileUpdateIntervalHours("abc"))
        assertEquals(1, SubscriptionParser.parseProfileUpdateIntervalHours("1"))
        assertEquals(6, SubscriptionParser.parseProfileUpdateIntervalHours("6"))
        assertEquals(24, SubscriptionParser.parseProfileUpdateIntervalHours("99"))

        val hourMs = 3_600_000L
        val now = 1_700_000_000_000L
        val baseSub = Subscription(
            id = "s1",
            name = "Test",
            urlHint = "example.com",
            updatedLabel = "—",
            nodeCount = 1,
            usedGb = 0f,
            totalGb = 0f,
            expireLabel = "—",
            url = "https://example.com/sub",
            lastUpdatedEpochMs = 0L,
            updateIntervalHours = 6,
        )
        assertTrue(SubscriptionParser.isSubscriptionDueForUpdate(baseSub, now))
        assertFalse(SubscriptionParser.isSubscriptionDueForUpdate(baseSub.copy(url = ""), now))
        assertFalse(SubscriptionParser.isSubscriptionDueForUpdate(baseSub.copy(isUpdating = true), now))
        assertFalse(SubscriptionParser.isSubscriptionDueForUpdate(baseSub.copy(lastUpdatedEpochMs = now - 5 * hourMs), now))
        assertTrue(SubscriptionParser.isSubscriptionDueForUpdate(baseSub.copy(lastUpdatedEpochMs = now - 6 * hourMs), now))
        assertTrue(SubscriptionParser.isSubscriptionDueForUpdate(baseSub.copy(lastUpdatedEpochMs = now - 2 * hourMs, updateIntervalHours = 1), now))
    }

    // -------------------------------------------------------------------------
    // 4. GraphicsMode Auto threshold (>8000ms & GPU hint) + legacy state.json compat
    // -------------------------------------------------------------------------

    @Test
    fun graphicsModeAutoThresholdAndGpuClassifier() {
        assertFalse(NativeWinBridge.shouldAutoSwitchToLite(compileMs = 2500L, compileFailed = false, weakGpu = false))
        assertFalse(NativeWinBridge.shouldAutoSwitchToLite(compileMs = 8000L, compileFailed = false, weakGpu = false))
        assertTrue(NativeWinBridge.shouldAutoSwitchToLite(compileMs = 8001L, compileFailed = false, weakGpu = false))
        assertTrue(NativeWinBridge.shouldAutoSwitchToLite(compileMs = 500L, compileFailed = true, weakGpu = false))
        assertTrue(NativeWinBridge.shouldAutoSwitchToLite(compileMs = 500L, compileFailed = false, weakGpu = true))

        // Weak / software GPUs flagged
        assertTrue(NativeWinBridge.isWeakGpuAdapter("Microsoft Basic Render Driver"))
        assertTrue(NativeWinBridge.isWeakGpuAdapter("llvmpipe (LLVM 15.0.0)"))
        assertTrue(NativeWinBridge.isWeakGpuAdapter("Intel(R) HD Graphics 4000"))
        assertTrue(NativeWinBridge.isWeakGpuAdapter("Intel(R) HD Graphics 4600"))
        assertTrue(NativeWinBridge.isWeakGpuAdapter("Intel HD Graphics 520"))
        assertTrue(NativeWinBridge.isWeakGpuAdapter("Intel(R) HD Graphics 500"))

        // Modern iGPUs / discrete GPUs must NOT be flagged
        assertFalse(NativeWinBridge.isWeakGpuAdapter("Intel(R) Iris(R) Xe Graphics"))
        assertFalse(NativeWinBridge.isWeakGpuAdapter("Intel(R) UHD Graphics 620"))
        assertFalse(NativeWinBridge.isWeakGpuAdapter("Intel(R) UHD Graphics 770"))
        assertFalse(NativeWinBridge.isWeakGpuAdapter("AMD Radeon(TM) Vega 3 Graphics"))
        assertFalse(NativeWinBridge.isWeakGpuAdapter("NVIDIA GeForce RTX 4060"))
        assertFalse(NativeWinBridge.isWeakGpuAdapter("Intel(R) Arc(TM) A770 Graphics"))
        assertFalse(NativeWinBridge.isWeakGpuAdapter(null))
        assertFalse(NativeWinBridge.isWeakGpuAdapter(""))
    }

    @Test
    fun legacyStateJsonWithRgbRibbonLoadsCleanly() {
        val legacyJson = """
            {
              "selectedNodeId": "n1",
              "rgbRibbonStrength": 0.72,
              "backdropPreset": "aurora",
              "backdropShape": "torus",
              "fluteStrength": 0.8
            }
        """.trimIndent()
        val parsed = SubscriptionParser.json.decodeFromString<PersistedAppData>(legacyJson)
        assertEquals("n1", parsed.selectedNodeId)
        assertEquals("aurora", parsed.backdropPreset)
        assertEquals("torus", parsed.backdropShape)
        assertEquals("Auto", parsed.graphicsMode)
        assertTrue(parsed.autoUpdateSubscriptions)
    }

    // -------------------------------------------------------------------------
    // 5. GlassRect lerp & two-phase shape transition math
    // -------------------------------------------------------------------------

    @Test
    fun glassRectLerpAndShapeTransition() {
        val a = GlassRect(10f, 20f, 100f, 50f, 12f)
        val b = GlassRect(110f, 220f, 200f, 150f, 32f)
        assertEquals(a, GlassRect.lerp(a, b, 0f))
        assertEquals(b, GlassRect.lerp(a, b, 1f))
        val mid = GlassRect.lerp(a, b, 0.5f)
        assertEquals(60f, mid.cx)
        assertEquals(120f, mid.cy)
        assertEquals(150f, mid.halfW)
        assertEquals(100f, mid.halfH)
        assertEquals(22f, mid.radius)

        val tStart = evaluateShapeTransition(0f, 3f, 0f)
        assertEquals(0f, tStart.shapeId)
        assertEquals(1f, tStart.fade)
        assertEquals(1f, tStart.scale)
        assertEquals(0f, tStart.twistRad)

        val tNadirBefore = evaluateShapeTransition(0f, 3f, 0.499f)
        assertEquals(0f, tNadirBefore.shapeId)
        assertTrue(tNadirBefore.fade < 0.01f)
        assertTrue(abs(tNadirBefore.scale - 0.93f) < 0.01f)
        assertTrue(tNadirBefore.twistRad > 0.21f)

        val tNadirAfter = evaluateShapeTransition(0f, 3f, 0.5f)
        assertEquals(3f, tNadirAfter.shapeId)
        assertEquals(0f, tNadirAfter.fade)
        assertEquals(0.93f, tNadirAfter.scale)
        assertEquals(-0.22f, tNadirAfter.twistRad)

        val tEnd = evaluateShapeTransition(0f, 3f, 1f)
        assertEquals(3f, tEnd.shapeId)
        assertEquals(1f, tEnd.fade)
        assertEquals(1f, tEnd.scale)
        assertEquals(0f, tEnd.twistRad)
    }

    // -------------------------------------------------------------------------
    // 6. Pinned Ed25519 release pubkey + ed25519: prefix handling
    // -------------------------------------------------------------------------

    @Test
    fun pinnedEd25519PubkeyAndPrefixHandling() {
        val expectedKey = "dfu9xgZXumuuJe9m1Il3knt1pLXkJIEaNkqL6OqjWRo="
        assertEquals(expectedKey, CitrusCoreEngine.PINNED_RELEASE_PUBKEY_BASE64)
        val rawPub = Base64.getDecoder().decode(CitrusCoreEngine.PINNED_RELEASE_PUBKEY_BASE64)
        assertEquals(32, rawPub.size)

        // Round-trip verify using JDK 17 Ed25519 keypair + "ed25519:" prefix stripping
        val kpg = KeyPairGenerator.getInstance("Ed25519")
        val kp = kpg.generateKeyPair()
        val msg = """{"schema":1,"version":"6.3.0","counter":40005}""".toByteArray(StandardCharsets.UTF_8)
        val signer = Signature.getInstance("Ed25519").apply {
            initSign(kp.private)
            update(msg)
        }
        val sigBytes = signer.sign()
        val rawPubFromKp = kp.public.encoded.takeLast(32).toByteArray()
        val pubB64 = Base64.getEncoder().encodeToString(rawPubFromKp)
        val prefixedSig = "ed25519:" + Base64.getEncoder().encodeToString(sigBytes)
        val cleanSig = prefixedSig.trim().removePrefix("ed25519:").trim()
        assertTrue(Ed25519Verifier.verifyBase64(msg, cleanSig, pubB64))
        assertFalse(Ed25519Verifier.verifyBase64(msg, cleanSig, CitrusCoreEngine.PINNED_RELEASE_PUBKEY_BASE64))
    }

    // -------------------------------------------------------------------------
    // 7. astat_win.dll integrity check against bundled asset-sha256.txt
    // -------------------------------------------------------------------------

    @Test
    fun nativeWinDllMatchesBundledIntegrityManifest() {
        val coreDir = WindowsSystemBridge.findCoreDir() ?: return
        val dll = coreDir.resolve("astat_win.dll")
        assertTrue(AssetIntegrity.isRegularNonReparseFile(dll), "core/astat_win.dll must exist as a regular file")
        val manifest = AssetIntegrity.loadBundledManifest()
        assertNotNull(manifest["core/astat_win.dll"], "core/astat_win.dll must be listed in asset-sha256.txt")
        AssetIntegrity.verifyFile("core/astat_win.dll", dll, manifest)
    }
}
