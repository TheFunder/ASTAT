package app.astat.liquid.core

import app.astat.liquid.model.VpnUiState
import kotlinx.serialization.json.Json
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WebRtcRegressionTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun parsesAetheriaUriAndBuildsHardenedConfig() {
        val nodes = SubscriptionParser.parsePayload(
            "aetheria://slotsecret@203.0.113.10:3478/?sni=edge.example.test&backup-ports=19303-19340#FI-WebRTC",
            "sub1",
        )
        val node = nodes.firstOrNull()
        assertNotNull(node)
        assertEquals("hysteria2", node.protocolKind)
        assertEquals("Hy2 · WebRTC", node.protocolLabel)
        assertEquals("webrtc", node.obfsKind)
        assertEquals(true, node.obfsStrict)
        assertEquals("19303-19340", node.backupPorts)
        assertEquals("smart-brutal", node.congestionController)

        val tmpDir = Files.createTempDirectory("astat-webrtc-test")
        try {
            val built = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = listOf(node)),
                selected = node,
                coreDir = tmpDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
            )
            val compact = built.jsonText.replace(" ", "")
            assertTrue(compact.contains("\"obfs\":\"webrtc\""))
            assertTrue(compact.contains("\"obfs-strict\":true"))
            assertTrue(compact.contains("\"backup-ports\":\"19303-19340\""))
            assertTrue(compact.contains("\"congestion-controller\":\"smart-brutal\""))
            assertTrue(compact.contains("\"disable-mtu-discovery\":true"))
            assertTrue(compact.contains("\"udp-mtu\":1120"))
            assertTrue(compact.contains("\"mtu\":1280"))
            assertTrue(compact.contains("\"gso\":false"))
            assertTrue(compact.contains("\"stack\":\"mixed\""))
            assertTrue(compact.contains("\"IP-CIDR6,::1/128,DIRECT,no-resolve\""))
            assertTrue(compact.contains("\"IP-CIDR6,fc00::/7,DIRECT,no-resolve\""))
            assertTrue(compact.contains("\"1.1.1.1\""))
            assertTrue(compact.contains("\"9.9.9.9\""))
            assertTrue(compact.contains("\"+.home.arpa\""))
        } finally {
            tmpDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun rawAetheriaProxyPreservesTuningKeys() {
        val raw = """
            {"type":"hysteria2","server":"203.0.113.10","port":3478,"password":"pw",
             "obfs":"webrtc","obfs-strict":true,"backup-ports":"19303-19340",
             "congestion-controller":"smart-brutal","disable-mtu-discovery":true,"udp-mtu":1100,"cwnd":32}
        """.trimIndent()
        val node = SubscriptionParser.parsePayload(
            """{"proxies":[$raw]}""",
            "sub-raw",
        ).first()
        val tmpDir = Files.createTempDirectory("astat-webrtc-raw-test")
        try {
            val built = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = listOf(node)),
                selected = node,
                coreDir = tmpDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
            )
            val compact = built.jsonText.replace(" ", "")
            assertTrue(compact.contains("\"disable-mtu-discovery\":true"))
            assertTrue(compact.contains("\"udp-mtu\":1100"))
            assertTrue(compact.contains("\"cwnd\":32"))
            assertTrue(compact.contains("\"mtu\":1280"))
            assertTrue(compact.contains("\"gso\":false"))
        } finally {
            tmpDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun preservesGeckoSalamanderVlessXhttpAndOldStateJson() {
        val raw = """
            hy2://pw1@1.2.3.4:443/?obfs=gecko&obfs-password=gpw&sni=edge.test#FI-Gecko
            hy2://pw2@1.2.3.4:443/?obfs=salamander&obfs-password=spw&sni=edge.test#FI-Sal
            vless://11111111-1111-1111-1111-111111111111@1.2.3.4:433/?type=xhttp&security=reality&pbk=pubkey123&sid=01020304&sni=www.example.test&path=%2Ftest#FI-XHTTP
        """.trimIndent()
        val nodes = SubscriptionParser.parsePayload(raw, "legacy")
        assertEquals(3, nodes.size)
        assertEquals("Hysteria 2 + Gecko", nodes[0].protocolLabel)
        assertEquals("salamander", nodes[1].obfsKind)
        assertEquals("VLESS REALITY XHTTP", nodes[2].protocolLabel)

        val tmpDir = Files.createTempDirectory("astat-legacy-test")
        try {
            val built = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = nodes),
                selected = nodes[0],
                coreDir = tmpDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
            )
            val compact = built.jsonText.replace(" ", "")
            assertTrue(compact.contains("\"obfs\":\"gecko\""))
            assertTrue(compact.contains("\"obfs\":\"salamander\""))
            assertTrue(compact.contains("\"network\":\"xhttp\""))
        } finally {
            tmpDir.toFile().deleteRecursively()
        }

        // Backwards compatibility: ASTAT 6.1.0 PersistedNode JSON lacks WebRTC fields
        val oldNodeJson = """
            {"id":"old1","code":"FI","countryCode":"FI","city":"Helsinki","country":"Finland",
             "protocolKind":"hysteria2","protocolLabel":"Hysteria 2 + Gecko","transport":"QUIC · UDP",
             "security":"Obfs: gecko","sni":"edge.test","endpoint":"1.2.3.4:443","server":"1.2.3.4",
             "port":443,"basePingMs":25,"subscriptionId":"s1","credential":"pw","obfsKind":"gecko","obfsPassword":"gp"}
        """.trimIndent()
        val oldNode = json.decodeFromString(PersistedNode.serializer(), oldNodeJson).toRuntime()
        assertEquals("gecko", oldNode.obfsKind)
        assertNull(oldNode.obfsStrict)
        assertNull(oldNode.backupPorts)
        assertNull(oldNode.congestionController)
    }

    @Test
    fun sanitizeRedactsAetheriaUri() {
        val redacted = CitrusConfigBuilder.redactSensitive("dial aetheria://myprivsecret@203.0.113.10:3478/#FI")
        assertFalse(redacted.contains("myprivsecret"))
    }
}
