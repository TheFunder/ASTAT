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

class VkTurnRegressionTest {
    private val json = Json { ignoreUnknownKeys = true }

    @Test
    fun parsesWbAndVkTurnUrisAndBuildsLocalLoopbackConfig() {
        val wbUri = "vkturn://dummyPrivKey==@203.0.113.10:56000/?source=wb&streams=4&transport=tcp&mtu=1280&watchdog=5&inner=wg&wg_pub=dummyPubKey==&wg_ip=10.66.66.2/32#FI-WB"
        val wb = SubscriptionParser.parseSingleUri(wbUri, "sub1")
        assertNotNull(wb)
        assertEquals("vkturn", wb.protocolKind)
        assertEquals("WB · TURN", wb.protocolLabel)
        assertEquals("wb", wb.turnSource)
        assertEquals(4, wb.turnStreams)
        assertEquals("tcp", wb.turnTransport)
        assertEquals(1280, wb.turnMtu)
        assertEquals(5, wb.turnWatchdogSec)

        val vkUri = "turn://dummyPrivKey==@203.0.113.10:56000/?source=vk&link=https%3A%2F%2Fvk.com%2Fcall%2Fjoin%2FsecretCallToken&streams=2&transport=udp&wg_pub=dummyPubKey==#FI-VK"
        val vk = SubscriptionParser.parseSingleUri(vkUri, "sub1")
        assertNotNull(vk)
        assertEquals("VK · TURN", vk.protocolLabel)
        assertEquals("vk", vk.turnSource)
        assertEquals(2, vk.turnStreams)
        assertEquals("udp", vk.turnTransport)

        val tmpDir = Files.createTempDirectory("astat-vkturn-test")
        try {
            val built = CitrusConfigBuilder.build(
                state = VpnUiState(nodes = listOf(wb, vk)),
                selected = wb,
                coreDir = tmpDir,
                mixedPort = 17890,
                controllerPort = 19090,
                controllerSecret = "test-secret",
                vkTurnLocalPort = 19123,
            )
            val compact = built.jsonText.replace(Regex("\\s+"), "")
            assertTrue(compact.contains("\"type\":\"wireguard\""))
            assertTrue(compact.contains("\"server\":\"127.0.0.1\""))
            assertTrue(compact.contains("\"port\":19123"))
            assertTrue(compact.contains("\"mtu\":1280"))
            assertTrue(compact.contains("\"dns\":[\"1.1.1.1\",\"8.8.8.8\"]"))
        } finally {
            tmpDir.toFile().deleteRecursively()
        }
    }

    @Test
    fun persistedNodeBackwardCompatibilityAndRedaction() {
        val oldNodeJson = """
            {"id":"old1","code":"FI","countryCode":"FI","city":"Helsinki","country":"Finland",
             "protocolKind":"hysteria2","protocolLabel":"Hysteria 2 + Gecko","transport":"QUIC · UDP",
             "security":"Obfs: gecko","sni":"edge.test","endpoint":"1.2.3.4:443","server":"1.2.3.4",
             "port":443,"basePingMs":25,"subscriptionId":"s1","credential":"pw","obfsKind":"gecko","obfsPassword":"gp"}
        """.trimIndent()
        val old = json.decodeFromString(PersistedNode.serializer(), oldNodeJson).toRuntime()
        assertNull(old.turnSource)
        assertNull(old.turnLink)
        assertNull(old.turnMtu)

        val redactedUri = CitrusConfigBuilder.redactSensitive("dial vkturn://mysecretkey@203.0.113.10:56000/?source=vk&link=https://vk.com/call/join/SECRET#FI")
        assertFalse(redactedUri.contains("mysecretkey"))
        assertFalse(redactedUri.contains("SECRET"))

        val redactedKv = CitrusConfigBuilder.redactSensitive("error link=https://vk.com/call/join/MYCALL wg_pub=PUBSECRET")
        assertFalse(redactedKv.contains("MYCALL"))
        assertFalse(redactedKv.contains("PUBSECRET"))

        val redactedBroker = CitrusConfigBuilder.redactSensitive("cfg broker=https://www.remontyash.top/SECRET_PATH_XYZ/v1/room&broker_key=BROKER_TOK_123")
        assertFalse(redactedBroker.contains("SECRET_PATH_XYZ"))
        assertFalse(redactedBroker.contains("BROKER_TOK_123"))
    }

    @Test
    fun parsesBrokerParamsAndRejectsInsecureOrIncompleteBroker() {
        val wbBrokerUri = "vkturn://dummyPrivKey==@203.0.113.10:56000/?source=wb&broker=https%3A%2F%2Fbroker.example.test%2Fabc123%2Fv1%2Froom&broker_key=bk_secret_1&streams=4&wg_pub=dummyPubKey==#FI-WB-Broker"
        val wb = SubscriptionParser.parseSingleUri(wbBrokerUri, "sub1")
        assertNotNull(wb)
        assertEquals("https://broker.example.test/abc123/v1/room", wb.turnBrokerUrl)
        assertEquals("bk_secret_1", wb.turnBrokerKey)

        val vkBrokerUri = "vkturn://dummyPrivKey==@203.0.113.10:56000/?source=vk&broker=https%3A%2F%2Fbroker.example.test%2Fabc123%2Fv1%2Froom&broker-key=bk_secret_2#FI-VK-Broker"
        val vk = SubscriptionParser.parseSingleUri(vkBrokerUri, "sub1")
        assertNotNull(vk)
        assertEquals("vk", vk.turnSource)
        assertEquals("bk_secret_2", vk.turnBrokerKey)

        val insecure = SubscriptionParser.parseSingleUri("vkturn://k@203.0.113.10:56000/?source=wb&broker=http%3A%2F%2Fbroker.example.test%2Fv1%2Froom&broker_key=bk#Bad", "sub1")
        assertNull(insecure)

        val noKey = SubscriptionParser.parseSingleUri("vkturn://k@203.0.113.10:56000/?source=wb&broker=https%3A%2F%2Fbroker.example.test%2Fv1%2Froom#NoKey", "sub1")
        assertNull(noKey)

        val oldTurnJson = """
            {"id":"t1","code":"FI","countryCode":"FI","city":"FI","country":"Finland",
             "protocolKind":"vkturn","protocolLabel":"WB · TURN","transport":"TURN · TCP · DTLS",
             "security":"proxy_v2 · WG","sni":"—","endpoint":"203.0.113.10:56000","server":"203.0.113.10",
             "port":56000,"basePingMs":0,"subscriptionId":"s1","credential":"pw","turnSource":"wb","turnMtu":1280}
        """.trimIndent()
        val old = json.decodeFromString(PersistedNode.serializer(), oldTurnJson).toRuntime()
        assertNull(old.turnBrokerUrl)
        assertNull(old.turnBrokerKey)
    }

    @Test
    fun readLineCappedBoundsOversizedStderrLinesAndPreservesFollowingLines() {
        val huge = "A".repeat(100_000) + "\nsecond-line\r\nthird"
        val reader = java.io.StringReader(huge)
        val first = VkTurnBridgeManager.readLineCapped(reader, 4096)
        assertNotNull(first)
        assertEquals(4096, first.length)
        assertEquals("second-line", VkTurnBridgeManager.readLineCapped(reader, 4096))
        assertEquals("third", VkTurnBridgeManager.readLineCapped(reader, 4096))
        assertNull(VkTurnBridgeManager.readLineCapped(reader, 4096))
    }
}
