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
    }
}
