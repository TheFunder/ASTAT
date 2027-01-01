package app.astat.liquid

import app.astat.liquid.core.CitrusConfigBuilder
import app.astat.liquid.core.CitrusCoreEngine
import app.astat.liquid.core.SubscriptionParser
import app.astat.liquid.model.ServerNode
import app.astat.liquid.model.VpnUiState
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class TrueProbeTest {
    @Test
    fun parseDelayResponseReadsRichFields() {
        val parsed = CitrusCoreEngine.parseDelayResponseJson(
            """{"delay":74,"cached":false,"jitterMs":6,"url":"https://www.gstatic.com/generate_204","raced":true}""",
        )
        assertNotNull(parsed)
        assertEquals(74, parsed.delayMs)
        assertEquals(6, parsed.jitterMs)
        assertFalse(parsed.cached)
        assertEquals("https://www.gstatic.com/generate_204", parsed.url)
        assertTrue(parsed.raced)

        assertNull(CitrusCoreEngine.parseDelayResponseJson("""{"delay":0}"""))
        assertNull(CitrusCoreEngine.parseDelayResponseJson("""{"message":"timeout"}"""))
    }

    @Test
    fun buildProbeConfigIsPassiveAndIncludesUdpOnlyNodes() {
        val hy2 = ServerNode(
            id = "hy2-1",
            country = "Germany",
            countryCode = "DE",
            code = "DE-1",
            city = "Frankfurt Hy2",
            protocolLabel = "Hysteria 2",
            transport = "QUIC",
            security = "TLS",
            sni = "fra.example.com",
            basePingMs = 0,
            loadPercent = 0,
            endpoint = "fra.example.com:443",
            subscriptionId = "sub-1",
            protocolKind = "hysteria2",
            server = "fra.example.com",
            port = 443,
            credential = "secret-pass",
        )
        val turn = ServerNode(
            id = "turn-1",
            country = "Russia",
            countryCode = "RU",
            code = "RU-1",
            city = "VK Turn",
            protocolLabel = "VK Turn",
            transport = "TURN",
            security = "TLS",
            sni = "turn.example.com",
            basePingMs = 0,
            loadPercent = 0,
            endpoint = "turn.example.com:3478",
            subscriptionId = "sub-1",
            protocolKind = "vkturn",
            server = "turn.example.com",
            port = 3478,
        )
        val state = VpnUiState(
            nodes = listOf(hy2, turn),
            selectedNodeId = hy2.id,
        )
        val built = CitrusConfigBuilder.buildProbeConfig(
            state = state,
            controllerPort = 54321,
            controllerSecret = "deadbeef01234567",
        )

        assertTrue("hy2-1" in built.idToProxyName)
        assertFalse("turn-1" in built.idToProxyName)

        val root = SubscriptionParser.json.parseToJsonElement(built.jsonText).jsonObject
        assertEquals("127.0.0.1:54321", root["external-controller"]?.jsonPrimitive?.content)
        assertNull(root["mixed-port"])
        assertEquals(false, root["tun"]?.jsonObject?.get("enable")?.jsonPrimitive?.booleanOrNull)
        assertEquals(false, root["dns"]?.jsonObject?.get("enable")?.jsonPrimitive?.booleanOrNull)
        assertEquals(1, root["proxies"]?.jsonArray?.size)
        assertEquals(0, root["proxy-groups"]?.jsonArray?.size)
        assertEquals(false, root["profile"]?.jsonObject?.get("store-fake-ip")?.jsonPrimitive?.booleanOrNull)
    }
}
