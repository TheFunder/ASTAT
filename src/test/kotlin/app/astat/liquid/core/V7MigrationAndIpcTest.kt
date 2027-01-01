package app.astat.liquid.core

import app.astat.liquid.model.RuleAction
import app.astat.liquid.model.RuleKind
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.util.concurrent.TimeoutException
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

class V7MigrationAndIpcTest {

    @Test
    fun legacyMigrationCopiesDpapiStateIdempotentlyAndCleansStaleRuntime() {
        val root = Files.createTempDirectory("astat-v7-mig-")
        try {
            val legacyDir = root.resolve("ASTAT-Liquid")
            val targetDir = root.resolve("ASTAT")
            val legacyRuntime = legacyDir.resolve("runtime")
            Files.createDirectories(legacyRuntime)

            val fakeDpapiPayload = "DPAPI:AQAAANCMnd8BFdERjHoAwE/Cl+sBAAAAfake-encrypted-bytes=="
            val legacyState = legacyDir.resolve("state.json")
            Files.writeString(legacyState, fakeDpapiPayload, StandardCharsets.UTF_8)
            Files.writeString(legacyRuntime.resolve("proxy.marker"), "127.0.0.1:64048", StandardCharsets.UTF_8)
            Files.writeString(legacyRuntime.resolve("citrus.json"), """{"secret":"x"}""", StandardCharsets.UTF_8)

            // First migration copies verbatim, cleans stale runtime, creates marker, preserves backup
            val res1 = WindowsSystemBridge.migrateLegacyStateIfNeeded(
                targetDir = targetDir,
                legacyDir = legacyDir,
                onVerifyReadable = { p -> Files.readString(p, StandardCharsets.UTF_8) == fakeDpapiPayload },
            )
            assertNull(res1.error)
            assertTrue(res1.migratedState)
            assertTrue(res1.markerCreated)
            assertEquals(2, res1.cleanedLegacyRuntime)
            assertEquals("127.0.0.1:64048", res1.staleLegacyProxyServer)
            assertEquals(fakeDpapiPayload, Files.readString(targetDir.resolve("state.json"), StandardCharsets.UTF_8))
            assertTrue(Files.exists(legacyState), "Legacy backup state.json must never be deleted")
            assertTrue(Files.exists(targetDir.resolve(WindowsSystemBridge.MIGRATED_V7_MARKER)))
            assertFalse(Files.exists(legacyRuntime.resolve("proxy.marker")))
            assertFalse(Files.exists(legacyRuntime.resolve("citrus.json")))

            // Overwrite target state.json and re-run: marker guarantees idempotency (never overwrites!)
            Files.writeString(targetDir.resolve("state.json"), "NEW_V7_STATE", StandardCharsets.UTF_8)
            val res2 = WindowsSystemBridge.migrateLegacyStateIfNeeded(
                targetDir = targetDir,
                legacyDir = legacyDir,
                onVerifyReadable = { true },
            )
            assertFalse(res2.migratedState)
            assertFalse(res2.markerCreated)
            assertEquals("NEW_V7_STATE", Files.readString(targetDir.resolve("state.json"), StandardCharsets.UTF_8))
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun legacyMigrationDoesNotWriteMarkerIfVerificationFails() {
        val root = Files.createTempDirectory("astat-v7-mig-fail-")
        try {
            val legacyDir = root.resolve("ASTAT-Liquid")
            val targetDir = root.resolve("ASTAT")
            Files.createDirectories(legacyDir)
            Files.writeString(legacyDir.resolve("state.json"), "corrupt-data", StandardCharsets.UTF_8)

            val res = WindowsSystemBridge.migrateLegacyStateIfNeeded(
                targetDir = targetDir,
                legacyDir = legacyDir,
                onVerifyReadable = { false },
            )
            assertNotNull(res.error)
            assertFalse(res.migratedState)
            assertFalse(Files.exists(targetDir.resolve("state.json")))
            assertFalse(Files.exists(targetDir.resolve(WindowsSystemBridge.MIGRATED_V7_MARKER)))
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun remontyashOneTimeImportExtractsAllFieldsAndRespectsMarker() {
        val root = Files.createTempDirectory("astat-v7-rc-")
        try {
            val rcConfig = root.resolve("config.json")
            val marker = root.resolve(WindowsSystemBridge.REMONTYASH_IMPORTED_MARKER)
            Files.writeString(
                rcConfig,
                """
                {
                  "subscriptions": [
                    {
                      "id": "sub-1",
                      "name": "Main",
                      "url": "https://example.com/sub",
                      "used_bytes": 1073741824,
                      "total_bytes": 10737418240,
                      "update_interval_hours": 12
                    }
                  ],
                  "nodes": [
                    {
                      "id": "n-1",
                      "name": "🇩🇪 Frankfurt",
                      "server": "1.2.3.4",
                      "port": 443,
                      "protocol": "vless",
                      "credential": "11111111-1111-1111-1111-111111111111",
                      "sub_id": "sub-1",
                      "tls": true,
                      "sni": "example.com"
                    }
                  ],
                  "rules": [
                    {"kind": "DOMAIN-SUFFIX", "value": "example.org", "action": "DIRECT", "enabled": true},
                    {"kind": "PROCESS-NAME", "value": "steam.exe", "action": "PROXY", "enabled": true}
                  ],
                  "favorite_ids": ["n-1", "missing-id"],
                  "selected_node_id": "n-1",
                  "settings": {
                    "routing_mode": "bypass_ru",
                    "connection_mode": "tun",
                    "dns_preset": "quad9",
                    "fake_ip": false,
                    "adblock": true,
                    "kill_switch": true,
                    "allow_lan": false,
                    "auto_connect": true,
                    "autostart": true,
                    "auto_fastest": false,
                    "custom_doh_url": "https://dns.quad9.net/dns-query",
                    "tun_stack": "gvisor",
                    "fingerprint": "firefox",
                    "fragment": true,
                    "sing_mux": false,
                    "fixed_mixed_port": 18080
                  }
                }
                """.trimIndent(),
                StandardCharsets.UTF_8,
            )

            assertTrue(
                WindowsSystemBridge.shouldImportRemontyashOnce(
                    existingSubscriptionCount = 0,
                    markerFile = marker,
                    legacyConfigFile = rcConfig,
                    persistedFlag = false,
                ),
            )

            val bundle = assertNotNull(SubscriptionParser.parseRemontyashConnectConfig(rcConfig))
            assertEquals(1, bundle.subscriptions.size)
            assertEquals(12, bundle.subscriptions.first().updateIntervalHours)
            assertEquals(1, bundle.nodes.size)
            assertEquals("n-1", bundle.selectedNodeId)
            assertEquals(setOf("n-1"), bundle.favoriteIds)
            assertEquals(2, bundle.rules.size)
            assertEquals(RuleKind.DomainSuffix, bundle.rules[0].kind)
            assertEquals(RuleAction.Direct, bundle.rules[0].action)
            assertEquals(RuleKind.ProcessName, bundle.rules[1].kind)
            assertEquals(RuleAction.Proxy, bundle.rules[1].action)
            assertEquals("AllExceptRu", bundle.routingMode)
            assertEquals("VpnTun", bundle.connectionMode)
            assertEquals("Quad9", bundle.dnsPreset)
            assertEquals(false, bundle.fakeIpEnabled)
            assertEquals(true, bundle.adblockEnabled)
            assertEquals(true, bundle.killSwitchEnabled)
            assertEquals(false, bundle.allowLanEnabled)
            assertEquals(true, bundle.autoConnectOnStart)
            assertEquals(true, bundle.autoStartWindows)
            assertEquals(false, bundle.autoFastestEnabled)
            assertEquals("https://dns.quad9.net/dns-query", bundle.customDohUrl)
            assertEquals("Gvisor", bundle.tunStack)
            assertEquals("Firefox", bundle.fingerprint)
            assertEquals(true, bundle.fragmentEnabled)
            assertEquals(false, bundle.singMuxEnabled)
            assertEquals(18080, bundle.fixedMixedPort)

            // Once marked, even with 0 subscriptions (user deleted everything), NEVER re-import!
            WindowsSystemBridge.markRemontyashImportCompleted(marker)
            assertFalse(
                WindowsSystemBridge.shouldImportRemontyashOnce(
                    existingSubscriptionCount = 0,
                    markerFile = marker,
                    legacyConfigFile = rcConfig,
                    persistedFlag = false,
                ),
            )
            // Also blocked by persistedFlag even without marker file
            assertFalse(
                WindowsSystemBridge.shouldImportRemontyashOnce(
                    existingSubscriptionCount = 0,
                    markerFile = root.resolve("nonexistent.marker"),
                    legacyConfigFile = rcConfig,
                    persistedFlag = true,
                ),
            )
        } finally {
            root.toFile().deleteRecursively()
        }
    }

    @Test
    fun serviceIpcClientEnforcesStrictAllowlistAndSizeCap() {
        assertEquals(10, ServiceIpcClient.ALLOWED_METHODS.size)
        val disallowed = listOf("exec", "cmd", "shell", "system.run", "vpn.exec", "fs.read", "ks.raw", "PING")
        for (bad in disallowed) {
            assertFailsWith<IllegalArgumentException>("Must reject method: $bad") {
                ServiceIpcClient.buildRequestJson(1L, bad)
            }
        }

        // Oversized payload (> 1 MiB) rejected before hitting transport
        val huge = "x".repeat(ServiceIpcClient.MAX_MESSAGE_BYTES)
        val hugeClient = ServiceIpcClient(transport = { _, _ -> error("should not be called") })
        val hugeRes = hugeClient.startVpn(huge)
        assertTrue(hugeRes.isFailure)
        assertTrue(hugeRes.exceptionOrNull() is IllegalArgumentException)
    }

    @Test
    fun serviceIpcClientSerializesAndParsesAllTenMethodsMatchingSchema() {
        val captured = mutableListOf<JsonObject>()
        val client = ServiceIpcClient(transport = { reqLine, _ ->
            val req = Json.parseToJsonElement(reqLine).jsonObject
            captured.add(req)
            val id = (req["id"] as JsonPrimitive).longOrNull!!
            val method = (req["method"] as JsonPrimitive).contentOrNull!!
            val resultJson = when (method) {
                "ping" -> """{"pong":true,"service":"ASTATService","version":"7.0.0","protocol":1}"""
                "status" -> """{"service":"ASTATService","version":"7.0.0","vpnRunning":true,"vpnPid":4242,"vpnControllerPort":19090,"probeRunning":false,"probePid":0,"probeControllerPort":0,"zapretRunning":false,"zapretPid":0,"zapretPreset":"","ksEngaged":true,"tunAttached":true}"""
                "vpn.start" -> """{"pid":4242,"controllerPort":19090,"vkturnPid":5151,"configPath":"C:\\ProgramData\\ASTAT\\runtime\\citrus.json"}"""
                "vpn.stop" -> """{"stopped":true}"""
                "probe.start" -> """{"pid":6001,"controllerPort":19095}"""
                "probe.stop" -> """{"stopped":true}"""
                "ks.engage" -> """{"engaged":true,"tunAttached":true}"""
                "ks.disengage" -> """{"engaged":false}"""
                "zapret.start" -> """{"pid":7007,"preset":"general (ALT)"}"""
                "zapret.stop" -> """{"stopped":true}"""
                else -> error("unexpected method: $method")
            }
            """{"id":$id,"ok":true,"result":$resultJson}"""
        })

        assertEquals(true, client.ping().getOrThrow())
        val st = client.status().getOrThrow()
        assertTrue(st.vpnRunning)
        assertEquals(4242L, st.vpnPid)
        assertEquals(19090, st.vpnControllerPort)
        assertTrue(st.ksEngaged)
        assertTrue(st.tunAttached)

        val vpn = client.startVpn(
            configJson = """{"mode":"rule"}""",
            controllerPort = 19090,
            vkturn = VkTurnServiceParams(
                source = "wb",
                vkLink = "https://vk.com/call/join/secret",
                peer = "1.2.3.4:443",
                listen = "127.0.0.1:18888",
                streams = 4,
                udp = true,
                watchdogSec = 10,
            ),
        ).getOrThrow()
        assertEquals(4242L, vpn.pid)
        assertEquals(5151L, vpn.vkturnPid)

        assertTrue(client.stopVpn().getOrThrow())
        val probe = client.startProbe("""{"mixed-port":0}""", 19095).getOrThrow()
        assertEquals(6001L, probe.pid)
        assertTrue(client.stopProbe().getOrThrow())

        val ks = client.engageKillSwitch("ASTAT", allowLan = true, serverIps = listOf("1.2.3.4", "invalid-ip")).getOrThrow()
        assertTrue(ks.engaged)
        assertTrue(ks.tunAttached)
        assertTrue(client.disengageKillSwitch().getOrThrow())

        val zap = client.startZapret("general (ALT)").getOrThrow()
        assertEquals(7007L, zap.pid)
        assertEquals("general (ALT)", zap.preset)
        assertTrue(client.stopZapret().getOrThrow())

        val methodsSent = captured.map { (it["method"] as JsonPrimitive).contentOrNull }.toSet()
        assertEquals(ServiceIpcClient.ALLOWED_METHODS, methodsSent)

        // Verify ks.engage sanitized invalid IP before sending
        val ksReq = captured.first { (it["method"] as JsonPrimitive).contentOrNull == "ks.engage" }
        val ksParams = ksReq["params"]!!.jsonObject
        assertEquals(true, (ksParams["allowLan"] as JsonPrimitive).booleanOrNull)
        assertEquals("""["1.2.3.4"]""", ksParams["serverIps"].toString())
    }

    @Test
    fun serviceIpcClientHandlesErrorsIdMismatchTimeoutAndSecretRedaction() {
        val conflictClient = ServiceIpcClient(transport = { reqLine, _ ->
            val id = (Json.parseToJsonElement(reqLine).jsonObject["id"] as JsonPrimitive).longOrNull!!
            """{"id":$id,"ok":false,"error":{"code":-32001,"message":"Zapret active"}}"""
        })
        val err = conflictClient.startVpn("{}").exceptionOrNull() as ServiceIpcException
        assertEquals(ServiceIpcClient.ERR_CONFLICT, err.code)
        assertTrue(err.message.contains("Конфликт", ignoreCase = true))

        val mismatchClient = ServiceIpcClient(transport = { _, _ ->
            """{"id":999,"ok":true,"result":{}}"""
        })
        val mismatchErr = mismatchClient.ping().exceptionOrNull() as ServiceIpcException
        assertEquals(ServiceIpcClient.ERR_INVALID_REQUEST, mismatchErr.code)

        val timeoutClient = ServiceIpcClient(transport = { _, _ ->
            throw TimeoutException("pipe read timed out")
        })
        val timeoutErr = timeoutClient.ping().exceptionOrNull() as ServiceIpcException
        assertEquals(ServiceIpcClient.ERR_TIMEOUT, timeoutErr.code)

        // Redact secrets in error humanization
        val redacted = ServiceIpcClient.humanizeError(
            ServiceIpcClient.ERR_SPAWN_FAILED,
            "failed uuid=11111111-2222-3333-4444-555555555555",
        )
        assertFalse(redacted.contains("11111111-2222-3333-4444-555555555555"))
    }
}
