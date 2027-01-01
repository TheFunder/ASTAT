package app.astat.liquid.core

import app.astat.liquid.model.ConnectionMode
import java.nio.file.Paths
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class WindowsKillSwitchTest {
    @Test
    fun shouldEngageOnlyForVpnTunWithoutZapret() {
        assertTrue(WindowsKillSwitch.shouldEngageForMode(true, ConnectionMode.VpnTun, false))
        assertFalse(WindowsKillSwitch.shouldEngageForMode(false, ConnectionMode.VpnTun, false))
        assertFalse(WindowsKillSwitch.shouldEngageForMode(true, ConnectionMode.VpnTun, true))
        assertFalse(WindowsKillSwitch.shouldEngageForMode(true, ConnectionMode.SystemProxy, false))
        assertFalse(WindowsKillSwitch.shouldEngageForMode(true, ConnectionMode.Local, false))
        assertFalse(WindowsKillSwitch.shouldEngageForMode(true, ConnectionMode.SystemProxy, true))
        assertFalse(WindowsKillSwitch.shouldEngageForMode(true, ConnectionMode.Local, true))
    }

    @Test
    fun validateAndNormalizeAcceptsValidIpv4AndIpv6() {
        assertEquals("1.1.1.1", WindowsKillSwitch.validateAndNormalizeIp(" 1.1.1.1 "))
        assertEquals("198.51.100.42", WindowsKillSwitch.validateAndNormalizeIp("198.51.100.42"))
        assertEquals("2001:db8::1", WindowsKillSwitch.validateAndNormalizeIp("2001:0DB8:0000:0000:0000:0000:0000:0001"))
        assertEquals("2001:db8::1", WindowsKillSwitch.validateAndNormalizeIp("[2001:DB8::1]"))
        assertEquals("::1", WindowsKillSwitch.validateAndNormalizeIp("::1"))
        assertEquals("::ffff:c000:280", WindowsKillSwitch.validateAndNormalizeIp("::ffff:192.0.2.128"))
        assertEquals("fe80::1", WindowsKillSwitch.validateAndNormalizeIp("FE80::1"))
    }

    @Test
    fun validateAndNormalizeRejectsGarbageAndUnsafeLiterals() {
        val badInputs = listOf(
            null,
            "",
            "   ",
            "example.com",
            "1.2.3.4:443",
            "1.2.3.0/24",
            "010.0.0.1",
            "999.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "0.0.0.0",
            "255.255.255.255",
            "::",
            "0:0:0:0:0:0:0:0",
            "2001:db8:::1",
            "2001:db8::1/64",
            "[2001:db8::1]:443",
            "[1.2.3.4]",
            "fe80::1%eth0",
            "1.2.3.4;netsh",
            "1.2.3.4\n",
            "zzzz::1",
            "2001:db8::1::2",
            "1:2:3:4:5:6:7",
            "1:2:3:4:5:6:7:8:9",
            "192.0.2.1::",
        )
        for (input in badInputs) {
            assertNull(WindowsKillSwitch.validateAndNormalizeIp(input), "Expected rejection for: $input")
        }
    }

    @Test
    fun normalizeServerIpsDeduplicatesAndCaps() {
        val raw = listOf(
            "1.1.1.1",
            "invalid.host",
            " 1.1.1.1 ",
            "[2001:0DB8::1]",
            "2001:db8::1",
            "0.0.0.0",
            "::",
            "198.51.100.7",
        )
        assertEquals(
            listOf("1.1.1.1", "2001:db8::1", "198.51.100.7"),
            WindowsKillSwitch.normalizeServerIps(raw),
        )

        val many = (1..100).map { "198.51.100.$it" }
        assertEquals(WindowsKillSwitch.MAX_SERVER_IPS, WindowsKillSwitch.normalizeServerIps(many).size)
    }

    @Test
    fun gracefulBehaviorWhenLibraryAbsentOrNotLoaded() {
        // Under unit test JVM without core/astat_ks.dll in the manifest yet, calls must fail closed gracefully.
        val missingDir = Paths.get("nonexistent-astat-core-dir-test")
        assertFalse(WindowsKillSwitch.ensureLoaded(missingDir))
        assertFalse(WindowsKillSwitch.recoverStaleIfDisconnected(vpnConnected = true))

        if (!WindowsKillSwitch.isAvailable()) {
            assertFalse(WindowsKillSwitch.isEngaged())
            assertTrue(WindowsKillSwitch.engage(missingDir.resolve("citrus.exe")).isFailure)
            assertTrue(WindowsKillSwitch.disengage().isFailure)
            assertFalse(WindowsKillSwitch.recoverStaleIfDisconnected(vpnConnected = false))
        }
    }
}
