package app.astat.liquid.core

import app.astat.liquid.core.ExternalConflictGuard.AdapterInfo
import app.astat.liquid.core.ExternalConflictGuard.ProcessInfo
import app.astat.liquid.core.ExternalConflictGuard.ServiceInfo
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

class ExternalConflictGuardTest {

    private val ownDirs = setOf("""C:\Program Files\Remontyash Relay""")

    @Test
    fun detectsKnownExternalVpnAndDpiProcesses() {
        val samples = listOf(
            "Happ.exe" to "Happ",
            "tun2proxy-bin.exe" to "Happ",
            "antifilter.exe" to "Happ",
            "v2rayN.exe" to "v2rayN / Xray",
            "xray.exe" to "v2rayN / Xray",
            "wxray.exe" to "v2rayN / Xray",
            "nekobox.exe" to "NekoRay / NekoBox / Throne",
            "ThroneCore.exe" to "NekoRay / NekoBox / Throne",
            "clash-verge.exe" to "Clash / Mihomo",
            "verge-mihomo.exe" to "Clash / Mihomo",
            "FlClash.exe" to "Clash / Mihomo",
            "clash-nyanpasu.exe" to "Clash / Mihomo",
            "clash-party.exe" to "Clash / Mihomo",
            "HiddifyNext.exe" to "Hiddify",
            "sing-box.exe" to "sing-box / Karing",
            "karing.exe" to "sing-box / Karing",
            "citrus.exe" to "сторонний Citrus",
            "vkturn-client.exe" to "сторонний vkturn-client",
            "AmneziaVPN.exe" to "AmneziaVPN / AmneziaWG",
            "amneziawg.exe" to "AmneziaVPN / AmneziaWG",
            "openvpn.exe" to "OpenVPN",
            "ss-local.exe" to "Shadowsocks",
            "Outline.exe" to "Outline",
            "ProtonVPN.Client.exe" to "ProtonVPN",
            "mullvad-vpn.exe" to "Mullvad VPN",
            "psiphon3.exe" to "Psiphon",
            "Proxifier.exe" to "Proxifier",
            "goodbyedpi.exe" to "GoodbyeDPI",
            "ciadpi.exe" to "ByeDPI",
            "winws.exe" to "сторонний Zapret",
            "winws2.exe" to "сторонний Zapret",
            "methminevpn-tunnel.exe" to "MethmineVPN",
            "Lumen.exe" to "Lumen",
        )
        for ((exe, expectedLabel) in samples) {
            val report = ExternalConflictGuard.evaluateConflicts(
                processes = listOf(ProcessInfo(pid = 9001L, imageName = exe, executablePath = """C:\Other\$exe""")),
                services = emptyList(),
                adapters = emptyList(),
                ownPids = setOf(100L),
                ownRootDirs = ownDirs,
            )
            assertTrue(report.hasConflict, "Expected conflict for $exe")
            assertEquals(expectedLabel, report.conflicts.first().label, "Wrong label for $exe")
            assertTrue(report.toUserMessage("VPN").contains(expectedLabel))
        }
    }

    @Test
    fun avoidsFalsePositivesOnIdleDaemonsInstallersAndOwnResources() {
        val report = ExternalConflictGuard.evaluateConflicts(
            processes = listOf(
                // Own PID & install directory (including prefix-neighbor dir safety)
                ProcessInfo(pid = 100L, imageName = "citrus.exe", executablePath = """C:\Foreign\citrus.exe"""),
                ProcessInfo(pid = 101L, imageName = "winws2.exe", executablePath = """C:\Program Files\Remontyash Relay\zapret\bin\winws2.exe"""),
                ProcessInfo(pid = 102L, imageName = "vkturn-client.exe", executablePath = """C:\Program Files\Remontyash Relay\core\vkturn-client.exe"""),
                // Idle background daemons / diagnostic helpers (not active tunnels)
                ProcessInfo(pid = 200L, imageName = "happd.exe", executablePath = """C:\Program Files\FlyFrogLLC\Happ\happd.exe"""),
                ProcessInfo(pid = 201L, imageName = "happ-diag.exe", executablePath = """C:\Program Files\FlyFrogLLC\Happ\happ-diag.exe"""),
                ProcessInfo(pid = 202L, imageName = "happ-tcping.exe", executablePath = """C:\Program Files\FlyFrogLLC\Happ\happ-tcping.exe"""),
                ProcessInfo(pid = 203L, imageName = "mullvad-daemon.exe", executablePath = """C:\Program Files\Mullvad VPN\resources\mullvad-daemon.exe"""),
                ProcessInfo(pid = 204L, imageName = "warp-svc.exe", executablePath = """C:\Program Files\Cloudflare\Cloudflare WARP\warp-svc.exe"""),
                // Installers/updaters
                ProcessInfo(pid = 205L, imageName = "Happ-Setup-1.0.exe", executablePath = """C:\Downloads\Happ-Setup-1.0.exe"""),
                ProcessInfo(pid = 206L, imageName = "clash-verge-updater.exe", executablePath = """C:\Temp\clash-verge-updater.exe"""),
                // Unrelated normal Windows apps
                ProcessInfo(pid = 300L, imageName = "chrome.exe", executablePath = """C:\Program Files\Google\Chrome\chrome.exe"""),
                ProcessInfo(pid = 301L, imageName = "Discord.exe", executablePath = """C:\Users\u\AppData\Local\Discord\Discord.exe"""),
            ),
            services = listOf(
                ServiceInfo("WinDivert", "STOPPED"),
                ServiceInfo("MethmineVPNTunnel", "STOPPED"),
                ServiceInfo("WireGuardTunnel\$wg0", "STOPPED"),
            ),
            adapters = listOf(
                AdapterInfo("ASTAT", "Meta Tunnel", isUp = true),
                AdapterInfo("Ethernet", "Realtek PCIe GbE Family Controller", isUp = true),
                AdapterInfo("VMnet8", "VMware Virtual Ethernet Adapter for VMnet8", isUp = true),
                AdapterInfo("SwarpNet", "Vendor Swarp NIC", isUp = true), // must not match \bwarp\b
                AdapterInfo("Clash-Down", "Clash Tunnel", isUp = false),
            ),
            ownPids = setOf(100L),
            ownRootDirs = ownDirs,
            ownZapretActive = false,
            warpTunnelActive = false,
        )
        assertFalse(report.hasConflict, "Unexpected false positives: ${report.conflicts}")
    }

    @Test
    fun neighborInstallDirectoryPrefixDoesNotBypassCheck() {
        val report = ExternalConflictGuard.evaluateConflicts(
            processes = listOf(
                ProcessInfo(pid = 555L, imageName = "citrus.exe", executablePath = """C:\Program Files\Remontyash Relay 2\core\citrus.exe"""),
            ),
            services = emptyList(),
            adapters = emptyList(),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
        )
        assertTrue(report.hasConflict)
    }

    @Test
    fun detectsActiveWinDivertWireGuardMethmineServicesAndRespectsOwnZapret() {
        val foreignWinDivert = ExternalConflictGuard.evaluateConflicts(
            processes = emptyList(),
            services = listOf(ServiceInfo("WinDivert", "STOP_PENDING")),
            adapters = emptyList(),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
            ownZapretActive = false,
        )
        assertTrue(foreignWinDivert.hasConflict)
        assertEquals("WinDivert", foreignWinDivert.conflicts.first().label)

        val ownZapret = ExternalConflictGuard.evaluateConflicts(
            processes = emptyList(),
            services = listOf(ServiceInfo("WinDivert", "RUNNING"), ServiceInfo("WinDivert14", "RUNNING")),
            adapters = emptyList(),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
            ownZapretActive = true,
        )
        assertFalse(ownZapret.hasConflict)

        val wgSvc = ExternalConflictGuard.evaluateConflicts(
            processes = emptyList(),
            services = listOf(ServiceInfo("WireGuardTunnel\$mywg", "START_PENDING")),
            adapters = emptyList(),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
        )
        assertTrue(wgSvc.hasConflict)
        assertEquals("WireGuard", wgSvc.conflicts.first().label)

        val methmineSvc = ExternalConflictGuard.evaluateConflicts(
            processes = emptyList(),
            services = listOf(ServiceInfo("MethmineVPNTunnel", "RUNNING")),
            adapters = emptyList(),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
        )
        assertTrue(methmineSvc.hasConflict)
        assertEquals("MethmineVPN", methmineSvc.conflicts.first().label)
    }

    @Test
    fun detectsActiveForeignTunAdaptersAndWarpConnected() {
        val adapterNames = listOf(
            "wintun", "sing-tun", "mihomo", "Clash", "Happ TUN",
            "nekobox-tun", "Hiddify Tunnel", "AmneziaWG", "WireGuard Tunnel",
            "Outline TAP", "ProtonVPN TUN", "Mullvad", "TAP-Windows Adapter V9", "Cloudflare WARP",
        )
        for (desc in adapterNames) {
            val report = ExternalConflictGuard.evaluateConflicts(
                processes = emptyList(),
                services = emptyList(),
                adapters = listOf(AdapterInfo("tun0", desc, isUp = true)),
                ownPids = emptySet(),
                ownRootDirs = ownDirs,
            )
            assertTrue(report.hasConflict, "Expected adapter conflict for: $desc")
        }

        val warp = ExternalConflictGuard.evaluateConflicts(
            processes = listOf(ProcessInfo(204L, "warp-svc.exe")),
            services = emptyList(),
            adapters = emptyList(),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
            warpTunnelActive = true,
        )
        assertTrue(warp.hasConflict)
        assertTrue(warp.toUserMessage("Zapret").contains("Cloudflare WARP"))
    }

    @Test
    fun parsesScQueryAndWarpCliOutputs() {
        val scOut = """
            SERVICE_NAME: WinDivert
                    TYPE               : 1  KERNEL_DRIVER
                    STATE              : 3  STOP_PENDING
                                            (STOPPABLE, NOT_PAUSABLE, IGNORES_SHUTDOWN)
            SERVICE_NAME: WireGuardTunnel${'$'}home
                    TYPE               : 10  WIN32_OWN_PROCESS
                    STATE              : 4  RUNNING
            SERVICE_NAME: StoppedSvc
                    TYPE               : 10  WIN32_OWN_PROCESS
                    STATE              : 1  STOPPED
        """.trimIndent()
        val parsed = ExternalConflictGuard.parseScQueryOutput(scOut)
        assertEquals(3, parsed.size)
        assertEquals("STOP_PENDING", parsed[0].state)
        assertEquals("RUNNING", parsed[1].state)
        assertEquals("STOPPED", parsed[2].state)

        assertTrue(ExternalConflictGuard.parseWarpCliConnected("Status update: Connected\nSuccess"))
        assertTrue(ExternalConflictGuard.parseWarpCliConnected("Status update: Connecting"))
        assertFalse(ExternalConflictGuard.parseWarpCliConnected("Status update: Disconnected"))
    }

    @Test
    fun parsesTasklistCsvAndMergesWithProcessHandleEntries() {
        val csv = """
            "System Idle Process","0","Services","0","8 K"
            "citrus.exe","16304","Console","1","45,120 K"
            "xray.exe","7777","Services","0","22,000 K"
            "winws2.exe","8888","Services","0","12,340 K"
            "happd.exe","6344","Services","0","9,500 K"
        """.trimIndent()
        val parsed = ExternalConflictGuard.parseTasklistCsv(csv)
        assertEquals(4, parsed.size) // pid=0 filtered out

        val merged = ExternalConflictGuard.mergeProcesses(
            handleProcesses = listOf(
                ProcessInfo(pid = 16304L, imageName = "citrus.exe", executablePath = """C:\Program Files\Remontyash Relay\core\citrus.exe"""),
            ),
            tasklistProcesses = parsed,
        )
        assertEquals(4, merged.size)
        val citrus = merged.first { it.pid == 16304L }
        assertEquals("""C:\Program Files\Remontyash Relay\core\citrus.exe""", citrus.executablePath)

        // Elevated xray.exe and winws2.exe with empty path must STILL be flagged (while own citrus.exe & idle happd.exe stay excluded)
        val report = ExternalConflictGuard.evaluateConflicts(
            processes = merged,
            services = emptyList(),
            adapters = listOf(AdapterInfo("net2", "Meta Tunnel", isUp = true)),
            ownPids = emptySet(),
            ownRootDirs = ownDirs,
        )
        assertTrue(report.hasConflict)
        val labels = report.conflicts.map { it.label }.toSet()
        assertTrue("v2rayN / Xray" in labels)
        assertTrue("сторонний Zapret" in labels)
        assertFalse("сторонний Citrus" in labels)
        assertFalse("Happ" in labels)

        // Our own elevated ASTAT adapter reported by JDK17 as name=net2 displayName="Meta Tunnel" must NOT self-block
        val selfOnly = ExternalConflictGuard.evaluateConflicts(
            processes = listOf(ProcessInfo(pid = 16304L, imageName = "citrus.exe", executablePath = "")),
            services = emptyList(),
            adapters = listOf(AdapterInfo("net2", "Meta Tunnel", isUp = true)),
            ownPids = setOf(16304L),
            ownRootDirs = ownDirs,
        )
        assertFalse(selfOnly.hasConflict, "Own elevated citrus + Meta Tunnel adapter must not self-block")
    }

    @Test
    fun readProcessOutputBoundedEnforcesCharCapAndTimeout() {
        val sysRoot = System.getenv("SystemRoot")?.takeIf { it.isNotBlank() } ?: "C:\\Windows"
        val cmdExe = "$sysRoot\\System32\\cmd.exe"
        // Overflow cap test
        val noisy = ProcessBuilder(cmdExe, "/c", "for /L %i in (1,1,500) do @echo 01234567890123456789")
            .redirectErrorStream(true)
            .start()
        assertEquals(null, ExternalConflictGuard.readProcessOutputBounded(noisy, timeoutMs = 3000L, maxChars = 128))
        assertFalse(noisy.isAlive)

        // Normal completion test
        val ok = ProcessBuilder(cmdExe, "/c", "echo hello-bounded")
            .redirectErrorStream(true)
            .start()
        val res = ExternalConflictGuard.readProcessOutputBounded(ok, timeoutMs = 3000L, maxChars = 4096)
        assertTrue(res != null && res.first == 0 && res.second.contains("hello-bounded"))
    }
}
