package app.astat.liquid.core

import java.nio.charset.StandardCharsets
import java.nio.file.Paths
import java.util.Base64
import java.util.concurrent.TimeUnit

/**
 * Protects persisted `state.json` credentials at rest using Windows DPAPI
 * (`System.Security.Cryptography.ProtectedData`, CurrentUser scope).
 * Uses `Add-Type -AssemblyName System.Security` (loads existing GAC assembly,
 * zero C# compilation / zero temp files) and passes data exclusively via stdin.
 */
object WindowsDpapiStorage {
    private const val HEADER_PREFIX = "ASTAT-DPAPI-V1:"
    private const val TIMEOUT_SEC = 6L

    fun isEncrypted(raw: String): Boolean = raw.startsWith(HEADER_PREFIX)

    fun protectUtf8(plaintext: String): String? {
        if (!isWindows()) return null
        val b64In = Base64.getEncoder().encodeToString(plaintext.toByteArray(StandardCharsets.UTF_8))
        val script = """
            Add-Type -AssemblyName System.Security;
            ${'$'}raw = [Console]::In.ReadToEnd().Trim();
            if ([string]::IsNullOrEmpty(${'$'}raw)) { exit 2 };
            ${'$'}bytes = [Convert]::FromBase64String(${'$'}raw);
            ${'$'}enc = [System.Security.Cryptography.ProtectedData]::Protect(${'$'}bytes, ${'$'}null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);
            [Console]::Out.Write([Convert]::ToBase64String(${'$'}enc))
        """.trimIndent()
        val b64Out = runPowerShellWithStdin(script, b64In) ?: return null
        if (b64Out.isBlank()) return null
        return HEADER_PREFIX + b64Out
    }

    fun unprotectUtf8(stored: String): String? {
        if (!isEncrypted(stored)) return stored
        if (!isWindows()) return null
        val b64In = stored.removePrefix(HEADER_PREFIX).trim()
        if (b64In.isEmpty()) return null
        val script = """
            Add-Type -AssemblyName System.Security;
            ${'$'}raw = [Console]::In.ReadToEnd().Trim();
            if ([string]::IsNullOrEmpty(${'$'}raw)) { exit 2 };
            ${'$'}enc = [Convert]::FromBase64String(${'$'}raw);
            ${'$'}dec = [System.Security.Cryptography.ProtectedData]::Unprotect(${'$'}enc, ${'$'}null, [System.Security.Cryptography.DataProtectionScope]::CurrentUser);
            [Console]::Out.Write([Convert]::ToBase64String(${'$'}dec))
        """.trimIndent()
        val b64Out = runPowerShellWithStdin(script, b64In) ?: return null
        return runCatching {
            Base64.getDecoder().decode(b64Out.trim()).toString(StandardCharsets.UTF_8)
        }.getOrNull()
    }

    private fun isWindows(): Boolean =
        System.getProperty("os.name").orEmpty().contains("win", ignoreCase = true)

    private fun powershellExe(): String {
        val sysRoot = System.getenv("SystemRoot")?.takeIf { it.isNotBlank() } ?: "C:\\Windows"
        return Paths.get(sysRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe").toString()
    }

    private fun runPowerShellWithStdin(script: String, stdinData: String): String? = runCatching {
        val proc = ProcessBuilder(
            powershellExe(),
            "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
            "-Command", script,
        )
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()
        try {
            proc.outputStream.use { os ->
                os.write(stdinData.toByteArray(StandardCharsets.US_ASCII))
                os.flush()
            }
            val output = proc.inputStream.bufferedReader(StandardCharsets.US_ASCII).use { it.readText().trim() }
            val ok = proc.waitFor(TIMEOUT_SEC, TimeUnit.SECONDS)
            if (!ok) {
                proc.destroyForcibly()
                return@runCatching null
            }
            if (proc.exitValue() != 0 || output.isEmpty()) null else output
        } catch (t: Throwable) {
            runCatching { proc.destroyForcibly() }
            throw t
        }
    }.getOrNull()
}
