package app.astat.liquid.core

import java.io.InputStreamReader
import java.nio.charset.StandardCharsets
import java.nio.file.Paths
import java.util.Base64
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/**
 * Protects persisted `state.json` credentials at rest using Windows DPAPI
 * (`System.Security.Cryptography.ProtectedData`, CurrentUser scope).
 * Uses `Add-Type -AssemblyName System.Security` (loads existing GAC assembly,
 * zero C# compilation / zero temp files) and passes data exclusively via stdin.
 * Reads stdout on a parallel bounded daemon thread to prevent OS pipe deadlocks on large payloads.
 */
object WindowsDpapiStorage {
    private const val HEADER_PREFIX = "ASTAT-DPAPI-V1:"
    private const val TIMEOUT_SEC = 15L
    private const val MAX_OUTPUT_CHARS = 32 * 1024 * 1024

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

    private fun runPowerShellWithStdin(
        script: String,
        stdinData: String,
        maxOutputChars: Int = MAX_OUTPUT_CHARS,
    ): String? = runCatching {
        val proc = ProcessBuilder(
            powershellExe(),
            "-NoLogo", "-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden",
            "-Command", script,
        )
            .redirectError(ProcessBuilder.Redirect.DISCARD)
            .start()

        val overflowed = AtomicBoolean(false)
        val outBuf = StringBuilder(minOf(4096, maxOutputChars))
        val readerErr = AtomicReference<Throwable?>(null)

        val stdoutThread = Thread({
            try {
                InputStreamReader(proc.inputStream, StandardCharsets.US_ASCII).use { reader ->
                    val chunk = CharArray(8192)
                    while (true) {
                        val n = reader.read(chunk)
                        if (n < 0) break
                        if (outBuf.length + n > maxOutputChars) {
                            overflowed.set(true)
                            runCatching { proc.destroyForcibly() }
                            break
                        }
                        outBuf.append(chunk, 0, n)
                    }
                }
            } catch (t: Throwable) {
                readerErr.set(t)
            }
        }, "astat-dpapi-stdout").apply {
            isDaemon = true
            start()
        }

        try {
            proc.outputStream.use { os ->
                val bytes = stdinData.toByteArray(StandardCharsets.US_ASCII)
                var offset = 0
                while (offset < bytes.size) {
                    if (overflowed.get() || !proc.isAlive) break
                    val len = minOf(16 * 1024, bytes.size - offset)
                    os.write(bytes, offset, len)
                    offset += len
                }
                os.flush()
            }
            val finished = proc.waitFor(TIMEOUT_SEC, TimeUnit.SECONDS)
            if (!finished) {
                proc.destroyForcibly()
                proc.waitFor(800, TimeUnit.MILLISECONDS)
                stdoutThread.join(1000)
                return@runCatching null
            }
            stdoutThread.join(3000)
            if (stdoutThread.isAlive || overflowed.get() || readerErr.get() != null) {
                return@runCatching null
            }
            val output = outBuf.toString().trim()
            if (proc.exitValue() != 0 || output.isEmpty()) null else output
        } catch (t: Throwable) {
            runCatching { proc.destroyForcibly() }
            runCatching { proc.waitFor(800, TimeUnit.MILLISECONDS) }
            runCatching { stdoutThread.join(1000) }
            throw t
        }
    }.getOrNull()
}
