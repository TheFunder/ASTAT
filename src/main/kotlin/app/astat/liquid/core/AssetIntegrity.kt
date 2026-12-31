package app.astat.liquid.core

import java.io.InputStream
import java.nio.charset.StandardCharsets
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.security.MessageDigest
import java.util.Locale

/**
 * Verifies bundled native binaries, scripts, and Lua files against the classpath
 * SHA-256 manifest (`/integrity/asset-sha256.txt`) before elevated execution.
 * Fails closed if the manifest is missing, malformed, or any asset hash differs.
 */
object AssetIntegrity {
    const val MANIFEST_RESOURCE = "/integrity/asset-sha256.txt"
    private val hex64Regex = Regex("^[0-9a-f]{64}$")
    private val lineSplitRegex = Regex("^([0-9a-fA-F]{64})\\s+\\*?(.+)$")

    @Volatile
    private var cachedManifest: Map<String, String>? = null

    fun parseManifest(input: InputStream): Map<String, String> {
        val text = input.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
        return parseManifestText(text)
    }

    fun parseManifestText(text: String): Map<String, String> {
        val out = linkedMapOf<String, String>()
        for (rawLine in text.lineSequence()) {
            val line = rawLine.trim()
            if (line.isEmpty() || line.startsWith("#")) continue
            val m = lineSplitRegex.matchEntire(line)
                ?: throw SecurityException("Malformed asset integrity manifest line")
            val hash = m.groupValues[1].lowercase(Locale.ROOT)
            val rel = normalizeRelativePath(m.groupValues[2].trim())
            if (!hex64Regex.matches(hash)) {
                throw SecurityException("Invalid SHA-256 digest in integrity manifest for $rel")
            }
            if (out.putIfAbsent(rel, hash) != null) {
                throw SecurityException("Duplicate asset entry in integrity manifest: $rel")
            }
        }
        return out
    }

    fun loadBundledManifest(): Map<String, String> {
        cachedManifest?.let { return it }
        synchronized(this) {
            cachedManifest?.let { return it }
            val stream = AssetIntegrity::class.java.getResourceAsStream(MANIFEST_RESOURCE)
                ?: throw SecurityException("Missing bundled integrity manifest: $MANIFEST_RESOURCE")
            val parsed = stream.use(::parseManifest)
            if (parsed.isEmpty()) {
                throw SecurityException("Bundled integrity manifest is empty: $MANIFEST_RESOURCE")
            }
            cachedManifest = parsed
            return parsed
        }
    }

    fun normalizeRelativePath(raw: String): String {
        val s = raw.replace('\\', '/').trim()
        if (s.isEmpty() || s.startsWith("/") || s.contains(':') || s.contains('\u0000')) {
            throw SecurityException("Invalid relative asset path: $raw")
        }
        val segments = s.split('/')
        if (segments.any { it.isEmpty() || it == "." || it == ".." }) {
            throw SecurityException("Unsafe asset path segment: $raw")
        }
        return segments.joinToString("/")
    }

    fun verifyFile(
        relativePath: String,
        actualFile: Path,
        manifest: Map<String, String> = loadBundledManifest(),
    ) {
        val rel = normalizeRelativePath(relativePath)
        val expectedHex = manifest.entries.firstOrNull { it.key.equals(rel, ignoreCase = true) }?.value
            ?: throw SecurityException("Asset not listed in integrity manifest: $rel")
        if (!isRegularNonReparseFile(actualFile)) {
            throw SecurityException("Asset missing or is a symlink/reparse point: $rel")
        }
        val actualHex = sha256Hex(actualFile)
        val expectedBytes = expectedHex.toByteArray(StandardCharsets.US_ASCII)
        val actualBytes = actualHex.toByteArray(StandardCharsets.US_ASCII)
        if (!MessageDigest.isEqual(expectedBytes, actualBytes)) {
            throw SecurityException("Asset SHA-256 mismatch for $rel")
        }
    }

    /**
     * Verifies all files under [directory] matching [extension] (case-insensitive) exist in
     * [manifest] under [relativePrefix] and match their SHA-256 digests. Prevents unverified
     * drop-in `.lua` or `.bat` files inside elevated runtime directories.
     */
    fun verifyDirectoryFiles(
        directory: Path,
        relativePrefix: String,
        extension: String,
        manifest: Map<String, String> = loadBundledManifest(),
    ) {
        val normPrefix = normalizeRelativePath(relativePrefix)
        if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS) || Files.isSymbolicLink(directory)) {
            throw SecurityException("Directory missing or is a symlink/reparse point: $normPrefix")
        }
        val realRoot = directory.toRealPath(LinkOption.NOFOLLOW_LINKS)
        // Files.walk without FileVisitOption.FOLLOW_LINKS never traverses symlinked directories.
        Files.walk(directory).use { stream ->
            val entries = stream.toList()
            for (entry in entries) {
                if (entry == directory) continue
                val attrs = runCatching {
                    Files.readAttributes(entry, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                }.getOrElse {
                    throw SecurityException("Cannot inspect asset entry under $normPrefix: ${entry.fileName}")
                }
                if (attrs.isSymbolicLink || attrs.isOther) {
                    throw SecurityException("Symlink or reparse point rejected under $normPrefix: ${entry.fileName}")
                }
                if (attrs.isDirectory) continue
                val relUnderDir = directory.relativize(entry).toString().replace('\\', '/')
                if (extension.isNotEmpty() && !relUnderDir.endsWith(extension, ignoreCase = true)) continue
                val realEntry = runCatching { entry.toRealPath(LinkOption.NOFOLLOW_LINKS) }.getOrElse {
                    throw SecurityException("Cannot resolve asset entry under $normPrefix: $relUnderDir")
                }
                if (!realEntry.startsWith(realRoot)) {
                    throw SecurityException("Asset entry escapes directory $normPrefix: $relUnderDir")
                }
                verifyFile("$normPrefix/$relUnderDir", entry, manifest)
            }
        }
    }

    fun isRegularNonReparseFile(path: Path): Boolean = runCatching {
        if (Files.isSymbolicLink(path)) return@runCatching false
        val attrs = Files.readAttributes(path, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
        attrs.isRegularFile && !attrs.isSymbolicLink && !attrs.isOther
    }.getOrDefault(false)

    fun sha256Hex(path: Path): String {
        val md = MessageDigest.getInstance("SHA-256")
        Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { input ->
            val buf = ByteArray(16 * 1024)
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                md.update(buf, 0, n)
            }
        }
        return md.digest().joinToString("") { "%02x".format(it) }
    }
}
