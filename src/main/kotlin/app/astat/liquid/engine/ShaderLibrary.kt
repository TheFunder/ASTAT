package app.astat.liquid.engine

import org.jetbrains.skia.RuntimeEffect
import java.io.Closeable
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Loads and compiles SkSL RuntimeEffects once at startup.
 * Fails loudly with exact Skia compiler diagnostics rather than falling back to fake CSS-style blur.
 */
class ShaderLibrary private constructor(
    val backdropEffect: RuntimeEffect,
    val liquidGlassEffect: RuntimeEffect,
) : Closeable {
    private val closed = AtomicBoolean(false)

    override fun close() {
        if (!closed.compareAndSet(false, true)) return
        runCatching { backdropEffect.close() }
        runCatching { liquidGlassEffect.close() }
    }

    companion object {
        fun load(): ShaderLibrary {
            val backdropSrc = readResourceText("/shaders/backdrop.sksl")
            val glassSrc = readResourceText("/shaders/liquid_glass.sksl")

            val backdrop = compileOrThrow("backdrop.sksl", backdropSrc)
            val glass = compileOrThrow("liquid_glass.sksl", glassSrc)
            println("[ASTAT Liquid] SkSL shaders compiled OK: backdrop.sksl (${backdropSrc.length} chars), liquid_glass.sksl (${glassSrc.length} chars)")
            return ShaderLibrary(backdrop, glass)
        }

        private fun readResourceText(path: String): String {
            val stream = ShaderLibrary::class.java.getResourceAsStream(path)
                ?: error("Missing shader resource: $path")
            return stream.bufferedReader(Charsets.UTF_8).use { it.readText() }
        }

        private fun compileOrThrow(name: String, source: String): RuntimeEffect =
            try {
                RuntimeEffect.makeForShader(source)
            } catch (t: Throwable) {
                throw IllegalStateException("Failed to compile SkSL shader '$name': ${t.message}", t)
            }
    }
}
