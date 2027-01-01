package app.astat.liquid.core

import com.google.zxing.BarcodeFormat
import com.google.zxing.BinaryBitmap
import com.google.zxing.DecodeHintType
import com.google.zxing.EncodeHintType
import com.google.zxing.LuminanceSource
import com.google.zxing.MultiFormatReader
import com.google.zxing.common.HybridBinarizer
import com.google.zxing.qrcode.QRCodeWriter
import com.google.zxing.qrcode.decoder.ErrorCorrectionLevel
import java.awt.Color
import java.awt.image.BufferedImage
import java.nio.file.Files
import java.nio.file.Path
import javax.imageio.ImageIO

/**
 * Offline QR encode/decode helper backed strictly by `com.google.zxing:core:3.5.3`
 * (zero `javase` dependency, zero network access).
 */
object QrHelper {
    private const val MAX_IMAGE_BYTES = 16L * 1024L * 1024L
    private const val MAX_IMAGE_DIM = 4096

    fun renderQr(content: String, sizePx: Int = 360): BufferedImage {
        require(content.isNotEmpty() && content.length <= 2953) {
            "Содержимое QR слишком велико или пусто"
        }
        val sz = sizePx.coerceIn(128, 1024)
        val hints = mapOf(
            EncodeHintType.ERROR_CORRECTION to ErrorCorrectionLevel.M,
            EncodeHintType.MARGIN to 2,
            EncodeHintType.CHARACTER_SET to "UTF-8",
        )
        val matrix = QRCodeWriter().encode(content, BarcodeFormat.QR_CODE, sz, sz, hints)
        val img = BufferedImage(matrix.width, matrix.height, BufferedImage.TYPE_INT_RGB)
        val white = Color(246, 249, 254).rgb
        val dark = Color(8, 12, 20).rgb
        for (y in 0 until matrix.height) {
            for (x in 0 until matrix.width) {
                img.setRGB(x, y, if (matrix.get(x, y)) dark else white)
            }
        }
        return img
    }

    fun decodeQrFromImage(image: BufferedImage): String? {
        if (image.width <= 0 || image.height <= 0 || image.width > MAX_IMAGE_DIM || image.height > MAX_IMAGE_DIM) {
            return null
        }
        val source = BufferedImageLuminanceSource(image)
        val bitmap = BinaryBitmap(HybridBinarizer(source))
        val hints = mapOf(
            DecodeHintType.TRY_HARDER to true,
            DecodeHintType.CHARACTER_SET to "UTF-8",
            DecodeHintType.POSSIBLE_FORMATS to listOf(BarcodeFormat.QR_CODE),
        )
        return runCatching {
            MultiFormatReader().decode(bitmap, hints).text?.trim()?.takeIf { it.isNotEmpty() }
        }.getOrNull()
    }

    fun decodeQrFromFile(path: Path): Result<String> = runCatching {
        require(AssetIntegrity.isRegularNonReparseFile(path)) {
            "Выбранный файл недоступен или является ссылкой"
        }
        val size = Files.size(path)
        require(size in 1L..MAX_IMAGE_BYTES) {
            "Размер изображения превышает лимит 16 МБ"
        }
        val img = Files.newInputStream(path).use { ImageIO.read(it) }
            ?: error("Не удалось прочитать изображение QR")
        require(img.width in 1..MAX_IMAGE_DIM && img.height in 1..MAX_IMAGE_DIM) {
            "Разрешение изображения превышает лимит ${MAX_IMAGE_DIM}px"
        }
        decodeQrFromImage(img) ?: error("QR-код на изображении не найден")
    }

    fun saveQrPng(content: String, dest: Path, sizePx: Int = 512): Result<Unit> = runCatching {
        val img = renderQr(content, sizePx)
        val parent = dest.toAbsolutePath().parent
        if (parent != null && !Files.exists(parent)) {
            Files.createDirectories(parent)
        }
        ImageIO.write(img, "png", dest.toFile())
    }

    private class BufferedImageLuminanceSource(private val image: BufferedImage) : LuminanceSource(image.width, image.height) {
        private val luminances: ByteArray

        init {
            val w = image.width
            val h = image.height
            luminances = ByteArray(w * h)
            val argb = IntArray(w * h)
            image.getRGB(0, 0, w, h, argb, 0, w)
            for (i in argb.indices) {
                val px = argb[i]
                val a = (px ushr 24) and 0xFF
                if (a == 0) {
                    luminances[i] = 0xFF.toByte()
                } else {
                    val r = (px ushr 16) and 0xFF
                    val g = (px ushr 8) and 0xFF
                    val b = px and 0xFF
                    // Blend alpha over white background so transparent PNG QR codes decode cleanly
                    val rr = (r * a + 255 * (255 - a)) / 255
                    val gg = (g * a + 255 * (255 - a)) / 255
                    val bb = (b * a + 255 * (255 - a)) / 255
                    val lum = (306 * rr + 601 * gg + 117 * bb) ushr 10
                    luminances[i] = lum.toByte()
                }
            }
        }

        override fun getRow(y: Int, row: ByteArray?): ByteArray {
            val out = if (row == null || row.size < width) ByteArray(width) else row
            System.arraycopy(luminances, y * width, out, 0, width)
            return out
        }

        override fun getMatrix(): ByteArray = luminances
    }
}
