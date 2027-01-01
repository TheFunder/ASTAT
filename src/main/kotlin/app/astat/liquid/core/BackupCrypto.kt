package app.astat.liquid.core

import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.SecretKeySpec

/**
 * Cross-platform encrypted backup container (`ASTATBAK1`), byte-compatible with ASTAT Android.
 *
 * Wire layout (big-endian):
 * - Bytes 0..8   : ASCII magic `"ASTATBAK1"` (9 bytes)
 * - Byte  9      : format version `0x01` (1 byte)
 * - Bytes 10..13 : PBKDF2-HMAC-SHA256 iterations `u32` (default 600_000)
 * - Bytes 14..29 : random salt (16 bytes)
 * - Bytes 30..41 : random AES-256-GCM nonce (12 bytes)
 * - Bytes 42..   : AES-256-GCM ciphertext + 16-byte tag (AAD = 42-byte header)
 */
object BackupCrypto {
    val MAGIC: ByteArray = "ASTATBAK1".toByteArray(StandardCharsets.US_ASCII)
    const val FORMAT_VERSION: Byte = 0x01
    const val DEFAULT_ITERATIONS: Int = 600_000
    const val MIN_ITERATIONS: Int = 100_000
    const val MAX_ITERATIONS: Int = 1_000_000
    const val SALT_LEN: Int = 16
    const val NONCE_LEN: Int = 12
    const val TAG_BITS: Int = 128
    const val HEADER_LEN: Int = 9 + 1 + 4 + SALT_LEN + NONCE_LEN // 42
    const val MAX_BACKUP_BYTES: Int = 10 * 1024 * 1024
    const val MIN_PASSPHRASE_LENGTH: Int = 10

    private val random = SecureRandom()

    fun encrypt(
        plaintext: ByteArray,
        passphrase: String,
        iterations: Int = DEFAULT_ITERATIONS,
    ): ByteArray {
        require(passphrase.length >= MIN_PASSPHRASE_LENGTH) {
            "Пароль резервной копии должен содержать не менее $MIN_PASSPHRASE_LENGTH символов"
        }
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) {
            "Недопустимое число итераций KDF"
        }
        require(plaintext.size <= MAX_BACKUP_BYTES - HEADER_LEN - 16) {
            "Резервная копия превышает допустимый размер"
        }

        val salt = ByteArray(SALT_LEN).also(random::nextBytes)
        val nonce = ByteArray(NONCE_LEN).also(random::nextBytes)
        val header = ByteBuffer.allocate(HEADER_LEN).apply {
            put(MAGIC)
            put(FORMAT_VERSION)
            putInt(iterations)
            put(salt)
            put(nonce)
        }.array()

        val keyBytes = deriveKey(passphrase, salt, iterations)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(header)
            val ct = cipher.doFinal(plaintext)
            ByteArray(header.size + ct.size).also { out ->
                System.arraycopy(header, 0, out, 0, header.size)
                System.arraycopy(ct, 0, out, header.size, ct.size)
            }
        } finally {
            keyBytes.fill(0)
        }
    }

    fun decrypt(container: ByteArray, passphrase: String): ByteArray {
        require(passphrase.isNotEmpty()) {
            "Введите пароль для расшифровки резервной копии"
        }
        require(container.size in (HEADER_LEN + 16)..MAX_BACKUP_BYTES) {
            "Повреждённый или слишком большой файл резервной копии"
        }
        val buf = ByteBuffer.wrap(container)
        val magic = ByteArray(MAGIC.size)
        buf.get(magic)
        require(magic.contentEquals(MAGIC)) {
            "Неверный формат файла резервной копии (ожидался ASTATBAK1)"
        }
        val version = buf.get()
        require(version == FORMAT_VERSION) {
            "Неподдерживаемая версия формата резервной копии"
        }
        val iterations = buf.getInt()
        require(iterations in MIN_ITERATIONS..MAX_ITERATIONS) {
            "Недопустимые параметры шифрования резервной копии"
        }
        val salt = ByteArray(SALT_LEN)
        buf.get(salt)
        val nonce = ByteArray(NONCE_LEN)
        buf.get(nonce)
        val header = container.copyOfRange(0, HEADER_LEN)
        val ciphertext = container.copyOfRange(HEADER_LEN, container.size)

        val keyBytes = deriveKey(passphrase, salt, iterations)
        return try {
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(keyBytes, "AES"), GCMParameterSpec(TAG_BITS, nonce))
            cipher.updateAAD(header)
            cipher.doFinal(ciphertext)
        } catch (_: AEADBadTagException) {
            throw IllegalArgumentException("Неверный пароль или файл резервной копии повреждён")
        } finally {
            keyBytes.fill(0)
        }
    }

    private fun deriveKey(passphrase: String, salt: ByteArray, iterations: Int): ByteArray {
        val chars = passphrase.toCharArray()
        return try {
            val spec = PBEKeySpec(chars, salt, iterations, 256)
            try {
                SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
            } finally {
                spec.clearPassword()
            }
        } finally {
            chars.fill('\u0000')
        }
    }
}
