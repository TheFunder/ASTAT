package app.astat.liquid.core

import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Base64

/**
 * RFC 8032 Ed25519 signature verifier for signed release manifests.
 * Uses JDK 17 native Ed25519 JCA when available and falls back to strict pure-Kotlin
 * extended Edwards coordinate verification (fail-closed on any malformed input).
 */
object Ed25519Verifier {
    // SubjectPublicKeyInfo ASN.1 DER prefix for raw 32-byte Ed25519 public key (RFC 8410)
    private val ED25519_SPKI_PREFIX = byteArrayOf(
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    )

    private val P = BigInteger.ONE.shiftLeft(255).subtract(BigInteger.valueOf(19))
    private val L = BigInteger.ONE.shiftLeft(252)
        .add(BigInteger("27742317777372353535851937790883648493"))
    private val TWO = BigInteger.valueOf(2)
    private val D = BigInteger.valueOf(-121665)
        .multiply(BigInteger.valueOf(121666).modInverse(P))
        .mod(P)
    private val D2 = D.multiply(TWO).mod(P)
    private val SQRT_M1 = TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)
    private val BASE_Y = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
    private val BASE_POINT = decodePoint(encodeCoord(BASE_Y, false))
        ?: error("Invalid Ed25519 base point")

    private data class ExtPoint(
        val x: BigInteger,
        val y: BigInteger,
        val z: BigInteger,
        val t: BigInteger,
    )

    private val IDENTITY = ExtPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)

    fun verifyBase64(message: ByteArray, signatureBase64: String, publicKeyBase64: String): Boolean {
        val sig = runCatching { Base64.getDecoder().decode(signatureBase64.trim()) }.getOrNull() ?: return false
        val pub = runCatching { Base64.getDecoder().decode(publicKeyBase64.trim()) }.getOrNull() ?: return false
        return verify(message, sig, pub)
    }

    fun verify(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val jcaResult = runCatching { verifyJca(message, signature, publicKey) }.getOrNull()
        if (jcaResult != null) return jcaResult
        return verifyPureKotlin(message, signature, publicKey)
    }

    private fun verifyJca(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
        val spki = ED25519_SPKI_PREFIX + publicKey
        val kf = KeyFactory.getInstance("Ed25519")
        val pub = kf.generatePublic(X509EncodedKeySpec(spki))
        val verifier = Signature.getInstance("Ed25519")
        verifier.initVerify(pub)
        verifier.update(message)
        return verifier.verify(signature)
    }

    internal fun verifyPureKotlin(message: ByteArray, signature: ByteArray, publicKey: ByteArray): Boolean {
        if (publicKey.size != 32 || signature.size != 64) return false
        val rBytes = signature.copyOfRange(0, 32)
        val sBytes = signature.copyOfRange(32, 64)

        val s = fromLittleEndian(sBytes)
        if (s >= L) return false // Reject non-canonical s (malleability)

        val aPoint = decodePoint(publicKey) ?: return false
        val rPoint = decodePoint(rBytes) ?: return false

        val sha512 = MessageDigest.getInstance("SHA-512")
        sha512.update(rBytes)
        sha512.update(publicKey)
        sha512.update(message)
        val k = fromLittleEndian(sha512.digest()).mod(L)

        val left = scalarMul(BASE_POINT, s)
        val right = pointAdd(rPoint, scalarMul(aPoint, k))
        return pointsEqual(left, right)
    }

    private fun decodePoint(encoded: ByteArray): ExtPoint? {
        if (encoded.size != 32) return null
        val copy = encoded.copyOf()
        val sign = ((copy[31].toInt() and 0x80) ushr 7) == 1
        copy[31] = (copy[31].toInt() and 0x7F).toByte()
        val y = fromLittleEndian(copy)
        if (y >= P) return null // Reject non-canonical y

        val y2 = y.multiply(y).mod(P)
        val u = y2.subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
        if (v.signum() == 0) return null

        // x = (u / v)^((P + 3) / 8)
        val v3 = v.multiply(v).mod(P).multiply(v).mod(P)
        val v7 = v3.multiply(v3).mod(P).multiply(v).mod(P)
        var x = u.multiply(v3).mod(P)
            .multiply(u.multiply(v7).mod(P).modPow(P.subtract(BigInteger.valueOf(5)).shiftRight(3), P))
            .mod(P)

        val vx2 = v.multiply(x).mod(P).multiply(x).mod(P)
        when {
            vx2 == u -> {}
            vx2 == u.negate().mod(P) -> x = x.multiply(SQRT_M1).mod(P)
            else -> return null
        }

        if (x.signum() == 0 && sign) return null // Reject negative zero per RFC 8032 §5.1.3
        if (x.testBit(0) != sign) {
            x = P.subtract(x)
        }
        return ExtPoint(x, y, BigInteger.ONE, x.multiply(y).mod(P))
    }

    private fun encodeCoord(y: BigInteger, xOdd: Boolean): ByteArray {
        val out = ByteArray(32)
        val le = y.toByteArray().reversedArray()
        for (i in 0 until minOf(32, le.size)) {
            out[i] = le[i]
        }
        if (xOdd) {
            out[31] = (out[31].toInt() or 0x80).toByte()
        }
        return out
    }

    private fun pointAdd(p: ExtPoint, q: ExtPoint): ExtPoint {
        val a = p.y.subtract(p.x).multiply(q.y.subtract(q.x)).mod(P)
        val b = p.y.add(p.x).multiply(q.y.add(q.x)).mod(P)
        val c = p.t.multiply(D2).multiply(q.t).mod(P)
        val d = p.z.multiply(TWO).multiply(q.z).mod(P)
        val e = b.subtract(a).mod(P)
        val f = d.subtract(c).mod(P)
        val g = d.add(c).mod(P)
        val h = b.add(a).mod(P)
        return ExtPoint(
            x = e.multiply(f).mod(P),
            y = g.multiply(h).mod(P),
            z = f.multiply(g).mod(P),
            t = e.multiply(h).mod(P),
        )
    }

    private fun scalarMul(point: ExtPoint, scalar: BigInteger): ExtPoint {
        var result = IDENTITY
        var addend = point
        var k = scalar
        while (k.signum() > 0) {
            if (k.testBit(0)) {
                result = pointAdd(result, addend)
            }
            addend = pointAdd(addend, addend)
            k = k.shiftRight(1)
        }
        return result
    }

    private fun pointsEqual(p: ExtPoint, q: ExtPoint): Boolean {
        val xEq = p.x.multiply(q.z).mod(P) == q.x.multiply(p.z).mod(P)
        val yEq = p.y.multiply(q.z).mod(P) == q.y.multiply(p.z).mod(P)
        return xEq && yEq
    }

    private fun fromLittleEndian(bytes: ByteArray): BigInteger {
        val be = ByteArray(bytes.size)
        for (i in bytes.indices) {
            be[bytes.size - 1 - i] = bytes[i]
        }
        return BigInteger(1, be)
    }
}
