package app

import java.security.MessageDigest
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.SecretKeySpec

class Store(private val name: String) {
    fun cipher(): Cipher = Cipher.getInstance(Specs.TRANSFORMATION) // expect: aes

    fun local(): Cipher = Cipher.getInstance("$KIND/${MODE}/$PADDING") // expect: 3des

    fun wrapped(): Cipher = Cipher.getInstance(Specs.WRAPPED) // expect: rsa

    fun mac(): Mac = Mac.getInstance(TOP_LEVEL) // expect: hmac-sha-1

    fun derive(kdf: Kdf, secret: ByteArray) {
        val factory = SecretKeyFactory.getInstance(kdf.factory)
        val key = SecretKeySpec(secret, kdf.key)
    }

    fun hash(data: ByteArray) = MessageDigest.getInstance(name).digest(data)

    fun configured(settings: Settings) = MessageDigest.getInstance(settings.digest) // expect: sha-256

    companion object {
        private const val KIND = "DESede"
        private const val MODE = "CBC"
        private const val PADDING = "PKCS5Padding"
    }
}
