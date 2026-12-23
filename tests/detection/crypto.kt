import javax.crypto.Cipher
import java.security.MessageDigest as Digest

const val ALGORITHM = "AES/CBC/PKCS7Padding"

class Vault {
    fun open(): Cipher = Cipher.getInstance(ALGORITHM) // expect: aes
    fun legacy(): Cipher = Cipher.getInstance("DES") // expect: des
    fun hash(data: ByteArray): ByteArray = Digest.getInstance("MD5").digest(data) // expect: md5
    fun named(name: String): Digest = Digest.getInstance(name)
    fun all() {
        named("SHA-1") // expect: sha-1
        named("SHA-512") // expect: sha-512
        println("DES")
    }
    fun keys() {
        val generator = KeyPairGenerator.getInstance("RSA") // expect: rsa
        generator.initialize(2048)
        val spec = SecretKeySpec(bytes, "AES") // expect: aes
    }

    fun label(x: ByteArray) = "id:${MessageDigest.getInstance("MD5").digest(x)}" // expect: md5
}
