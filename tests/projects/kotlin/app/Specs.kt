package app

import android.security.keystore.KeyProperties

object Specs {
    const val ALGORITHM = "AES"
    const val TRANSFORMATION = "$ALGORITHM/GCM/NoPadding"
    const val WRAPPED =
        KeyProperties.KEY_ALGORITHM_RSA + "/" +
            KeyProperties.BLOCK_MODE_ECB + "/" +
            KeyProperties.ENCRYPTION_PADDING_RSA_OAEP
}

const val TOP_LEVEL = "HmacSHA1"

enum class Kdf(val factory: String, val key: String, val rounds: Int) {
    OLD("PBKDF2WithHmacSHA1", "AES", 1000), // expect: pbkdf2, aes
    NEW("PBKDF2WithHmacSHA256", "AES", 600000), // expect: pbkdf2, aes
}

data class Settings(val digest: String = "SHA-256", val rounds: Int = 1)
