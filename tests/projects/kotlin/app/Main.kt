package app

fun main() {
    Store("SHA-1").hash(ByteArray(1)) // expect: sha-1
    Store(name = "MD5").hash(ByteArray(1)) // expect: md5
    val settings = Settings(rounds = 3, digest = "SHA-512") // expect: sha-512
    println("SHA-1")
}
