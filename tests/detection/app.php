<?php
// md5($x) in a comment is not a use
const CIPHER = 'aes-256-gcm';
$note = "sha1(password) is not allowed";

function seal(string $data, string $key, string $method = 'aes-128-cbc'): string
{
    return openssl_encrypt($data, $method, $key, 0, $iv); // expect: aes-128
}

$a = openssl_encrypt($data, 'aes-256-gcm', $key, 0, $iv, $tag); // expect: aes-256
$b = openssl_encrypt($data, CIPHER, $key, 0, $iv, $tag); // expect: aes-256
$c = md5($data); // expect: md5
$d = sha1($data); // expect: sha-1
$e = hash('sha256', $data); // expect: sha-256
$f = hash_hmac('sha256', $data, $key); // expect: hmac
$g = hash_pbkdf2('sha256', $password, $salt, 600000); // expect: pbkdf2
$h = password_hash($password, PASSWORD_ARGON2ID); // expect: argon2
$i = password_hash($password, PASSWORD_BCRYPT); // expect: bcrypt
$j = openssl_pkey_new(['private_key_bits' => 2048, 'private_key_type' => OPENSSL_KEYTYPE_RSA]); // expect: rsa
$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'secp256k1']); // expect: secp256k1
$l = sodium_crypto_secretbox($message, $nonce, $key); // expect: salsa20
$m = sodium_crypto_box_keypair(); // expect: x25519
$n = JWT::encode($payload, $key, 'RS256'); // expect: rsa
$o = $report->md5sum($data);
seal($data, $key, 'des-ede3-cbc'); // expect: 3des
$p = openssl_encrypt($data, 'aes-' . $bits . '-cbc', $key); // expect: aes
$q = hash('sha' . $bits, $data);
$r = new \phpseclib3\Crypt\AES('gcm'); // expect: aes
$s = new Hash('sha1'); // expect: sha-1
<?php
class Digests {
    public function md5($input) {
        return 'x' . $user . md5($input); // expect: md5
    }

    public function key($pem) {
        return \phpseclib3\Crypt\RSA::loadPrivateKey($pem); // expect: rsa
    }
}
<?php
class Encrypter {
    public function __construct($key, $cipher = 'aes-256-cbc') {
        $this->cipher = $cipher;
    }

    public function encrypt($value) {
        return openssl_encrypt($value, strtolower($this->cipher), $this->key); // expect: aes-256
    }
}
