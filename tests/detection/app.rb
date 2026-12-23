require "openssl"
require "digest"

# Digest::MD5 in a comment is not a use
ALGORITHM = "aes-256-gcm"
NOTE = "Digest::SHA1 is not allowed"

def seal(data, name)
  cipher = OpenSSL::Cipher.new(name)
  cipher.encrypt
end

cipher = OpenSSL::Cipher.new("aes-128-cbc") # expect: aes-128
constant = OpenSSL::Cipher.new(ALGORITHM) # expect: aes-256
seal(data, "des-ede3-cbc") # expect: 3des
Digest::MD5.hexdigest(data) # expect: md5
Digest::SHA256.hexdigest(data) # expect: sha-256
OpenSSL::Digest.new("SHA1") # expect: sha-1
OpenSSL::HMAC.hexdigest("SHA256", key, data) # expect: hmac
key = OpenSSL::PKey::RSA.new(2048) # expect: rsa
curve = OpenSSL::PKey::EC.generate("prime256v1") # expect: ecdsa
BCrypt::Password.create(password) # expect: bcrypt
JWT.encode(payload, key, "RS256") # expect: rsa
OpenSSL::PKCS5.pbkdf2_hmac(password, salt, 600_000, 32, "SHA256") # expect: pbkdf2
puts "MD5"
Report::Digest.build(data)
OpenSSL::Digest.new(name.sub("RS", "SHA"))
OpenSSL::Digest.new("SHA#{bits}")
OpenSSL::Cipher.new("aes-#{bits}-gcm") # expect: aes
OpenSSL::Cipher.new(ENV.fetch("CIPHER", "aes-256-cbc")) # expect: aes-256

def templates(blob, digest_class, secret, password)
  "variants/#{Digest::SHA256.hexdigest(blob.key)}" # expect: sha-256
  return :old if digest_class == Digest::MD5
  case digest_class
  when Digest::SHA1 then :older
  end
  ActiveSupport::MessageEncryptor.new(secret, cipher: "aes-256-cbc") # expect: aes-256
  Argon2::Password.create(password) # expect: argon2
end

require "digest/sha1" unless defined?(Digest::SHA1)

def signatures(secret, payload, size)
  OpenSSL::HMAC.hexdigest(OpenSSL::Digest.new("sha256"), secret, payload) # expect: hmac
  OpenSSL::PKey::RSA.new size # expect: rsa
end

def nacl_keys
  RbNaCl::SigningKey.generate # expect: ed25519
end

def cache_keys(settings)
  "v3:#{settings.kind || "all"}:#{Digest::SHA1.hexdigest(settings.join(":"))}" # expect: sha-1
end
