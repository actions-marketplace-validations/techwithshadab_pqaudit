using System.Security.Cryptography;
using Hash = System.Security.Cryptography.MD5;

public class Dotnet
{
    // MD5.Create() in a comment is not a use.
    private const string Name = "SHA1";
    private const string Help = "Use SHA256.Create()";

    public void Ciphers(byte[] key)
    {
        using var aes = Aes.Create(); // expect: aes
        using var gcm = new AesGcm(key, 16); // expect: aes
        var des = TripleDES.Create(); // expect: 3des
        var old = new DESCryptoServiceProvider(); // expect: des
        var chacha = new ChaCha20Poly1305(key); // expect: chacha20-poly1305
    }

    public void Digests(byte[] data)
    {
        using var md5 = MD5.Create(); // expect: md5
        var alias = Hash.HashData(data); // expect: md5
        var sha1 = SHA1.HashData(data); // expect: sha-1
        byte[] sha256 = SHA256.HashData(data); // expect: sha-256
        var hmac = new HMACSHA256(key); // expect: hmac
        var weak = new HMACSHA1(key); // expect: hmac-sha-1
        var named = HashAlgorithm.Create(Name); // expect: sha-1
        var kdf = new Rfc2898DeriveBytes(password, salt, 600000, HashAlgorithmName.SHA256); // expect: pbkdf2
        var hkdf = HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32); // expect: hkdf
        Report.SHA256(data);
    }

    public void Keys()
    {
        using RSA rsa = RSA.Create(2048); // expect: rsa
        var csp = new RSACryptoServiceProvider(1024); // expect: rsa
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256); // expect: ecdsa
        using var ecdh = ECDiffieHellman.Create(); // expect: ecdh
        using var kem = MLKem.GenerateKey(MLKemAlgorithm.MLKem768); // expect: ml-kem-768
        using var dsa = MLDsa.GenerateKey(MLDsaAlgorithm.MLDsa65); // expect: ml-dsa-65
        var token = new SigningCredentials(key, SecurityAlgorithms.RsaSha256); // expect: rsa
        var protocols = SslProtocols.Tls11; // expect: sha-1
        var fine = SslProtocols.Tls13;
    }
}

class Patterns
{
    public static string Name(SigningCredentials credentials) => credentials.Algorithm switch
    {
        SecurityAlgorithms.EcdsaSha256 or SecurityAlgorithms.EcdsaSha384 => "ecdsa",
        SecurityAlgorithms.RsaSha256 or
        SecurityAlgorithms.RsaSha512 => "rsa",
        SecurityAlgorithms.HmacSha256 when credentials.Key is not null => "hmac",
        _ => "other",
    };

    public static HashAlgorithmName Prf(int value) => value switch
    {
        0 => HashAlgorithmName.SHA1, // expect: sha-1
        1 => HashAlgorithmName.SHA256,
        _ => throw new ArgumentException(),
    };

    public static SigningCredentials Choose(SecurityKey key)
    {
        if (key.IsSupportedAlgorithm(SecurityAlgorithms.MlDsa44))
        {
            return new SigningCredentials(key, SecurityAlgorithms.MlDsa44); // expect: ml-dsa-44
        }
        return new SigningCredentials(key, SecurityAlgorithms.RsaSha256); // expect: rsa
    }

    public static byte[] Fingerprint(X509Certificate2 certificate)
    {
        certificate.GetCertHash(HashAlgorithmName.SHA256); // expect: sha-256
        return certificate.GetCertHash(); // expect: sha-1
    }
}

class Derived
{
    void Run(string password, byte[] salt, Key key, byte[] data)
    {
        KeyDerivation.Pbkdf2(password, salt, KeyDerivationPrf.HMACSHA512, 100000, 32); // expect: pbkdf2
        MacAlgorithm.HmacSha256.Mac(key, data); // expect: hmac
        KeyAgreementAlgorithm.X25519.Agree(key, peer); // expect: x25519
    }
}
