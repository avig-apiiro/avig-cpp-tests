// Crypto++ 8.x. SHA-1 is the class CryptoPP::SHA1 in <cryptopp/sha.h> (Debian/Ubuntu also ship it as
// <crypto++/sha.h>); the same header also declares SHA224/SHA256/SHA384/SHA512, so the include alone does NOT identify
// SHA-1. No Weak namespace is involved (unlike MD5). StaticAlgorithmName() is "SHA-1". The algorithm is named by the
// type, very often as a TEMPLATE ARGUMENT: HMAC<SHA1>, HKDF<SHA1>, PKCS5_PBKDF1/PBKDF2_HMAC<SHA1>, PKCS12_PBKDF<SHA1>,
// RSASS<PKCS1v15, SHA1>, RSAES<OAEP<SHA1>>, ECDSA<ECP, SHA1>. rsa.h also has SHA-1 typedefs whose names only say "SHA":
// RSAES_OAEP_SHA_Encryptor/Decryptor and RSASSA_PKCS1v15_SHA_Signer/Verifier.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_digest                   | CryptoPP::SHA1 (local object, CalculateDigest)            | CryptoFunction=digest
//   SHA-1 | sha1_hex_pipeline             | CryptoPP::SHA1 (argument of HashFilter)                   | CryptoFunction=digest
//   SHA-1 | sha1_incremental_alias        | Sha1 via `using Sha1 = CryptoPP::SHA1`                    | CryptoFunction=digest
//   SHA-1 | sha1_using_namespace          | SHA1 (after `using namespace CryptoPP`)                   | CryptoFunction=digest
//   SHA-1 | sha1_polymorphic              | std::unique_ptr<HashTransformation>(new SHA1)             | CryptoFunction=digest
//   SHA-1 | Sha1Checksum member           | CryptoPP::SHA1 data member                                | CryptoFunction=digest
//   SHA-1 | hmac_sha1                     | CryptoPP::HMAC<CryptoPP::SHA1>                            | CryptoFunction=mac
//   SHA-1 | hmac_sha1_pipeline            | HMAC<SHA1> (argument of HashFilter)                       | CryptoFunction=mac
//   SHA-1 | hkdf_sha1                     | CryptoPP::HKDF<CryptoPP::SHA1>                            | CryptoFunction unset (KDF)
//   SHA-1 | pbkdf1_sha1                   | CryptoPP::PKCS5_PBKDF1<CryptoPP::SHA1>                    | CryptoFunction unset (KDF)
//   SHA-1 | pbkdf2_hmac_sha1              | CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA1>               | CryptoFunction unset (KDF)
//   SHA-1 | pkcs12_pbkdf_sha1             | CryptoPP::PKCS12_PBKDF<CryptoPP::SHA1>                    | CryptoFunction unset (KDF)
//   SHA-1 | rsa_pkcs1v15_sha1_signer      | CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA1>::Signer | CryptoFunction=digest
//   SHA-1 | rsa_oaep_sha1_encryptor       | CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA1>>::Encryptor | CryptoFunction=digest
//   SHA-1 | ecdsa_sha1_signer             | CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA1>::Signer    | CryptoFunction=digest
//   SHA-1 | rsa_oaep_sha_typedef          | CryptoPP::RSAES_OAEP_SHA_Encryptor (typedef of RSAES<OAEP<SHA1>>) | CryptoFunction=digest (stretch)
//   SHA-1 | rsa_pkcs1v15_sha_typedef      | CryptoPP::RSASSA_PKCS1v15_SHA_Signer (class over RSASS<PKCS1v15,SHA1>) | CryptoFunction=digest (stretch)
// Expected NOT detected:
//   CryptoPP::HexEncoder / StringSource / StringSink | encoding/pipeline plumbing
//   CryptoPP::HashTransformation                     | abstract base
//   SHA1::DIGESTSIZE                                 | constant (appears alongside a real use)
//   CryptoPP::RSA / CryptoPP::ECDSA / CryptoPP::OAEP / CryptoPP::PKCS1v15 | RSA/ECDSA/padding names; their own labels

#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/hmac.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>

#include <memory>
#include <string>

using Sha1 = CryptoPP::SHA1;

std::string sha1_digest(const std::string &data)
{
    CryptoPP::SHA1 hash;
    std::string digest(CryptoPP::SHA1::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string sha1_hex_pipeline(const std::string &data)
{
    CryptoPP::SHA1 hash;
    std::string hex;
    CryptoPP::StringSource source(data, true,
                                  new CryptoPP::HashFilter(hash, new CryptoPP::HexEncoder(new CryptoPP::StringSink(hex))));
    return hex;
}

std::string sha1_incremental_alias(const std::string &a, const std::string &b)
{
    Sha1 hash;
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(a.data()), a.size());
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(b.data()), b.size());
    std::string digest(Sha1::DIGESTSIZE, '\0');
    hash.Final(reinterpret_cast<CryptoPP::byte *>(&digest[0]));
    return digest;
}

namespace legacy_style {
using namespace CryptoPP;

std::string sha1_using_namespace(const std::string &data)
{
    SHA1 hash;
    std::string digest(SHA1::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<byte *>(&digest[0]), reinterpret_cast<const byte *>(data.data()),
                         data.size());
    return digest;
}
} // namespace legacy_style

std::unique_ptr<CryptoPP::HashTransformation> sha1_polymorphic()
{
    return std::unique_ptr<CryptoPP::HashTransformation>(new CryptoPP::SHA1);
}

class Sha1Checksum {
public:
    void add(const std::string &chunk)
    {
        hash_.Update(reinterpret_cast<const CryptoPP::byte *>(chunk.data()), chunk.size());
    }

private:
    CryptoPP::SHA1 hash_;
};

std::string hmac_sha1(const std::string &key, const std::string &message)
{
    CryptoPP::HMAC<CryptoPP::SHA1> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&tag[0]),
                        reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size());
    return tag;
}

std::string hmac_sha1_pipeline(const std::string &key, const std::string &message)
{
    using namespace CryptoPP;
    HMAC<SHA1> mac(reinterpret_cast<const byte *>(key.data()), key.size());
    std::string hex;
    StringSource source(message, true, new HashFilter(mac, new HexEncoder(new StringSink(hex))));
    return hex;
}

std::string hkdf_sha1(const std::string &secret, const std::string &salt, const std::string &info)
{
    CryptoPP::HKDF<CryptoPP::SHA1> hkdf;
    std::string out(32, '\0');
    hkdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&out[0]), out.size(),
                   reinterpret_cast<const CryptoPP::byte *>(secret.data()), secret.size(),
                   reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(),
                   reinterpret_cast<const CryptoPP::byte *>(info.data()), info.size());
    return out;
}

std::string pbkdf1_sha1(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS5_PBKDF1<CryptoPP::SHA1> kdf;
    std::string out(20, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&out[0]), out.size(), 0,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 1000, 0);
    return out;
}

std::string pbkdf2_hmac_sha1(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA1> kdf;
    std::string out(32, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&out[0]), out.size(), 0,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 10000, 0);
    return out;
}

std::string pkcs12_pbkdf_sha1(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS12_PBKDF<CryptoPP::SHA1> kdf;
    std::string out(24, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&out[0]), out.size(), 1,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 2048, 0);
    return out;
}

std::string rsa_pkcs1v15_sha1_signer(const CryptoPP::RSA::PrivateKey &key, const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA1>::Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}

std::string rsa_oaep_sha1_encryptor(const CryptoPP::RSA::PublicKey &key, const std::string &plain)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA1>>::Encryptor encryptor(key);
    std::string cipher;
    CryptoPP::StringSource source(plain, true,
                                  new CryptoPP::PK_EncryptorFilter(rng, encryptor, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string ecdsa_sha1_signer(const CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA1>::PrivateKey &key,
                              const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA1>::Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}

std::string rsa_oaep_sha_typedef(const CryptoPP::RSA::PublicKey &key, const std::string &plain)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSAES_OAEP_SHA_Encryptor encryptor(key);
    std::string cipher;
    CryptoPP::StringSource source(plain, true,
                                  new CryptoPP::PK_EncryptorFilter(rng, encryptor, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string rsa_pkcs1v15_sha_typedef(const CryptoPP::RSA::PrivateKey &key, const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSASSA_PKCS1v15_SHA_Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}
