// Crypto++ 8.x. SHA-384 is the class CryptoPP::SHA384 in <cryptopp/sha.h> (Debian/Ubuntu also ship it as
// <crypto++/sha.h>); sha.h also declares SHA1, SHA224, SHA256 and SHA512, so the include alone does not identify
// the algorithm. SHA384 is its own class (not derived from SHA512; it only reuses SHA512::Transform). The algorithm
// is named by the type, very often as a TEMPLATE ARGUMENT: HMAC<SHA384>, HKDF<SHA384>, PKCS5_PBKDF2_HMAC<SHA384>,
// PKCS12_PBKDF<SHA384>, HMAC_DRBG<SHA384>, and the signature schemes ECDSA<ECP, SHA384> / RSASS<PSS, SHA384>.
// After `using namespace CryptoPP;` (very common) it is written bare as `SHA384`.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_digest                | CryptoPP::SHA384 (local object, CalculateDigest)      | CryptoFunction=digest
//   SHA-384 | sha384_hex_pipeline          | CryptoPP::SHA384 (argument of HashFilter)             | CryptoFunction=digest
//   SHA-384 | sha384_incremental_alias     | Sha384 via `using Sha384 = CryptoPP::SHA384`          | CryptoFunction=digest
//   SHA-384 | sha384_temporary             | CryptoPP::SHA384() temporary                          | CryptoFunction=digest
//   SHA-384 | sha384_polymorphic           | std::unique_ptr<HashTransformation>(new SHA384)       | CryptoFunction=digest
//   SHA-384 | Sha384Checksum member        | CryptoPP::SHA384 data member                          | CryptoFunction=digest
//   SHA-384 | hmac_sha384                  | CryptoPP::HMAC<CryptoPP::SHA384>                      | CryptoFunction=mac
//   SHA-384 | hmac_sha384_pipeline         | HMAC<SHA384> (argument of HashFilter)                 | CryptoFunction=mac
//   SHA-384 | hkdf_sha384                  | CryptoPP::HKDF<CryptoPP::SHA384>                      | CryptoFunction unset (KDF)
//   SHA-384 | pbkdf2_hmac_sha384           | CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA384>         | CryptoFunction unset (KDF)
//   SHA-384 | pkcs12_pbkdf_sha384          | CryptoPP::PKCS12_PBKDF<CryptoPP::SHA384>              | CryptoFunction unset (KDF)
//   SHA-384 | hmac_drbg_sha384             | CryptoPP::HMAC_DRBG<CryptoPP::SHA384, 32, 111>        | CryptoFunction unset (DRBG; stretch)
//   SHA-384 | ecdsa_p384_sha384_sign       | CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>      | CryptoFunction=digest (EC label comes from ECDSA)
//   SHA-384 | rsa_pss_sha384_sign          | CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA384>      | CryptoFunction=digest (RSA label comes from RSASS)
// Expected NOT detected:
//   CryptoPP::HexEncoder / StringSource / StringSink | encoding/pipeline plumbing
//   CryptoPP::HashTransformation                     | abstract base
//   CryptoPP::SHA384::DIGESTSIZE                     | constant (appears alongside a real use)
//   CryptoPP::ASN1::secp384r1()                      | the P-384 curve (EC label), not SHA-384

#include <cryptopp/drbg.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/hmac.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pssr.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>

#include <memory>
#include <string>

using Sha384 = CryptoPP::SHA384;

std::string sha384_digest(const std::string &data)
{
    CryptoPP::SHA384 hash;
    std::string digest(CryptoPP::SHA384::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string sha384_hex_pipeline(const std::string &data)
{
    CryptoPP::SHA384 hash;
    std::string hex;
    CryptoPP::StringSource source(data, true,
                                  new CryptoPP::HashFilter(hash, new CryptoPP::HexEncoder(new CryptoPP::StringSink(hex))));
    return hex;
}

std::string sha384_incremental_alias(const std::string &a, const std::string &b)
{
    Sha384 hash;
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(a.data()), a.size());
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(b.data()), b.size());
    std::string digest(Sha384::DIGESTSIZE, '\0');
    hash.Final(reinterpret_cast<CryptoPP::byte *>(&digest[0]));
    return digest;
}

bool sha384_temporary(const CryptoPP::byte *expected, const std::string &data)
{
    return CryptoPP::SHA384().VerifyDigest(expected, reinterpret_cast<const CryptoPP::byte *>(data.data()),
                                           data.size());
}

std::unique_ptr<CryptoPP::HashTransformation> sha384_polymorphic()
{
    return std::unique_ptr<CryptoPP::HashTransformation>(new CryptoPP::SHA384);
}

class Sha384Checksum {
public:
    void add(const std::string &chunk)
    {
        hash_.Update(reinterpret_cast<const CryptoPP::byte *>(chunk.data()), chunk.size());
    }

private:
    CryptoPP::SHA384 hash_;
};

std::string hmac_sha384(const std::string &key, const std::string &message)
{
    CryptoPP::HMAC<CryptoPP::SHA384> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&tag[0]),
                        reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size());
    return tag;
}

std::string hmac_sha384_pipeline(const std::string &key, const std::string &message)
{
    using namespace CryptoPP;
    HMAC<SHA384> mac(reinterpret_cast<const byte *>(key.data()), key.size());
    std::string tag;
    StringSource source(message, true, new HashFilter(mac, new StringSink(tag)));
    return tag;
}

std::string hkdf_sha384(const std::string &secret, const std::string &salt, const std::string &info)
{
    CryptoPP::HKDF<CryptoPP::SHA384> kdf;
    std::string key(48, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(),
                  reinterpret_cast<const CryptoPP::byte *>(secret.data()), secret.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(),
                  reinterpret_cast<const CryptoPP::byte *>(info.data()), info.size());
    return key;
}

std::string pbkdf2_hmac_sha384(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA384> kdf;
    std::string key(32, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 0,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 210000);
    return key;
}

std::string pkcs12_pbkdf_sha384(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS12_PBKDF<CryptoPP::SHA384> kdf;
    std::string key(32, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 1,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 2048, 0.0);
    return key;
}

std::string hmac_drbg_sha384(const std::string &entropy, const std::string &nonce)
{
    CryptoPP::HMAC_DRBG<CryptoPP::SHA384, 256 / 8, 888 / 8> drbg(
        reinterpret_cast<const CryptoPP::byte *>(entropy.data()), entropy.size(),
        reinterpret_cast<const CryptoPP::byte *>(nonce.data()), nonce.size());
    std::string out(32, '\0');
    drbg.GenerateBlock(reinterpret_cast<CryptoPP::byte *>(&out[0]), out.size());
    return out;
}

std::string ecdsa_p384_sha384_sign(const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::PrivateKey key;
    key.Initialize(rng, CryptoPP::ASN1::secp384r1());
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA384>::Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}

std::string rsa_pss_sha384_sign(const CryptoPP::RSA::PrivateKey &key, const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA384>::Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}
