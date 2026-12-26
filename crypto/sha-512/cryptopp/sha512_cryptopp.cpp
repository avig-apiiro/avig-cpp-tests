// Crypto++ 8.x. SHA-512 is the class CryptoPP::SHA512 in <cryptopp/sha.h> (Debian/Ubuntu also ship it as
// <crypto++/sha.h>); sha.h also declares SHA1, SHA224, SHA256 and SHA384, so the include alone does not identify
// the algorithm. StaticAlgorithmName() is "SHA-512"; Crypto++ has no SHA-512/224 or SHA-512/256 class. The algorithm
// is named by the type, very often as a TEMPLATE ARGUMENT: HMAC<SHA512>, HKDF<SHA512>, PKCS5_PBKDF2_HMAC<SHA512>,
// PKCS12_PBKDF<SHA512>, Hash_DRBG<SHA512>, the signature/encryption schemes ECDSA<ECP, SHA512>,
// RSASS<PKCS1v15, SHA512>, RSAES<OAEP<SHA512>>, and the MQV typedefs ECHMQV512 / ECFHMQV512 (eccrypto.h).
// After `using namespace CryptoPP;` (very common) it is written bare as `SHA512`.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_digest                | CryptoPP::SHA512 (local object, CalculateDigest)      | CryptoFunction=digest
//   SHA-512 | sha512_hex_pipeline          | SHA512 after using namespace (argument of HashFilter) | CryptoFunction=digest
//   SHA-512 | sha512_incremental_alias     | Sha512 via `using Sha512 = CryptoPP::SHA512`          | CryptoFunction=digest
//   SHA-512 | sha512_temporary             | CryptoPP::SHA512() temporary                          | CryptoFunction=digest
//   SHA-512 | sha512_polymorphic           | std::make_unique<CryptoPP::SHA512>() as HashTransformation | CryptoFunction=digest
//   SHA-512 | Sha512Checksum member        | CryptoPP::SHA512 data member                          | CryptoFunction=digest
//   SHA-512 | hash_with<CryptoPP::SHA512>  | template argument of a user function template         | CryptoFunction=digest
//   SHA-512 | hmac_sha512                  | CryptoPP::HMAC<CryptoPP::SHA512>                      | CryptoFunction=mac
//   SHA-512 | hmac_sha512_verify           | HMAC<SHA512> (argument of HashVerificationFilter)     | CryptoFunction=mac
//   SHA-512 | hkdf_sha512                  | CryptoPP::HKDF<CryptoPP::SHA512>                      | CryptoFunction unset (KDF)
//   SHA-512 | pbkdf2_hmac_sha512           | CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA512>         | CryptoFunction unset (KDF)
//   SHA-512 | pkcs12_pbkdf_sha512          | CryptoPP::PKCS12_PBKDF<CryptoPP::SHA512>              | CryptoFunction unset (KDF)
//   SHA-512 | hash_drbg_sha512             | CryptoPP::Hash_DRBG<CryptoPP::SHA512, 32, 111>        | CryptoFunction unset (DRBG; stretch)
//   SHA-512 | ecdsa_p521_sha512_sign       | CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA512>      | CryptoFunction=digest (EC label comes from ECDSA)
//   SHA-512 | rsa_pkcs1_sha512_sign        | CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA512> | CryptoFunction=digest (RSA label comes from RSASS)
//   SHA-512 | rsa_oaep_sha512_encryptor    | CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA512>>     | CryptoFunction=digest (RSA label comes from RSAES)
// Expected NOT detected:
//   CryptoPP::HexEncoder / StringSource / StringSink | encoding/pipeline plumbing
//   CryptoPP::HashTransformation                     | abstract base
//   CryptoPP::SHA512::DIGESTSIZE                     | constant (appears alongside a real use)
//   CryptoPP::ASN1::secp521r1()                      | the P-521 curve (EC label), not SHA-512

#include <cryptopp/drbg.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/hmac.h>
#include <cryptopp/oaep.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>

#include <memory>
#include <string>

using Sha512 = CryptoPP::SHA512;

std::string sha512_digest(const std::string &data)
{
    CryptoPP::SHA512 hash;
    std::string digest(CryptoPP::SHA512::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string sha512_hex_pipeline(const std::string &data)
{
    using namespace CryptoPP;
    SHA512 hash;
    std::string hex;
    StringSource source(data, true, new HashFilter(hash, new HexEncoder(new StringSink(hex))));
    return hex;
}

std::string sha512_incremental_alias(const std::string &a, const std::string &b)
{
    Sha512 hash;
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(a.data()), a.size());
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(b.data()), b.size());
    std::string digest(Sha512::DIGESTSIZE, '\0');
    hash.Final(reinterpret_cast<CryptoPP::byte *>(&digest[0]));
    return digest;
}

bool sha512_temporary(const CryptoPP::byte *expected, const std::string &data)
{
    return CryptoPP::SHA512().VerifyDigest(expected, reinterpret_cast<const CryptoPP::byte *>(data.data()),
                                           data.size());
}

std::unique_ptr<CryptoPP::HashTransformation> sha512_polymorphic()
{
    return std::make_unique<CryptoPP::SHA512>();
}

class Sha512Checksum {
public:
    void add(const std::string &chunk)
    {
        hash_.Update(reinterpret_cast<const CryptoPP::byte *>(chunk.data()), chunk.size());
    }

private:
    CryptoPP::SHA512 hash_;
};

template <typename Hash>
std::string hash_with(const std::string &data)
{
    Hash hash;
    std::string digest(Hash::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string sha512_via_template(const std::string &data)
{
    return hash_with<CryptoPP::SHA512>(data);
}

std::string hmac_sha512(const std::string &key, const std::string &message)
{
    CryptoPP::HMAC<CryptoPP::SHA512> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&tag[0]),
                        reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size());
    return tag;
}

bool hmac_sha512_verify(const std::string &key, const std::string &message_and_tag)
{
    using namespace CryptoPP;
    HMAC<SHA512> mac(reinterpret_cast<const byte *>(key.data()), key.size());
    bool ok = false;
    StringSource source(message_and_tag, true,
                        new HashVerificationFilter(mac, new ArraySink(reinterpret_cast<byte *>(&ok), sizeof(ok)),
                                                   HashVerificationFilter::HASH_AT_END |
                                                       HashVerificationFilter::PUT_RESULT));
    return ok;
}

std::string hkdf_sha512(const std::string &secret, const std::string &salt, const std::string &info)
{
    CryptoPP::HKDF<CryptoPP::SHA512> kdf;
    std::string key(64, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(),
                  reinterpret_cast<const CryptoPP::byte *>(secret.data()), secret.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(),
                  reinterpret_cast<const CryptoPP::byte *>(info.data()), info.size());
    return key;
}

std::string pbkdf2_hmac_sha512(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA512> kdf;
    std::string key(64, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 0,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 210000);
    return key;
}

std::string pkcs12_pbkdf_sha512(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS12_PBKDF<CryptoPP::SHA512> kdf;
    std::string key(32, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 1,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 2048, 0.0);
    return key;
}

std::string hash_drbg_sha512(const std::string &entropy, const std::string &nonce)
{
    CryptoPP::Hash_DRBG<CryptoPP::SHA512, 256 / 8, 888 / 8> drbg(
        reinterpret_cast<const CryptoPP::byte *>(entropy.data()), entropy.size(),
        reinterpret_cast<const CryptoPP::byte *>(nonce.data()), nonce.size());
    std::string out(32, '\0');
    drbg.GenerateBlock(reinterpret_cast<CryptoPP::byte *>(&out[0]), out.size());
    return out;
}

std::string ecdsa_p521_sha512_sign(const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA512>::PrivateKey key;
    key.Initialize(rng, CryptoPP::ASN1::secp521r1());
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA512>::Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}

std::string rsa_pkcs1_sha512_sign(const CryptoPP::RSA::PrivateKey &key, const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA512>::Signer signer(key);
    std::string signature;
    CryptoPP::StringSource source(message, true,
                                  new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(signature)));
    return signature;
}

std::string rsa_oaep_sha512_encryptor(const CryptoPP::RSA::PublicKey &key, const std::string &plain)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA512>>::Encryptor encryptor(key);
    std::string cipher;
    CryptoPP::StringSource source(plain, true,
                                  new CryptoPP::PK_EncryptorFilter(rng, encryptor, new CryptoPP::StringSink(cipher)));
    return cipher;
}
