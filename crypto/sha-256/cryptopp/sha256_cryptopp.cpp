// Crypto++ 8.9. SHA-256 is the class CryptoPP::SHA256 (cryptopp/sha.h; Debian/Ubuntu also ship the include directory as
// crypto++/). No function names the algorithm: the signal is the type, either constructed directly or passed as a
// template argument to HMAC, HKDF, PKCS5_PBKDF2_HMAC, PKCS12_PBKDF, RSASS<PSS|PKCS1v15, ...>, ECDSA<ECP, ...>,
// OAEP<...>, HMAC_DRBG / Hash_DRBG, etc. `using namespace CryptoPP;` is ubiquitous, so the bare name SHA256 is common.
// SHA256::StaticAlgorithmName() is "SHA-256".
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_calculate_digest       | CryptoPP::SHA256 (local + CalculateDigest)    | CryptoFunction=digest
//   SHA-256 | sha256_hex_pipeline           | SHA256 (temporary passed to HashFilter)       | CryptoFunction=digest
//   SHA-256 | sha256_incremental            | SHA256 (local + Update/Final)                 | CryptoFunction=digest
//   SHA-256 | sha256_polymorphic            | std::make_unique<CryptoPP::SHA256>() as HashTransformation | CryptoFunction=digest
//   SHA-256 | sha256_via_alias              | using Hasher = CryptoPP::SHA256               | CryptoFunction=digest
//   SHA-256 | hmac_sha256                   | CryptoPP::HMAC<CryptoPP::SHA256>              | CryptoFunction=mac
//   SHA-256 | hmac_sha256_verify_filter     | HMAC<SHA256> (HashVerificationFilter)         | CryptoFunction=mac
//   SHA-256 | hkdf_sha256                   | CryptoPP::HKDF<CryptoPP::SHA256>              | CryptoFunction unset (KDF)
//   SHA-256 | pbkdf2_hmac_sha256            | CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> | CryptoFunction unset (KDF)
//   SHA-256 | rsa_pss_sha256_sign           | CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer | CryptoFunction=digest
//   SHA-256 | ecdsa_sha256_sign             | CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer | CryptoFunction=digest
//   SHA-256 | rsa_oaep_sha256_encrypt       | CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA256>>::Encryptor | CryptoFunction=digest
//   SHA-256 | hmac_drbg_sha256              | CryptoPP::HMAC_DRBG<CryptoPP::SHA256, 16, 55> | CryptoFunction unset (DRBG; optional)
// Expected NOT detected:
//   CryptoPP::HashFilter / StringSource / HexEncoder / StringSink | pipeline plumbing
//   CryptoPP::HashTransformation                                  | abstract base class
//   CryptoPP::RSASS / ECDSA / PSS / OAEP without SHA256            | RSA / ECDSA labels
//   CryptoPP::SHA256::DIGESTSIZE (in a buffer size)               | size constant (see not_sha256.cpp)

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
#include <vector>

using namespace CryptoPP;

std::vector<byte> sha256_calculate_digest(const std::string &data)
{
    CryptoPP::SHA256 hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string sha256_hex_pipeline(const std::string &data)
{
    std::string hex;
    SHA256 hash;
    StringSource ss(data, true, new HashFilter(hash, new HexEncoder(new StringSink(hex))));
    return hex;
}

std::vector<byte> sha256_incremental(const std::vector<std::string> &chunks)
{
    SHA256 hash;
    for (const auto &chunk : chunks) {
        hash.Update(reinterpret_cast<const byte *>(chunk.data()), chunk.size());
    }
    std::vector<byte> digest(hash.DigestSize());
    hash.Final(digest.data());
    return digest;
}

std::vector<byte> sha256_polymorphic(const std::string &data)
{
    std::unique_ptr<HashTransformation> hash = std::make_unique<CryptoPP::SHA256>();
    std::vector<byte> digest(hash->DigestSize());
    hash->CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

using Hasher = CryptoPP::SHA256;

std::vector<byte> sha256_via_alias(const std::string &data)
{
    Hasher hash;
    std::vector<byte> digest(Hasher::DIGESTSIZE);
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_sha256(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    CryptoPP::HMAC<CryptoPP::SHA256> hmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(hmac, new StringSink(mac)));
    return mac;
}

bool hmac_sha256_verify_filter(const SecByteBlock &key, const std::string &msg_and_mac)
{
    HMAC<SHA256> hmac(key, key.size());
    bool ok = false;
    const word32 flags = HashVerificationFilter::HASH_AT_END | HashVerificationFilter::PUT_RESULT;
    StringSource ss(msg_and_mac, true, new HashVerificationFilter(hmac, new ArraySink(reinterpret_cast<byte *>(&ok), sizeof(ok)), flags));
    return ok;
}

SecByteBlock hkdf_sha256(const SecByteBlock &secret, const SecByteBlock &salt, const std::string &info)
{
    SecByteBlock derived(32);
    CryptoPP::HKDF<CryptoPP::SHA256> hkdf;
    hkdf.DeriveKey(derived, derived.size(), secret, secret.size(), salt, salt.size(),
                   reinterpret_cast<const byte *>(info.data()), info.size());
    return derived;
}

SecByteBlock pbkdf2_hmac_sha256(const std::string &password, const SecByteBlock &salt)
{
    SecByteBlock derived(32);
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> pbkdf;
    pbkdf.DeriveKey(derived, derived.size(), 0, reinterpret_cast<const byte *>(password.data()), password.size(), salt,
                    salt.size(), 600000);
    return derived;
}

std::string rsa_pss_sha256_sign(const RSA::PrivateKey &key, const std::string &msg)
{
    AutoSeededRandomPool rng;
    CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer signer(key);
    std::string sig;
    StringSource ss(msg, true, new SignerFilter(rng, signer, new StringSink(sig)));
    return sig;
}

std::string ecdsa_sha256_sign(const ECDSA<ECP, SHA256>::PrivateKey &key, const std::string &msg)
{
    AutoSeededRandomPool rng;
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer signer(key);
    std::string sig;
    StringSource ss(msg, true, new SignerFilter(rng, signer, new StringSink(sig)));
    return sig;
}

std::string rsa_oaep_sha256_encrypt(const RSA::PublicKey &key, const std::string &plain)
{
    AutoSeededRandomPool rng;
    CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA256>>::Encryptor encryptor(key);
    std::string cipher;
    StringSource ss(plain, true, new PK_EncryptorFilter(rng, encryptor, new StringSink(cipher)));
    return cipher;
}

SecByteBlock hmac_drbg_sha256(const SecByteBlock &entropy, const SecByteBlock &nonce)
{
    CryptoPP::HMAC_DRBG<CryptoPP::SHA256, 128 / 8, 440 / 8> drbg(entropy, entropy.size(), nonce, nonce.size());
    SecByteBlock out(32);
    drbg.GenerateBlock(out, out.size());
    return out;
}
