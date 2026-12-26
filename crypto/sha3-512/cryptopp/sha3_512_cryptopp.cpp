// Crypto++ 8.9. SHA3-512 is the class CryptoPP::SHA3_512 (cryptopp/sha3.h; Debian/Ubuntu also ship the include
// directory as crypto++/), derived from the template CryptoPP::SHA3_Final<64> (DIGESTSIZE 64, BLOCKSIZE 72). No function names the algorithm: the
// signal is the type, constructed directly or passed as a template argument to HMAC, HKDF, PKCS5_PBKDF2_HMAC,
// RSASS<PSS|PKCS1v15, ...>, ECDSA<ECP, ...>, OAEP<...>, etc. `using namespace CryptoPP;` is ubiquitous, so the bare
// name SHA3_512 is common. SHA3_512::StaticAlgorithmName() is "SHA3-512".
// VERSION TRAP: in Crypto++ 5.6.2 and 5.6.3 the class SHA3_512 implemented pre-FIPS Keccak (padding 0x01). Since
// 5.6.4 (2016) SHA3_512 is FIPS 202 and the old behavior moved to Keccak_512 (cryptopp/keccak.h). Source text cannot
// tell the version; label SHA3_512 as SHA3-512.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-512 | sha3_512_calculate_digest     | CryptoPP::SHA3_512 (local + CalculateDigest)  | CryptoFunction=digest
//   SHA3-512 | sha3_512_hex_pipeline         | SHA3_512 (local passed to HashFilter)         | CryptoFunction=digest
//   SHA3-512 | sha3_512_incremental          | SHA3_512 (local + Update/Final)               | CryptoFunction=digest
//   SHA3-512 | sha3_512_polymorphic          | std::make_unique<CryptoPP::SHA3_512>() as HashTransformation | CryptoFunction=digest
//   SHA3-512 | sha3_512_via_alias            | using Sha3Hasher = CryptoPP::SHA3_512         | CryptoFunction=digest
//   SHA3-512 | sha3_512_via_final_template   | CryptoPP::SHA3_Final<64>                      | CryptoFunction=digest
//   SHA3-512 | hmac_sha3_512                 | CryptoPP::HMAC<CryptoPP::SHA3_512>            | CryptoFunction=mac
//   SHA3-512 | hkdf_sha3_512                 | CryptoPP::HKDF<CryptoPP::SHA3_512>            | CryptoFunction unset (KDF)
//   SHA3-512 | pbkdf2_hmac_sha3_512          | CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA3_512> | CryptoFunction unset (KDF)
//   SHA3-512 | rsa_pss_sha3_512_sign         | CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA3_512>::Signer | CryptoFunction=digest
//   SHA3-512 | rsa_pkcs1_sha3_512_verifier   | RSASS<PKCS1v15, SHA3_512>::Verifier           | CryptoFunction=digest
//   SHA3-512 | ecdsa_sha3_512_sign           | CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA3_512>::Signer | CryptoFunction=digest
//   SHA3-512 | rsa_oaep_sha3_512_encrypt     | CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA3_512>>::Encryptor | CryptoFunction=digest
// Expected NOT detected:
//   CryptoPP::HashFilter / StringSource / HexEncoder / StringSink | pipeline plumbing
//   CryptoPP::HashTransformation / CryptoPP::SHA3                 | abstract bases (SHA3 alone has no size)
//   CryptoPP::RSASS / ECDSA / PSS / OAEP without SHA3_512          | RSA / ECDSA labels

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
#include <cryptopp/sha3.h>

#include <memory>
#include <string>
#include <vector>

using namespace CryptoPP;

std::vector<byte> sha3_512_calculate_digest(const std::string &data)
{
    CryptoPP::SHA3_512 hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string sha3_512_hex_pipeline(const std::string &data)
{
    std::string hex;
    SHA3_512 hash;
    StringSource ss(data, true, new HashFilter(hash, new HexEncoder(new StringSink(hex))));
    return hex;
}

std::vector<byte> sha3_512_incremental(const std::vector<std::string> &chunks)
{
    SHA3_512 hash;
    for (const auto &chunk : chunks) {
        hash.Update(reinterpret_cast<const byte *>(chunk.data()), chunk.size());
    }
    std::vector<byte> digest(hash.DigestSize());
    hash.Final(digest.data());
    return digest;
}

std::vector<byte> sha3_512_polymorphic(const std::string &data)
{
    std::unique_ptr<HashTransformation> hash = std::make_unique<CryptoPP::SHA3_512>();
    std::vector<byte> digest(hash->DigestSize());
    hash->CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

using Sha3Hasher = CryptoPP::SHA3_512;

std::vector<byte> sha3_512_via_alias(const std::string &data)
{
    Sha3Hasher hash;
    std::vector<byte> digest(Sha3Hasher::DIGESTSIZE);
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::vector<byte> sha3_512_via_final_template(const std::string &data)
{
    CryptoPP::SHA3_Final<64> hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_sha3_512(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    CryptoPP::HMAC<CryptoPP::SHA3_512> hmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(hmac, new StringSink(mac)));
    return mac;
}

SecByteBlock hkdf_sha3_512(const SecByteBlock &secret, const SecByteBlock &salt, const std::string &info)
{
    SecByteBlock derived(64);
    CryptoPP::HKDF<CryptoPP::SHA3_512> hkdf;
    hkdf.DeriveKey(derived, derived.size(), secret, secret.size(), salt, salt.size(),
                   reinterpret_cast<const byte *>(info.data()), info.size());
    return derived;
}

SecByteBlock pbkdf2_hmac_sha3_512(const std::string &password, const SecByteBlock &salt)
{
    SecByteBlock derived(64);
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA3_512> pbkdf;
    pbkdf.DeriveKey(derived, derived.size(), 0, reinterpret_cast<const byte *>(password.data()), password.size(), salt,
                    salt.size(), 600000);
    return derived;
}

std::string rsa_pss_sha3_512_sign(const RSA::PrivateKey &key, const std::string &msg)
{
    AutoSeededRandomPool rng;
    CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA3_512>::Signer signer(key);
    std::string sig;
    StringSource ss(msg, true, new SignerFilter(rng, signer, new StringSink(sig)));
    return sig;
}

bool rsa_pkcs1_sha3_512_verifier(const RSA::PublicKey &key, const std::string &msg, const std::string &sig)
{
    RSASS<PKCS1v15, SHA3_512>::Verifier verifier(key);
    return verifier.VerifyMessage(reinterpret_cast<const byte *>(msg.data()), msg.size(),
                                  reinterpret_cast<const byte *>(sig.data()), sig.size());
}

std::string ecdsa_sha3_512_sign(const ECDSA<ECP, SHA3_512>::PrivateKey &key, const std::string &msg)
{
    AutoSeededRandomPool rng;
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA3_512>::Signer signer(key);
    std::string sig;
    StringSource ss(msg, true, new SignerFilter(rng, signer, new StringSink(sig)));
    return sig;
}

std::string rsa_oaep_sha3_512_encrypt(const RSA::PublicKey &key, const std::string &plain)
{
    AutoSeededRandomPool rng;
    CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA3_512>>::Encryptor encryptor(key);
    std::string cipher;
    StringSource ss(plain, true, new PK_EncryptorFilter(rng, encryptor, new StringSink(cipher)));
    return cipher;
}
