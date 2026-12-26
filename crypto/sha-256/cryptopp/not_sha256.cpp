// Crypto++ false-positive traps for SHA-256.
//
// Expected EncryptionAlgorithm usages:
//   SHA-224  | sha224_digest              | CryptoPP::SHA224                       | -
//   SHA-512  | sha512_digest              | CryptoPP::SHA512                       | -
//   SHA3-256 | sha3_256_digest            | CryptoPP::SHA3_256                     | -
//   RSA      | rsa_pkcs1v15_sha256_signer | CryptoPP::RSASSA_PKCS1v15_SHA256_Signer | -
// Expected NOT detected (as SHA-256):
//   CryptoPP::SHA224 / SHA512 / SHA3_256      | other algorithms (SHA224 even derives from the same IteratedHash base)
//   CryptoPP::Keccak_256                      | Keccak-256, not SHA-256
//   CryptoPP::BLAKE2s                         | BLAKE2s-256, not SHA-256
//   CryptoPP::RSASSA_PKCS1v15_SHA256_Signer   | combined RSA-signature typedef (= RSASS<PKCS1v15,SHA256>::Signer); RSA label.
//                                             | Optional SHA-256: it does hash with SHA-256, but no other language counts
//                                             | combined signature names (Node RSA-SHA256, Scala SHA256withRSA) as SHA-256
//   CryptoPP::DefaultEncryptorWithMAC         | implicit SHA-256 (DefaultHashModule) with no SHA256 text; optional
//   CryptoPP::SHA256::DIGESTSIZE              | size constant only
//   Sha256Checksum (user struct)              | user identifier

#include <cryptopp/blake2.h>
#include <cryptopp/default.h>
#include <cryptopp/keccak.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>

#include <array>
#include <string>
#include <vector>

std::vector<CryptoPP::byte> sha224_digest(const std::string &data)
{
    CryptoPP::SHA224 hash;
    std::vector<CryptoPP::byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::vector<CryptoPP::byte> sha512_digest(const std::string &data)
{
    CryptoPP::SHA512 hash;
    std::vector<CryptoPP::byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::vector<CryptoPP::byte> sha3_256_digest(const std::string &data)
{
    CryptoPP::SHA3_256 hash;
    std::vector<CryptoPP::byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::vector<CryptoPP::byte> keccak_256_digest(const std::string &data)
{
    CryptoPP::Keccak_256 hash;
    std::vector<CryptoPP::byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::vector<CryptoPP::byte> blake2s_digest(const std::string &data)
{
    CryptoPP::BLAKE2s hash;
    std::vector<CryptoPP::byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

size_t rsa_pkcs1v15_sha256_signer(const CryptoPP::RSA::PrivateKey &key)
{
    CryptoPP::RSASSA_PKCS1v15_SHA256_Signer signer;
    signer.AccessKey().AssignFrom(key);
    return signer.MaxSignatureLength();
}

CryptoPP::DefaultEncryptorWithMAC *password_encryptor(const char *password)
{
    return new CryptoPP::DefaultEncryptorWithMAC(password);
}

struct Sha256Checksum
{
    std::array<CryptoPP::byte, CryptoPP::SHA256::DIGESTSIZE> value{};
    std::string file_name;
};
