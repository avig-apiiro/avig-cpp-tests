// Crypto++ false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_digest  | CryptoPP::SHAKE256        | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | sha3_256_digest  | CryptoPP::SHA3_256        | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   CryptoPP::SHAKE (in digest_any_shake)  | abstract base shared by SHAKE128/SHAKE256; size unknown
//   CryptoPP::SHAKE_Final<256>             | SHAKE256
//   CryptoPP::Keccak_256                   | pre-FIPS Keccak-256, no LIM label
//   CryptoPP::SHAKE128::DIGESTSIZE / BLOCKSIZE (shake128_sizes) | size constants, not a use
//   CryptoPP::SHAKE128 in a comment / string "SHAKE-128" in shake_names | text, not a call

#include <cryptopp/keccak.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shake.h>

#include <string>

std::string digest_any_shake(CryptoPP::SHAKE &shake, const std::string &data, size_t outLen)
{
    shake.Update(reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    std::string digest(outLen, '\0');
    shake.TruncatedFinal(reinterpret_cast<CryptoPP::byte *>(&digest[0]), outLen);
    return digest;
}

std::string shake256_digest(const std::string &data)
{
    CryptoPP::SHAKE256 shake;
    std::string digest(shake.DigestSize(), '\0');
    shake.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                          reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string shake256_via_template(const std::string &data)
{
    CryptoPP::SHAKE_Final<256> shake;
    return digest_any_shake(shake, data, 64);
}

std::string sha3_256_digest(const std::string &data)
{
    CryptoPP::SHA3_256 hash;
    std::string digest(hash.DigestSize(), '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string keccak_256_digest(const std::string &data)
{
    CryptoPP::Keccak_256 hash;
    std::string digest(hash.DigestSize(), '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

constexpr unsigned int shake128_sizes()
{
    return static_cast<unsigned int>(CryptoPP::SHAKE128::DIGESTSIZE) + static_cast<unsigned int>(CryptoPP::SHAKE128::BLOCKSIZE);
}

const char *shake_names()
{
    return "SHAKE-128";
}
