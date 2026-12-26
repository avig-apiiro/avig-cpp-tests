// Crypto++ false-positive traps for SHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_digest  | CryptoPP::SHAKE128        | (SHAKE128 label, not SHAKE256)
//   SHAKE128 | shake128_template | CryptoPP::SHAKE_Final<128> | (SHAKE128 label, not SHAKE256)
//   SHA3-256 | sha3_256_digest  | CryptoPP::SHA3_256        | (SHA3-256 label, same rate 136 bytes as SHAKE256)
//   SHA3-512 | sha3_512_digest  | CryptoPP::SHA3_512        | (SHA3-512 label, 64-byte output like SHAKE256's default)
// Expected NOT detected:
//   CryptoPP::SHAKE (in digest_any_shake)  | abstract base shared by SHAKE128/SHAKE256; size unknown
//   CryptoPP::Keccak_256                   | pre-FIPS Keccak-256, no LIM label
//   CryptoPP::SHAKE256::DIGESTSIZE / BLOCKSIZE (shake256_sizes) | size constants, not a use
//   CryptoPP::SHAKE256 in a comment / string "SHAKE-256" in shake_names | text, not a call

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

std::string shake128_digest(const std::string &data)
{
    CryptoPP::SHAKE128 shake;
    std::string digest(shake.DigestSize(), '\0');
    shake.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                          reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string shake128_template(const std::string &data)
{
    CryptoPP::SHAKE_Final<128> shake;
    return digest_any_shake(shake, data, 32);
}

std::string sha3_256_digest(const std::string &data)
{
    CryptoPP::SHA3_256 hash;
    std::string digest(hash.DigestSize(), '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string sha3_512_digest(const std::string &data)
{
    CryptoPP::SHA3_512 hash;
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

unsigned int shake256_sizes()
{
    return CryptoPP::SHAKE256::DIGESTSIZE * 2 + CryptoPP::SHAKE256::BLOCKSIZE;
}

// CryptoPP::SHAKE256 is mentioned in this comment only.
std::string shake_names()
{
    return std::string("SHAKE-256") + "/" + "SHAKE256";
}
