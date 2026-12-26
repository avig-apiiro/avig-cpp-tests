// False-positive traps for SHA3-256 in Crypto++ 8.9. Nothing here should produce an EncryptionAlgorithm usage with
// algorithm "SHA3-256".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   CryptoPP::Keccak_256 / Keccak_Final<32>  | Keccak-256 (Ethereum, padding 0x01; cryptopp/keccak.h) - the most common
//                                              "SHA3" use in C++ code, and NOT SHA3-256 (no LIM label)
//   HMAC<Keccak_256>                         | HMAC over Keccak-256, not SHA3-256
//   CryptoPP::SHAKE256                       | SHAKE256 XOF (label SHAKE256)
//   CryptoPP::SHA3_384 / SHA3_224            | other SHA3 sizes (label SHA3-384; SHA3-224 has no label)
//   CryptoPP::SHA256                         | SHA-256 (label SHA-256)
//   SHA3 & (base-class reference parameter)  | abstract base, no size
//   SHA3_256::DIGESTSIZE (buffer size only)  | size constant, no hashing in this function

#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/hmac.h>
#include <cryptopp/keccak.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shake.h>

#include <string>
#include <vector>

using namespace CryptoPP;

std::string ethereum_keccak256_hex(const std::string &data)
{
    std::string hex;
    CryptoPP::Keccak_256 hash;
    StringSource ss(data, true, new HashFilter(hash, new HexEncoder(new StringSink(hex), false)));
    return hex;
}

std::vector<byte> keccak_final_template(const std::string &data)
{
    Keccak_Final<32> hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_keccak256(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    HMAC<Keccak_256> hmac(key, key.size());
    StringSource ss(msg, true, new HashFilter(hmac, new StringSink(mac)));
    return mac;
}

std::vector<byte> shake256_64(const std::string &data)
{
    CryptoPP::SHAKE256 xof(64);
    std::vector<byte> out(64);
    xof.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return out;
}

std::vector<byte> other_sizes(const std::string &data, bool big)
{
    std::vector<byte> out(64);
    if (big) {
        CryptoPP::SHA3_384 hash;
        hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
        out.resize(hash.DigestSize());
    } else {
        CryptoPP::SHA256 hash;
        hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
        out.resize(hash.DigestSize());
    }
    return out;
}

std::vector<byte> finish_any_sha3(SHA3 &hash)
{
    std::vector<byte> out(hash.DigestSize());
    hash.Final(out.data());
    return out;
}

std::vector<byte> buffer_for_sha3_256()
{
    return std::vector<byte>(SHA3_256::DIGESTSIZE);
}
