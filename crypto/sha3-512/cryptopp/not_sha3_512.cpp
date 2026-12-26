// False-positive traps for SHA3-512 in Crypto++ 8.9. Nothing here should produce an EncryptionAlgorithm usage with
// algorithm "SHA3-512".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   CryptoPP::Keccak_512 / Keccak_Final<64>  | Keccak-512 (pre-FIPS padding 0x01; cryptopp/keccak.h) - Ethereum ethash / Keccak-512
//                                              code; NOT SHA3-512 (no LIM label)
//   HMAC<Keccak_512>                         | HMAC over Keccak-512, not SHA3-512
//   CryptoPP::SHAKE256 xof(64)               | SHAKE256 with a 64-byte (512-bit) output - same output size, still SHAKE256 (label SHAKE256)
//   CryptoPP::SHA3_384 / SHA3_256            | other SHA3 sizes (labels SHA3-384 / SHA3-256)
//   CryptoPP::SHA512                         | SHA-512 (label SHA-512)
//   CryptoPP::BLAKE2b (64-byte default)      | BLAKE2b-512, same digest size (no LIM label today)
//   SHA3 & (base-class reference parameter)  | abstract base, no size
//   SHA3_512::DIGESTSIZE (buffer size only)  | size constant, no hashing in this function

#include <cryptopp/blake2.h>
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

std::string ethereum_keccak512_hex(const std::string &data)
{
    std::string hex;
    CryptoPP::Keccak_512 hash;
    StringSource ss(data, true, new HashFilter(hash, new HexEncoder(new StringSink(hex), false)));
    return hex;
}

std::vector<byte> keccak_final_template(const std::string &data)
{
    Keccak_Final<64> hash;
    std::vector<byte> digest(hash.DigestSize());
    hash.CalculateDigest(digest.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_keccak512(const SecByteBlock &key, const std::string &msg)
{
    std::string mac;
    HMAC<Keccak_512> hmac(key, key.size());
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
        CryptoPP::SHA3_256 hash;
        hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
        out.resize(hash.DigestSize());
    } else {
        CryptoPP::SHA512 hash;
        hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
        out.resize(hash.DigestSize());
    }
    return out;
}

std::vector<byte> blake2b_512(const std::string &data)
{
    CryptoPP::BLAKE2b hash;
    std::vector<byte> out(hash.DigestSize());
    hash.CalculateDigest(out.data(), reinterpret_cast<const byte *>(data.data()), data.size());
    return out;
}

std::vector<byte> finish_any_sha3(SHA3 &hash)
{
    std::vector<byte> out(hash.DigestSize());
    hash.Final(out.data());
    return out;
}

std::vector<byte> buffer_for_sha3_512()
{
    return std::vector<byte>(SHA3_512::DIGESTSIZE);
}
