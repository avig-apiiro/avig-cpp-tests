// Expected EncryptionAlgorithm usages:
//   (none with label BLAKE3; the BLAKE2 classes below belong to BLAKE2 labels, if any)
// Expected NOT detected:
//   CryptoPP::BLAKE2b / CryptoPP::BLAKE2s               | BLAKE2 (also in upstream Crypto++ cryptopp/blake2.h)
//   CryptoPP::BLAKE2b(key, keyLength) / BLAKE2s(true, 32) | keyed BLAKE2, not keyed BLAKE3
//   CryptoPP::BLAKE3::DIGESTSIZE / ::BLOCKSIZE / ::CHUNKSIZE / BLAKE3_Info::DEFAULT_KEYLENGTH | size constants
//   CryptoPP::BLAKE3::StaticAlgorithmName() / AlgorithmName() == "BLAKE3-256" | name comparisons
//   CryptoPP::BLAKE3_Info / BLAKE3_State / BLAKE3_ChunkState | implementation structs
//
// A class-name regex like `^(?:\w+::)*BLAKE\w*$` would hit BLAKE2b/BLAKE2s; anchor on `BLAKE3` exactly.

#include <cryptopp/blake2.h>
#include <cryptopp/blake3.h>
#include <cryptopp/secblock.h>

#include <string>

std::string blake2b_digest(const std::string &msg) {
    CryptoPP::BLAKE2b hash;
    std::string out(hash.DigestSize(), '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&out[0]), reinterpret_cast<const CryptoPP::byte *>(msg.data()),
                         msg.size());
    return out;
}

std::string blake2b_keyed(const CryptoPP::SecByteBlock &key, const std::string &msg) {
    CryptoPP::BLAKE2b mac(key, key.size());
    std::string out(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&out[0]), reinterpret_cast<const CryptoPP::byte *>(msg.data()),
                        msg.size());
    return out;
}

std::string blake2s_digest(const std::string &msg) {
    CryptoPP::BLAKE2s hash(false, 32);
    std::string out(hash.DigestSize(), '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&out[0]), reinterpret_cast<const CryptoPP::byte *>(msg.data()),
                         msg.size());
    return out;
}

constexpr unsigned kBlake3DigestBytes = CryptoPP::BLAKE3::DIGESTSIZE;
constexpr unsigned kBlake3KeyBytes = CryptoPP::BLAKE3_Info::DEFAULT_KEYLENGTH;

bool is_blake3_name(const std::string &algorithm_name) {
    return algorithm_name == CryptoPP::BLAKE3::StaticAlgorithmName() || algorithm_name == "BLAKE3-256";
}
