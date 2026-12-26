// Expected EncryptionAlgorithm usages:
//   BLAKE3 | blake3_calculate_digest   | CryptoPP::BLAKE3 local (default ctor) + CalculateDigest        | CryptoFunction=digest
//   BLAKE3 | blake3_hex_pipeline       | CryptoPP::BLAKE3 local passed to HashFilter                     | CryptoFunction=digest
//   BLAKE3 | blake3_xof_64             | CryptoPP::BLAKE3 hash(64) (ctor arg = digest bytes)             | CryptoFunction=digest (OutputBytes=64 informational)
//   BLAKE3 | blake3_keyed_mac          | CryptoPP::BLAKE3 mac(key, keyLength) (ctor arg 0 = byte*)       | CryptoFunction=mac
//   BLAKE3 | blake3_keyed_via_setkey   | CryptoPP::BLAKE3 + SetKey (switches to keyed mode)              | CryptoFunction=mac
//   BLAKE3 | blake3_keyed_verify       | CryptoPP::BLAKE3 mac(...) + HashVerificationFilter              | CryptoFunction=mac
//   BLAKE3 | blake3_derive_key         | CryptoPP::BLAKE3 kdf(context, 32) (ctor arg 0 = const char*)    | CryptoFunction unset (KDF)
//   BLAKE3 | blake3_polymorphic        | std::make_unique<CryptoPP::BLAKE3>() stored as HashTransformation | CryptoFunction=digest
//   BLAKE3 | blake3_via_alias          | using FastHash = CryptoPP::BLAKE3                               | CryptoFunction=digest
//   BLAKE3 | hex_digest<CryptoPP::BLAKE3> | template argument at the call site in blake3_via_template    | CryptoFunction=digest
//   BLAKE3 | blake3_unqualified        | BLAKE3 under `using namespace CryptoPP;`                        | CryptoFunction=digest
// Expected NOT detected:
//   CryptoPP::HashFilter / HashVerificationFilter / StringSource / HexEncoder / StringSink | pipeline plumbing
//   CryptoPP::HashTransformation / MessageAuthenticationCode | abstract bases
//
// cryptopp-modern (github.com/cryptopp-modern/cryptopp-modern, a maintained fork of Crypto++ with calendar versions;
// checked tag 2026.12.0). BLAKE3 added in 2025.11.0 - upstream Crypto++ (weidai11/cryptopp, 8.9.0 and master) has NO
// BLAKE3, so CryptoPP::BLAKE3 only resolves with this fork. Header <cryptopp/blake3.h> (LIM import `cryptopp/blake3`).
// One class for all three modes; the mode is chosen by the constructor overload:
//   BLAKE3(unsigned digestSize = 32)                                  -> hash (digestSize 1..1024 bytes)
//   BLAKE3(const byte* key, size_t keyLength, unsigned digestSize = 32) -> keyed hash (keyLength must be 32)
//   BLAKE3(const char* context, unsigned digestSize = 32)             -> derive_key
// SetKey(key, 32) on any instance switches to keyed mode. AlgorithmName() returns "BLAKE3-<bits>",
// StaticAlgorithmName() "BLAKE3". The class derives from MessageAuthenticationCode (so it is also a HashTransformation).

#include <cryptopp/blake3.h>
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/secblock.h>

#include <memory>
#include <string>

std::string blake3_calculate_digest(const std::string &msg) {
    CryptoPP::BLAKE3 hash;
    std::string digest(CryptoPP::BLAKE3::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(msg.data()), msg.size());
    return digest;
}

std::string blake3_hex_pipeline(const std::string &msg) {
    CryptoPP::BLAKE3 hash;
    std::string hex;
    CryptoPP::StringSource ss(msg, true,
                              new CryptoPP::HashFilter(hash, new CryptoPP::HexEncoder(new CryptoPP::StringSink(hex))));
    return hex;
}

std::string blake3_xof_64(const std::string &msg) {
    CryptoPP::BLAKE3 hash(64);
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(msg.data()), msg.size());
    std::string out(hash.DigestSize(), '\0');
    hash.Final(reinterpret_cast<CryptoPP::byte *>(&out[0]));
    return out;
}

std::string blake3_keyed_mac(const CryptoPP::SecByteBlock &key, const std::string &msg) {
    CryptoPP::BLAKE3 mac(key.data(), key.size());
    std::string tag;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::HashFilter(mac, new CryptoPP::StringSink(tag)));
    return tag;
}

std::string blake3_keyed_via_setkey(const CryptoPP::SecByteBlock &key, const std::string &msg) {
    CryptoPP::BLAKE3 mac;
    mac.SetKey(key, key.size());
    mac.Update(reinterpret_cast<const CryptoPP::byte *>(msg.data()), msg.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.Final(reinterpret_cast<CryptoPP::byte *>(&tag[0]));
    return tag;
}

bool blake3_keyed_verify(const CryptoPP::SecByteBlock &key, const std::string &msg_and_tag) {
    CryptoPP::BLAKE3 mac(key, key.size());
    bool ok = false;
    CryptoPP::StringSource ss(
        msg_and_tag, true,
        new CryptoPP::HashVerificationFilter(mac, new CryptoPP::ArraySink(reinterpret_cast<CryptoPP::byte *>(&ok), sizeof(ok)),
                                             CryptoPP::HashVerificationFilter::PUT_RESULT |
                                                 CryptoPP::HashVerificationFilter::HASH_AT_END));
    return ok;
}

CryptoPP::SecByteBlock blake3_derive_key(const CryptoPP::SecByteBlock &input_key_material) {
    CryptoPP::BLAKE3 kdf("example.org 2026-12-26 file encryption key v1", 32);
    kdf.Update(input_key_material, input_key_material.size());
    CryptoPP::SecByteBlock out(32);
    kdf.TruncatedFinal(out, out.size());
    return out;
}

std::unique_ptr<CryptoPP::HashTransformation> blake3_polymorphic() {
    std::unique_ptr<CryptoPP::HashTransformation> h = std::make_unique<CryptoPP::BLAKE3>();
    return h;
}

using FastHash = CryptoPP::BLAKE3;

std::string blake3_via_alias(const std::string &msg) {
    FastHash h;
    std::string out(FastHash::DIGESTSIZE, '\0');
    h.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&out[0]), reinterpret_cast<const CryptoPP::byte *>(msg.data()),
                      msg.size());
    return out;
}

template <class H>
std::string hex_digest(const std::string &msg) {
    H hash;
    std::string hex;
    CryptoPP::StringSource ss(msg, true,
                              new CryptoPP::HashFilter(hash, new CryptoPP::HexEncoder(new CryptoPP::StringSink(hex))));
    return hex;
}

std::string blake3_via_template(const std::string &msg) {
    return hex_digest<CryptoPP::BLAKE3>(msg);
}

namespace unqualified {
using namespace CryptoPP;

std::string blake3_unqualified(const std::string &msg) {
    BLAKE3 hash;
    std::string out(BLAKE3::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<byte *>(&out[0]), reinterpret_cast<const byte *>(msg.data()), msg.size());
    return out;
}
}  // namespace unqualified
