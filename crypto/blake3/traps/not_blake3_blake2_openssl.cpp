// Expected EncryptionAlgorithm usages:
//   (none with label BLAKE3; the BLAKE2 calls below belong to BLAKE2 labels, if any)
// Expected NOT detected:
//   EVP_blake2b512 / EVP_blake2s256                   | BLAKE2b-512 / BLAKE2s-256, not BLAKE3
//   EVP_MD_fetch(.., "BLAKE2B-512" | "BLAKE2b512", ..) | BLAKE2b
//   EVP_MAC_fetch(.., "BLAKE2BMAC", ..)               | keyed BLAKE2b, not keyed BLAKE3
//   EVP_MD_fetch(.., "BLAKE3", ..)                    | OpenSSL has no BLAKE3 (3.0-3.6 and master): returns NULL,
//                                                     | verified against libcrypto 3.5.2; hashes nothing
//   EVP_get_digestbyname("blake3")                    | same, NULL
//
// OpenSSL, BoringSSL, AWS-LC and LibreSSL implement BLAKE2 but not BLAKE3. A "BLAKE3" name string passed to OpenSSL
// is a failed lookup unless a third-party provider is loaded - recommend not matching it.

#include <openssl/evp.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>

namespace {
struct MdDeleter {
    void operator()(EVP_MD *md) const { EVP_MD_free(md); }
};
}  // namespace

bool blake2b_digest(std::string_view data, std::array<uint8_t, 64> &out) {
    unsigned int len = 0;
    return EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_blake2b512(), nullptr) == 1;
}

bool blake2s_digest(std::string_view data, std::array<uint8_t, 32> &out) {
    unsigned int len = 0;
    return EVP_Digest(data.data(), data.size(), out.data(), &len, EVP_blake2s256(), nullptr) == 1;
}

bool blake2b_by_name(std::string_view data, uint8_t *out) {
    std::unique_ptr<EVP_MD, MdDeleter> md(EVP_MD_fetch(nullptr, "BLAKE2B-512", nullptr));
    unsigned int len = 0;
    return md && EVP_Digest(data.data(), data.size(), out, &len, md.get(), nullptr) == 1;
}

bool blake2b_keyed_mac_available() {
    EVP_MAC *mac = EVP_MAC_fetch(nullptr, "BLAKE2BMAC", nullptr);
    bool ok = mac != nullptr;
    EVP_MAC_free(mac);
    return ok;
}

bool openssl_has_blake3() {
    std::unique_ptr<EVP_MD, MdDeleter> md(EVP_MD_fetch(nullptr, "BLAKE3", nullptr));
    return md != nullptr || EVP_get_digestbyname("blake3") != nullptr;
}
