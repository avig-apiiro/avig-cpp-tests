// Expected EncryptionAlgorithm usages:
//   BLAKE3 | blake3_hash_buffer          | blake3_hasher_init (+ _update, _finalize)              | CryptoFunction=digest
//   BLAKE3 | blake3_hash_file_streaming  | blake3_hasher_init (+ _update, _finalize)              | CryptoFunction=digest
//   BLAKE3 | blake3_extended_output      | blake3_hasher_init (+ _finalize with 64 bytes)         | CryptoFunction=digest (XOF, OutputBytes=64 informational)
//   BLAKE3 | blake3_seek_output          | blake3_hasher_init (+ _finalize_seek)                  | CryptoFunction=digest
//   BLAKE3 | blake3_keyed_mac            | blake3_hasher_init_keyed                               | CryptoFunction=mac (keyed hash, 32-byte key)
//   BLAKE3 | blake3_derive_subkey        | blake3_hasher_init_derive_key (context via constexpr)  | CryptoFunction unset (KDF)
//   BLAKE3 | blake3_derive_subkey_raw    | blake3_hasher_init_derive_key_raw                      | CryptoFunction unset (KDF)
//   BLAKE3 | blake3_heap_hasher          | blake3_hasher_init on std::unique_ptr<blake3_hasher>   | CryptoFunction=digest
//   BLAKE3 | blake3_via_function_pointer | &blake3_hasher_init (function pointer)                 | CryptoFunction=digest
//   BLAKE3 | blake3_via_macro            | B3_START macro expanding to blake3_hasher_init         | CryptoFunction=digest
//   BLAKE3 | blake3_digest<N>            | blake3_hasher_init inside a function template          | CryptoFunction=digest
//   BLAKE3 | blake3_reset_and_reuse      | blake3_hasher_reset (+ _update, _finalize)             | CryptoFunction=digest
//   BLAKE3 | blake3_parallel_tbb         | blake3_hasher_update_tbb (only with BLAKE3_USE_TBB)    | CryptoFunction=digest
//   BLAKE3 | lambda in blake3_hash_all   | blake3_hasher_init inside a lambda                     | CryptoFunction=digest
// Expected NOT detected:
//   blake3_hasher (type in a declaration only)  | storage, not a call
//   BLAKE3_OUT_LEN / BLAKE3_KEY_LEN             | size constants
//   blake3_version()                            | version query, see not_blake3.cpp
//
// Official BLAKE3 C implementation (BLAKE3-team/BLAKE3 c/, 1.8.9; distro package libblake3 / libblake3-dev, vcpkg and
// Conan "blake3", CMake target BLAKE3::blake3, pkg-config libblake3). Header blake3.h is installed at the include root:
// `#include <blake3.h>` / `#include "blake3.h"` (LIM import `blake3`); vendored copies are often included by a path
// such as "third_party/blake3/blake3.h" or "blake3/c/blake3.h". All symbols are extern "C" functions with the
// blake3_ prefix - the algorithm is named by the symbol; the mode by which init function was called.
// blake3.h is a verbatim copy of the upstream 1.8.9 header.

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "blake3.h"

namespace {

constexpr const char *kSessionKeyContext = "example.org 2026-12-26 session key derivation v1";

#define B3_START(h) blake3_hasher_init(h)

}  // namespace

std::array<uint8_t, BLAKE3_OUT_LEN> blake3_hash_buffer(std::span<const uint8_t> data) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, data.data(), data.size());
    std::array<uint8_t, BLAKE3_OUT_LEN> out{};
    blake3_hasher_finalize(&hasher, out.data(), out.size());
    return out;
}

bool blake3_hash_file_streaming(const char *path, uint8_t (&out)[BLAKE3_OUT_LEN]) {
    std::FILE *f = std::fopen(path, "rb");
    if (f == nullptr) {
        return false;
    }
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    unsigned char buf[65536];
    std::size_t n = 0;
    while ((n = std::fread(buf, 1, sizeof(buf), f)) > 0) {
        blake3_hasher_update(&hasher, buf, n);
    }
    std::fclose(f);
    blake3_hasher_finalize(&hasher, out, BLAKE3_OUT_LEN);
    return true;
}

std::vector<uint8_t> blake3_extended_output(std::string_view message) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, message.data(), message.size());
    std::vector<uint8_t> out(64);
    blake3_hasher_finalize(&hasher, out.data(), out.size());
    return out;
}

void blake3_seek_output(std::string_view seed, uint64_t offset, uint8_t *out, std::size_t out_len) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, seed.data(), seed.size());
    blake3_hasher_finalize_seek(&hasher, offset, out, out_len);
}

std::array<uint8_t, 32> blake3_keyed_mac(const std::array<uint8_t, BLAKE3_KEY_LEN> &key, std::string_view message) {
    blake3_hasher hasher;
    blake3_hasher_init_keyed(&hasher, key.data());
    blake3_hasher_update(&hasher, message.data(), message.size());
    std::array<uint8_t, 32> tag{};
    blake3_hasher_finalize(&hasher, tag.data(), tag.size());
    return tag;
}

std::array<uint8_t, 32> blake3_derive_subkey(std::span<const uint8_t> input_key_material) {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key(&hasher, kSessionKeyContext);
    blake3_hasher_update(&hasher, input_key_material.data(), input_key_material.size());
    std::array<uint8_t, 32> subkey{};
    blake3_hasher_finalize(&hasher, subkey.data(), subkey.size());
    return subkey;
}

std::array<uint8_t, 32> blake3_derive_subkey_raw(std::string_view context, std::span<const uint8_t> ikm) {
    blake3_hasher hasher;
    blake3_hasher_init_derive_key_raw(&hasher, context.data(), context.size());
    blake3_hasher_update(&hasher, ikm.data(), ikm.size());
    std::array<uint8_t, 32> subkey{};
    blake3_hasher_finalize(&hasher, subkey.data(), subkey.size());
    return subkey;
}

std::string blake3_heap_hasher(const std::vector<std::string> &parts) {
    auto hasher = std::make_unique<blake3_hasher>();
    blake3_hasher_init(hasher.get());
    for (const auto &part : parts) {
        blake3_hasher_update(hasher.get(), part.data(), part.size());
    }
    uint8_t out[BLAKE3_OUT_LEN];
    blake3_hasher_finalize(hasher.get(), out, sizeof(out));
    return std::string(reinterpret_cast<const char *>(out), sizeof(out));
}

using HasherInit = void (*)(blake3_hasher *);

void blake3_via_function_pointer(const void *data, std::size_t len, uint8_t *out) {
    HasherInit init = &blake3_hasher_init;
    blake3_hasher hasher;
    init(&hasher);
    blake3_hasher_update(&hasher, data, len);
    blake3_hasher_finalize(&hasher, out, BLAKE3_OUT_LEN);
}

void blake3_via_macro(const void *data, std::size_t len, uint8_t *out) {
    blake3_hasher hasher;
    B3_START(&hasher);
    blake3_hasher_update(&hasher, data, len);
    blake3_hasher_finalize(&hasher, out, BLAKE3_OUT_LEN);
}

template <std::size_t N>
std::array<uint8_t, N> blake3_digest(std::span<const uint8_t> data) {
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, data.data(), data.size());
    std::array<uint8_t, N> out{};
    blake3_hasher_finalize(&hasher, out.data(), N);
    return out;
}

template std::array<uint8_t, 16> blake3_digest<16>(std::span<const uint8_t>);

void blake3_reset_and_reuse(blake3_hasher &hasher, std::string_view message, uint8_t *out) {
    blake3_hasher_reset(&hasher);
    blake3_hasher_update(&hasher, message.data(), message.size());
    blake3_hasher_finalize(&hasher, out, BLAKE3_OUT_LEN);
}

#if defined(BLAKE3_USE_TBB)
void blake3_parallel_tbb(blake3_hasher &hasher, const void *mapped_file, std::size_t size) {
    blake3_hasher_update_tbb(&hasher, mapped_file, size);
}
#endif

std::vector<std::array<uint8_t, 32>> blake3_hash_all(const std::vector<std::string> &items) {
    std::vector<std::array<uint8_t, 32>> digests;
    auto hash_one = [](const std::string &item) {
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, item.data(), item.size());
        std::array<uint8_t, 32> d{};
        blake3_hasher_finalize(&h, d.data(), d.size());
        return d;
    };
    for (const auto &item : items) {
        digests.push_back(hash_one(item));
    }
    return digests;
}
