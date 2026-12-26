// BoringSSL only: <openssl/chacha.h> exposes CRYPTO_chacha_20 with an RFC 8439 12-byte nonce and 32-bit counter.
// BoringSSL has no EVP_chacha20 (EVP_CIPHER) - raw ChaCha20 is only reachable through this function.
// Expected EncryptionAlgorithm usages:
//   ChaCha20 | xor_stream            | CRYPTO_chacha_20 | KeyLength=256
//   ChaCha20 | Keystream::generate   | CRYPTO_chacha_20 | KeyLength=256
// Expected NOT detected:
//   (none in this file; see not_chacha20_boringssl.cpp)

#include <openssl/chacha.h>

#include <array>
#include <cstdint>
#include <span>
#include <vector>

void xor_stream(std::span<uint8_t> buf, const uint8_t key[32], const uint8_t nonce[12])
{
    CRYPTO_chacha_20(buf.data(), buf.data(), buf.size(), key, nonce, 1);
}

struct Keystream {
    std::array<uint8_t, 32> key{};
    std::array<uint8_t, 12> nonce{};

    std::vector<uint8_t> generate(size_t n, uint32_t counter) const
    {
        std::vector<uint8_t> zeros(n), out(n);
        ::CRYPTO_chacha_20(out.data(), zeros.data(), n, key.data(), nonce.data(), counter);
        return out;
    }
};
