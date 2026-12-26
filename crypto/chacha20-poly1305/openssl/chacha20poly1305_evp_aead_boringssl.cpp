// BoringSSL (openssl/aead.h) and LibreSSL (openssl/evp.h) EVP_AEAD API. Not available in OpenSSL 1.1/3.x.
// Builds against BoringSSL; against LibreSSL replace <openssl/aead.h> with <openssl/evp.h> and drop the bssl:: wrappers.
//
// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | SealChaChaPoly            | EVP_aead_chacha20_poly1305            | KeyLength=256 NonceLength=96
//   ChaCha20-Poly1305 | OpenChaChaPoly            | EVP_aead_chacha20_poly1305            | KeyLength=256 NonceLength=96
//   ChaCha20-Poly1305 | SealXChaChaPoly           | EVP_aead_xchacha20_poly1305           | KeyLength=256 NonceLength=192 Variant=XChaCha20-Poly1305
//   ChaCha20-Poly1305 | NewHeapContext            | EVP_aead_chacha20_poly1305            | KeyLength=256
//   ChaCha20-Poly1305 | kAeadGetter               | EVP_aead_xchacha20_poly1305 (function pointer, not called) | KeyLength=256 Variant=XChaCha20-Poly1305
// Expected NOT detected:
//   EVP_AEAD_CTX_init / EVP_AEAD_CTX_seal / EVP_AEAD_CTX_open | generic, the algorithm is chosen by the EVP_AEAD argument
//   EVP_aead_aes_256_gcm                                      | AES-GCM, different algorithm (see not_chacha20poly1305.cpp)

#include <openssl/aead.h>

#include <cstdint>
#include <vector>

namespace {

const EVP_AEAD* (*const kAeadGetter)(void) = EVP_aead_xchacha20_poly1305;

}  // namespace

bool SealChaChaPoly(const uint8_t key[32], const uint8_t nonce[12], const std::vector<uint8_t>& plain,
                    std::vector<uint8_t>& out)
{
    bssl::ScopedEVP_AEAD_CTX ctx;
    if (!EVP_AEAD_CTX_init(ctx.get(), EVP_aead_chacha20_poly1305(), key, 32, EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr)) {
        return false;
    }
    size_t outLen = 0;
    out.resize(plain.size() + EVP_AEAD_max_overhead(EVP_aead_chacha20_poly1305()));
    return EVP_AEAD_CTX_seal(ctx.get(), out.data(), &outLen, out.size(), nonce, 12, plain.data(), plain.size(),
                             nullptr, 0) == 1;
}

bool OpenChaChaPoly(const uint8_t key[32], const uint8_t nonce[12], const std::vector<uint8_t>& sealed,
                    std::vector<uint8_t>& out)
{
    EVP_AEAD_CTX ctx;
    EVP_AEAD_CTX_zero(&ctx);
    if (!EVP_AEAD_CTX_init(&ctx, EVP_aead_chacha20_poly1305(), key, 32, 0, nullptr)) {
        return false;
    }
    size_t outLen = 0;
    out.resize(sealed.size());
    int ok = EVP_AEAD_CTX_open(&ctx, out.data(), &outLen, out.size(), nonce, 12, sealed.data(), sealed.size(),
                               nullptr, 0);
    EVP_AEAD_CTX_cleanup(&ctx);
    return ok == 1;
}

bool SealXChaChaPoly(const uint8_t key[32], const uint8_t nonce[24], const std::vector<uint8_t>& plain,
                     std::vector<uint8_t>& out)
{
    const EVP_AEAD* aead = EVP_aead_xchacha20_poly1305();
    bssl::ScopedEVP_AEAD_CTX ctx;
    if (!EVP_AEAD_CTX_init(ctx.get(), aead, key, EVP_AEAD_key_length(aead), EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr)) {
        return false;
    }
    size_t outLen = 0;
    out.resize(plain.size() + EVP_AEAD_max_overhead(aead));
    return EVP_AEAD_CTX_seal(ctx.get(), out.data(), &outLen, out.size(), nonce, EVP_AEAD_nonce_length(aead),
                             plain.data(), plain.size(), nullptr, 0) == 1;
}

bssl::UniquePtr<EVP_AEAD_CTX> NewHeapContext(const uint8_t key[32])
{
    return bssl::UniquePtr<EVP_AEAD_CTX>(
        EVP_AEAD_CTX_new(EVP_aead_chacha20_poly1305(), key, 32, EVP_AEAD_DEFAULT_TAG_LENGTH));
}

size_t XChaChaKeyLengthViaPointer()
{
    return EVP_AEAD_key_length(kAeadGetter());
}
