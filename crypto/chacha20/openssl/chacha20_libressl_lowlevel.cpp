// LibreSSL only: <openssl/chacha.h> is a LibreSSL public header (OpenSSL 3.x does not install it).
// Expected EncryptionAlgorithm usages:
//   ChaCha20 | ctx_api_256          | ChaCha_set_key (keybits=256) / ChaCha_set_iv / ChaCha | KeyLength=256
//   ChaCha20 | ctx_api_128          | ChaCha_set_key (keybits=128)                          | KeyLength=128
//   ChaCha20 | one_shot             | CRYPTO_chacha_20                                      | KeyLength=256
//   ChaCha20 | one_shot_extended    | CRYPTO_xchacha_20                                     | KeyLength=256 (XChaCha20, 24-byte nonce)
//   ChaCha20 | LibreChaCha::process | ChaCha (member call through a wrapper class)          | KeyLength=256
//   ChaCha20 | evp_getter           | EVP_chacha20                                          | KeyLength=256
// Expected NOT detected:
//   CRYPTO_hchacha_20 | HChaCha20 subkey derivation core, not encryption

#include <openssl/chacha.h>
#include <openssl/evp.h>

#include <array>
#include <cstdint>
#include <vector>

void ctx_api_256(const unsigned char key[32], const unsigned char iv[8], std::vector<unsigned char> &buf)
{
    ChaCha_ctx ctx;
    ChaCha_set_key(&ctx, key, 256);
    ChaCha_set_iv(&ctx, iv, nullptr);
    ChaCha(&ctx, buf.data(), buf.data(), buf.size());
}

void ctx_api_128(const unsigned char key[16], const unsigned char iv[8], std::vector<unsigned char> &buf)
{
    ChaCha_ctx ctx{};
    ChaCha_set_key(&ctx, key, 128);
    ChaCha_set_iv(&ctx, iv, nullptr);
    ChaCha(&ctx, buf.data(), buf.data(), buf.size());
}

void one_shot(const unsigned char key[32], const unsigned char iv[8], const std::vector<unsigned char> &in,
              std::vector<unsigned char> &out)
{
    out.resize(in.size());
    CRYPTO_chacha_20(out.data(), in.data(), in.size(), key, iv, 0);
}

void one_shot_extended(const unsigned char key[32], const unsigned char nonce[24], const std::vector<unsigned char> &in,
                       std::vector<unsigned char> &out)
{
    out.resize(in.size());
    CRYPTO_xchacha_20(out.data(), in.data(), in.size(), key, nonce);
}

class LibreChaCha {
public:
    LibreChaCha(const std::array<unsigned char, 32> &key, const std::array<unsigned char, 8> &iv)
    {
        ChaCha_set_key(&ctx_, key.data(), 256);
        ChaCha_set_iv(&ctx_, iv.data(), nullptr);
    }

    void process(std::vector<unsigned char> &buf)
    {
        ::ChaCha(&ctx_, buf.data(), buf.data(), buf.size());
    }

private:
    ChaCha_ctx ctx_{};
};

const EVP_CIPHER *evp_getter()
{
    return EVP_chacha20();
}
