// Expected EncryptionAlgorithm usages:
//   ChaCha20 | encrypt_with_getter          | EVP_chacha20                                  | KeyLength=256
//   ChaCha20 | decrypt_with_getter          | EVP_chacha20                                  | KeyLength=256
//   ChaCha20 | cipher_init_two_step         | EVP_chacha20                                  | KeyLength=256
//   ChaCha20 | fetch_by_name                | EVP_CIPHER_fetch(..., "ChaCha20", ...)        | KeyLength=256
//   ChaCha20 | fetch_by_name_lower          | EVP_CIPHER_fetch(..., "chacha20", ...)        | KeyLength=256
//   ChaCha20 | fetch_into_unique_ptr        | EVP_CIPHER_fetch(..., "ChaCha20", ...)        | KeyLength=256
//   ChaCha20 | get_by_name                  | EVP_get_cipherbyname("ChaCha20")              | KeyLength=256
//   ChaCha20 | get_by_short_name_macro      | EVP_get_cipherbyname(SN_chacha20)             | KeyLength=256
//   ChaCha20 | get_by_nid                   | EVP_get_cipherbynid(NID_chacha20)             | KeyLength=256
//   ChaCha20 | function_pointer_getter      | EVP_chacha20 (address taken, no call)         | KeyLength=256
//   ChaCha20 | ChaChaStream::ChaChaStream   | EVP_chacha20 (member initializer)             | KeyLength=256
//   ChaCha20 | default_stream_cipher        | EVP_chacha20 (via #define kDefaultStreamCipher; stretch: needs macro expansion) | KeyLength=256
// Expected NOT detected:
//   EVP_CIPHER_CTX_new / EVP_EncryptUpdate | generic EVP plumbing, algorithm-agnostic

#include <openssl/evp.h>
#include <openssl/objects.h>

#include <memory>
#include <vector>

#define kDefaultStreamCipher EVP_chacha20

namespace {

// EVP_chacha20 IV is 16 bytes: 4-byte little-endian block counter followed by the 12-byte RFC 8439 nonce.
constexpr int kChaChaIvLen = 16;

using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;
using CipherPtr = std::unique_ptr<EVP_CIPHER, decltype(&EVP_CIPHER_free)>;

std::vector<unsigned char> run(const EVP_CIPHER *cipher, const unsigned char key[32], const unsigned char iv[kChaChaIvLen],
                               const std::vector<unsigned char> &in, int enc)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(in.size());
    int len = 0;
    EVP_CipherInit_ex(ctx.get(), cipher, nullptr, key, iv, enc);
    EVP_CipherUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size()));
    return out;
}

}  // namespace

std::vector<unsigned char> encrypt_with_getter(const unsigned char key[32], const unsigned char iv[16],
                                               const std::vector<unsigned char> &plain)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free);
    std::vector<unsigned char> out(plain.size());
    int len = 0;
    EVP_EncryptInit_ex(ctx.get(), EVP_chacha20(), nullptr, key, iv);
    EVP_EncryptUpdate(ctx.get(), out.data(), &len, plain.data(), static_cast<int>(plain.size()));
    EVP_EncryptFinal_ex(ctx.get(), out.data() + len, &len);
    return out;
}

std::vector<unsigned char> decrypt_with_getter(const unsigned char key[32], const unsigned char iv[16],
                                               const std::vector<unsigned char> &cipherText)
{
    auto cipher = EVP_chacha20();
    return run(cipher, key, iv, cipherText, 0);
}

void cipher_init_two_step(EVP_CIPHER_CTX *ctx, const unsigned char *key, const unsigned char *iv)
{
    EVP_CipherInit_ex2(ctx, ::EVP_chacha20(), nullptr, nullptr, 1, nullptr);
    EVP_CipherInit_ex2(ctx, nullptr, key, iv, 1, nullptr);
}

std::vector<unsigned char> fetch_by_name(OSSL_LIB_CTX *libctx, const unsigned char key[32], const unsigned char iv[16],
                                         const std::vector<unsigned char> &plain)
{
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(libctx, "ChaCha20", nullptr);
    auto out = run(cipher, key, iv, plain, 1);
    EVP_CIPHER_free(cipher);
    return out;
}

EVP_CIPHER *fetch_by_name_lower()
{
    return EVP_CIPHER_fetch(nullptr, "chacha20", "provider=default");
}

CipherPtr fetch_into_unique_ptr()
{
    return CipherPtr(EVP_CIPHER_fetch(nullptr, "ChaCha20", nullptr), &EVP_CIPHER_free);
}

const EVP_CIPHER *get_by_name()
{
    return EVP_get_cipherbyname("ChaCha20");
}

const EVP_CIPHER *get_by_short_name_macro()
{
    return EVP_get_cipherbyname(SN_chacha20);
}

const EVP_CIPHER *get_by_nid()
{
    return EVP_get_cipherbynid(NID_chacha20);
}

using CipherGetter = const EVP_CIPHER *(*)();

CipherGetter function_pointer_getter()
{
    CipherGetter getter = &EVP_chacha20;
    return getter;
}

class ChaChaStream {
public:
    ChaChaStream() : cipher_(EVP_chacha20()), ctx_(EVP_CIPHER_CTX_new(), &EVP_CIPHER_CTX_free) {}

    void start(const unsigned char key[32], const unsigned char iv[16])
    {
        EVP_EncryptInit_ex(ctx_.get(), cipher_, nullptr, key, iv);
    }

private:
    const EVP_CIPHER *cipher_;
    CipherCtxPtr ctx_;
};

const EVP_CIPHER *default_stream_cipher()
{
    return kDefaultStreamCipher();
}
