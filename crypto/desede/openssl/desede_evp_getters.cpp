// OpenSSL 1.0.2 - 3.x EVP getters. Each getter names 3DES, keying option and mode in the symbol itself.
// EVP_des_ede* = 2-key (K1,K2,K1; KeyLength=112), EVP_des_ede3* = 3-key (KeyLength=168). No suffix = ECB.
// Expected EncryptionAlgorithm usages:
//   DESede | encrypt_cbc_3key            | EVP_des_ede3_cbc                         | KeyLength=168 Mode=CBC
//   DESede | decrypt_ecb_3key            | EVP_des_ede3_ecb                         | KeyLength=168 Mode=ECB
//   DESede | encrypt_ecb_3key_short      | EVP_des_ede3                             | KeyLength=168 Mode=ECB
//   DESede | encrypt_cbc_2key            | EVP_des_ede_cbc                          | KeyLength=112 Mode=CBC
//   DESede | encrypt_ecb_2key            | EVP_des_ede                              | KeyLength=112 Mode=ECB
//   DESede | encrypt_ecb_2key_alias      | EVP_des_ede_ecb                          | KeyLength=112 Mode=ECB
//   DESede | stream_modes (line cfb64)   | EVP_des_ede3_cfb64                       | KeyLength=168 Mode=CFB
//   DESede | stream_modes (line cfb)     | EVP_des_ede3_cfb (macro for _cfb64)      | KeyLength=168 Mode=CFB
//   DESede | stream_modes (line cfb1)    | EVP_des_ede3_cfb1                        | KeyLength=168 Mode=CFB1
//   DESede | stream_modes (line cfb8)    | EVP_des_ede3_cfb8                        | KeyLength=168 Mode=CFB8
//   DESede | stream_modes (line ofb)     | EVP_des_ede3_ofb                         | KeyLength=168 Mode=OFB
//   DESede | stream_modes (line ede cfb) | EVP_des_ede_cfb64                        | KeyLength=112 Mode=CFB
//   DESede | stream_modes (line ede cfb macro) | EVP_des_ede_cfb (macro for _cfb64) | KeyLength=112 Mode=CFB
//   DESede | stream_modes (line ede ofb) | EVP_des_ede_ofb                          | KeyLength=112 Mode=OFB
//   DESede | wrap_key                    | EVP_des_ede3_wrap                        | KeyLength=168 Mode=Wrap
//   DESede | kLegacyGetter               | EVP_des_ede3_cbc (address taken, no call)| KeyLength=168 Mode=CBC
//   DESede | kGetters                    | EVP_des_ede3_ecb (address in array)      | KeyLength=168 Mode=ECB
//   DESede | kGetters                    | EVP_des_ede_cbc (address in array)       | KeyLength=112 Mode=CBC
//   DESede | LegacyBox::LegacyBox        | EVP_des_ede3_cbc (member initializer)    | KeyLength=168 Mode=CBC
//   DESede | write_encrypted_pem         | EVP_des_ede3_cbc (argument of PEM_write_bio_PrivateKey) | KeyLength=168 Mode=CBC
//   DESede | encrypt_pkcs7_envelope      | EVP_des_ede3_cbc (argument of PKCS7_encrypt) | KeyLength=168 Mode=CBC
//   DESede | encrypt_cms_envelope        | EVP_des_ede3_cbc (argument of CMS_encrypt)   | KeyLength=168 Mode=CBC
//   DESede | default_legacy_cipher       | EVP_des_ede3_cbc via #define LEGACY_PEM_CIPHER (stretch: needs macro expansion) | KeyLength=168 Mode=CBC
// Expected NOT detected:
//   EVP_CIPHER_CTX_new / EVP_EncryptInit_ex / EVP_EncryptUpdate / EVP_CipherInit_ex | generic EVP plumbing, algorithm-agnostic
//   EVP_CIPHER_CTX_set_padding                                                      | generic plumbing

#include <openssl/cms.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/pkcs7.h>

#include <array>
#include <memory>
#include <vector>

#define LEGACY_PEM_CIPHER EVP_des_ede3_cbc()

namespace {

struct CtxDeleter
{
    void operator()(EVP_CIPHER_CTX *ctx) const { EVP_CIPHER_CTX_free(ctx); }
};
using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, CtxDeleter>;

int run(const EVP_CIPHER *cipher, const unsigned char *key, const unsigned char *iv,
        const std::vector<unsigned char> &in, std::vector<unsigned char> &out, int enc)
{
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (!ctx) {
        return 0;
    }
    if (EVP_CipherInit_ex(ctx.get(), cipher, nullptr, key, iv, enc) != 1) {
        return 0;
    }
    out.resize(in.size() + 8);
    int len = 0;
    int tail = 0;
    if (EVP_CipherUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size())) != 1) {
        return 0;
    }
    if (EVP_CipherFinal_ex(ctx.get(), out.data() + len, &tail) != 1) {
        return 0;
    }
    out.resize(len + tail);
    return 1;
}

} // namespace

int encrypt_cbc_3key(const unsigned char key[24], const unsigned char iv[8],
                     const std::vector<unsigned char> &in, std::vector<unsigned char> &out)
{
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    if (EVP_EncryptInit_ex(ctx.get(), EVP_des_ede3_cbc(), nullptr, key, iv) != 1) {
        return 0;
    }
    out.resize(in.size() + 8);
    int len = 0;
    int tail = 0;
    EVP_EncryptUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size()));
    EVP_EncryptFinal_ex(ctx.get(), out.data() + len, &tail);
    out.resize(len + tail);
    return 1;
}

int decrypt_ecb_3key(const unsigned char key[24], const std::vector<unsigned char> &in, std::vector<unsigned char> &out)
{
    return run(EVP_des_ede3_ecb(), key, nullptr, in, out, 0);
}

int encrypt_ecb_3key_short(const unsigned char key[24], const std::vector<unsigned char> &in, std::vector<unsigned char> &out)
{
    return run(EVP_des_ede3(), key, nullptr, in, out, 1);
}

int encrypt_cbc_2key(const unsigned char key[16], const unsigned char iv[8],
                     const std::vector<unsigned char> &in, std::vector<unsigned char> &out)
{
    return run(EVP_des_ede_cbc(), key, iv, in, out, 1);
}

int encrypt_ecb_2key(const unsigned char key[16], const std::vector<unsigned char> &in, std::vector<unsigned char> &out)
{
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    EVP_CipherInit_ex(ctx.get(), EVP_des_ede(), nullptr, key, nullptr, 1);
    EVP_CIPHER_CTX_set_padding(ctx.get(), 0);
    out = in;
    return 1;
}

int encrypt_ecb_2key_alias(const unsigned char key[16], const std::vector<unsigned char> &in, std::vector<unsigned char> &out)
{
    return run(EVP_des_ede_ecb(), key, nullptr, in, out, 1);
}

std::vector<const EVP_CIPHER *> stream_modes()
{
    std::vector<const EVP_CIPHER *> ciphers;
    ciphers.push_back(EVP_des_ede3_cfb64());
    ciphers.push_back(EVP_des_ede3_cfb());
    ciphers.push_back(EVP_des_ede3_cfb1());
    ciphers.push_back(EVP_des_ede3_cfb8());
    ciphers.push_back(EVP_des_ede3_ofb());
    ciphers.push_back(EVP_des_ede_cfb64());
    ciphers.push_back(EVP_des_ede_cfb());
    ciphers.push_back(EVP_des_ede_ofb());
    return ciphers;
}

int wrap_key(const unsigned char kek[24], const std::vector<unsigned char> &key, std::vector<unsigned char> &wrapped)
{
    CipherCtx ctx(EVP_CIPHER_CTX_new());
    EVP_CIPHER_CTX_set_flags(ctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (EVP_EncryptInit_ex(ctx.get(), EVP_des_ede3_wrap(), nullptr, kek, nullptr) != 1) {
        return 0;
    }
    wrapped.resize(key.size() + 16);
    int len = 0;
    EVP_EncryptUpdate(ctx.get(), wrapped.data(), &len, key.data(), static_cast<int>(key.size()));
    wrapped.resize(len);
    return 1;
}

using CipherGetter = const EVP_CIPHER *(*)();
constexpr CipherGetter kLegacyGetter = &EVP_des_ede3_cbc;
const std::array<CipherGetter, 2> kGetters{EVP_des_ede3_ecb, EVP_des_ede_cbc};

const EVP_CIPHER *pick_getter(size_t index)
{
    return index < kGetters.size() ? kGetters[index]() : kLegacyGetter();
}

class LegacyBox
{
public:
    LegacyBox()
        : cipher_(EVP_des_ede3_cbc())
    {
    }

    const EVP_CIPHER *cipher() const { return cipher_; }

private:
    const EVP_CIPHER *cipher_;
};

int write_encrypted_pem(BIO *out, EVP_PKEY *pkey, const char *pass)
{
    return PEM_write_bio_PrivateKey(out, pkey, EVP_des_ede3_cbc(), nullptr, 0, nullptr, const_cast<char *>(pass));
}

PKCS7 *encrypt_pkcs7_envelope(STACK_OF(X509) *recipients, BIO *in)
{
    return PKCS7_encrypt(recipients, in, EVP_des_ede3_cbc(), PKCS7_BINARY);
}

CMS_ContentInfo *encrypt_cms_envelope(STACK_OF(X509) *recipients, BIO *in)
{
    return CMS_encrypt(recipients, in, EVP_des_ede3_cbc(), CMS_BINARY);
}

const EVP_CIPHER *default_legacy_cipher()
{
    return LEGACY_PEM_CIPHER;
}
