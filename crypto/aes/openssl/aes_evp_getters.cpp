// OpenSSL 1.1.1 / 3.x / 4.x EVP high-level API, AES named by the getter symbol itself: EVP_aes_<bits>_<mode>().
// Same names exist in LibreSSL, BoringSSL (subset) and wolfSSL's OpenSSL compat layer (<wolfssl/openssl/evp.h>).
// Expected EncryptionAlgorithm usages:
//   AES | encrypt_cbc                 | EVP_aes_256_cbc                  | KeyLength=256 Mode=CBC Padding=PKCS7
//   AES | encrypt_ecb_nopad           | EVP_aes_128_ecb                  | KeyLength=128 Mode=ECB Padding=None (EVP_CIPHER_CTX_set_padding(ctx, 0))
//   AES | seal_gcm                    | EVP_aes_256_gcm                  | KeyLength=256 Mode=GCM
//   AES | seal_ccm                    | EVP_aes_128_ccm                  | KeyLength=128 Mode=CCM
//   AES | seal_ocb                    | EVP_aes_192_ocb                  | KeyLength=192 Mode=OCB
//   AES | ctr_stream                  | EVP_aes_192_ctr                  | KeyLength=192 Mode=CTR
//   AES | cfb_variants                | EVP_aes_128_cfb                  | KeyLength=128 Mode=CFB
//   AES | cfb_variants                | EVP_aes_128_cfb1                 | KeyLength=128 Mode=CFB1
//   AES | cfb_variants                | EVP_aes_192_cfb8                 | KeyLength=192 Mode=CFB8
//   AES | cfb_variants                | EVP_aes_256_cfb128               | KeyLength=256 Mode=CFB
//   AES | ofb_stream                  | EVP_aes_256_ofb                  | KeyLength=256 Mode=OFB
//   AES | disk_sector_xts             | EVP_aes_256_xts                  | KeyLength=256 Mode=XTS (two 256-bit keys, 64-byte key buffer)
//   AES | disk_sector_xts             | EVP_aes_128_xts                  | KeyLength=128 Mode=XTS
//   AES | wrap_key                    | EVP_aes_256_wrap                 | KeyLength=256 Mode=KW
//   AES | wrap_key                    | EVP_aes_192_wrap_pad             | KeyLength=192 Mode=KWP
//   AES | stitched_tls_cipher         | EVP_aes_128_cbc_hmac_sha256      | KeyLength=128 Mode=CBC (stitched AES-CBC + HMAC-SHA256)
//   AES | stitched_tls_cipher         | EVP_aes_256_cbc_hmac_sha1        | KeyLength=256 Mode=CBC (stitched AES-CBC + HMAC-SHA1)
//   AES | pick_gcm_by_key_size        | EVP_aes_128_gcm                  | KeyLength=128 Mode=GCM (ternary branch)
//   AES | pick_gcm_by_key_size        | EVP_aes_192_gcm                  | KeyLength=192 Mode=GCM (ternary branch)
//   AES | pick_gcm_by_key_size        | EVP_aes_256_gcm                  | KeyLength=256 Mode=GCM (ternary branch)
//   AES | kDefaultCipherGetter        | EVP_aes_256_ctr                  | KeyLength=256 Mode=CTR (function pointer, no call parentheses)
//   AES | kCbcGetters[]               | EVP_aes_128_cbc / EVP_aes_192_cbc | KeyLength=128 / 192 Mode=CBC (array of function pointers)
//   AES | APP_CIPHER macro use        | EVP_aes_256_cbc                  | KeyLength=256 Mode=CBC (symbol reached through a macro)
//   AES | CipherCtx::init             | EVP_aes_128_gcm                  | KeyLength=128 Mode=GCM (unique_ptr<EVP_CIPHER_CTX> wrapper, auto)
//   AES | cmac_legacy                 | EVP_aes_128_cbc                  | KeyLength=128 Mode=CBC CryptoFunction=MAC (AES-CMAC)
// Expected NOT detected:
//   EVP_CIPHER_CTX_new / EVP_EncryptInit_ex / EVP_EncryptUpdate / EVP_CIPHER_CTX_ctrl | cipher-agnostic, AES only via the getter argument
//   EVP_CTRL_GCM_SET_IVLEN / EVP_CTRL_AEAD_GET_TAG | mode-specific ctrl constants, not an algorithm choice
//   EVP_CIPHER_get_key_length | introspection, no algorithm named

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/cmac.h>
#include <openssl/evp.h>

#include <memory>
#include <span>
#include <stdexcept>
#include <vector>

#define APP_CIPHER EVP_aes_256_cbc()

using CipherGetter = const EVP_CIPHER* (*)();

static const CipherGetter kDefaultCipherGetter = EVP_aes_256_ctr;
static const CipherGetter kCbcGetters[] = {EVP_aes_128_cbc, EVP_aes_192_cbc};

struct CipherCtxDeleter {
    void operator()(EVP_CIPHER_CTX* ctx) const { EVP_CIPHER_CTX_free(ctx); }
};
using CipherCtxPtr = std::unique_ptr<EVP_CIPHER_CTX, CipherCtxDeleter>;

static std::vector<unsigned char> run(const EVP_CIPHER* cipher, std::span<const unsigned char> key,
                                      std::span<const unsigned char> iv, std::span<const unsigned char> in,
                                      bool pad = true)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    if (!EVP_EncryptInit_ex(ctx.get(), cipher, nullptr, key.data(), iv.empty() ? nullptr : iv.data())) {
        throw std::runtime_error("init");
    }
    if (!pad) {
        EVP_CIPHER_CTX_set_padding(ctx.get(), 0);
    }
    std::vector<unsigned char> out(in.size() + EVP_MAX_BLOCK_LENGTH);
    int len = 0;
    int total = 0;
    EVP_EncryptUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size()));
    total = len;
    EVP_EncryptFinal_ex(ctx.get(), out.data() + total, &len);
    out.resize(total + len);
    return out;
}

std::vector<unsigned char> encrypt_cbc(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                       std::span<const unsigned char> pt)
{
    return run(EVP_aes_256_cbc(), key, iv, pt);
}

std::vector<unsigned char> encrypt_ecb_nopad(std::span<const unsigned char> key, std::span<const unsigned char> pt)
{
    return run(EVP_aes_128_ecb(), key, {}, pt, false);
}

std::vector<unsigned char> seal_gcm(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                    std::span<const unsigned char> aad, std::span<const unsigned char> pt,
                                    unsigned char tag[16])
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(iv.size()), nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), iv.data());
    int len = 0;
    EVP_EncryptUpdate(ctx, nullptr, &len, aad.data(), static_cast<int>(aad.size()));
    std::vector<unsigned char> ct(pt.size());
    EVP_EncryptUpdate(ctx, ct.data(), &len, pt.data(), static_cast<int>(pt.size()));
    EVP_EncryptFinal_ex(ctx, ct.data() + len, &len);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ct;
}

std::vector<unsigned char> seal_ccm(std::span<const unsigned char> key, std::span<const unsigned char> nonce,
                                    std::span<const unsigned char> pt, unsigned char tag[16])
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ccm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_SET_TAG, 16, nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(), nonce.data());
    int len = 0;
    EVP_EncryptUpdate(ctx, nullptr, &len, nullptr, static_cast<int>(pt.size()));
    std::vector<unsigned char> ct(pt.size());
    EVP_EncryptUpdate(ctx, ct.data(), &len, pt.data(), static_cast<int>(pt.size()));
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_CCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);
    return ct;
}

std::vector<unsigned char> seal_ocb(std::span<const unsigned char> key, std::span<const unsigned char> nonce,
                                    std::span<const unsigned char> pt)
{
    return run(EVP_aes_192_ocb(), key, nonce, pt);
}

std::vector<unsigned char> ctr_stream(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                      std::span<const unsigned char> pt)
{
    return run(EVP_aes_192_ctr(), key, iv, pt);
}

void cfb_variants(std::span<const unsigned char> key16, std::span<const unsigned char> key24,
                  std::span<const unsigned char> key32, std::span<const unsigned char> iv,
                  std::span<const unsigned char> pt)
{
    run(EVP_aes_128_cfb(), key16, iv, pt);
    run(EVP_aes_128_cfb1(), key16, iv, pt);
    run(EVP_aes_192_cfb8(), key24, iv, pt);
    run(EVP_aes_256_cfb128(), key32, iv, pt);
}

std::vector<unsigned char> ofb_stream(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                      std::span<const unsigned char> pt)
{
    return run(EVP_aes_256_ofb(), key, iv, pt);
}

std::vector<unsigned char> disk_sector_xts(std::span<const unsigned char> key, std::span<const unsigned char> tweak,
                                           std::span<const unsigned char> sector)
{
    const EVP_CIPHER* xts = key.size() == 64 ? EVP_aes_256_xts() : EVP_aes_128_xts();
    return run(xts, key, tweak, sector, false);
}

std::vector<unsigned char> wrap_key(std::span<const unsigned char> kek, std::span<const unsigned char> cek,
                                    bool padded)
{
    CipherCtxPtr ctx(EVP_CIPHER_CTX_new());
    EVP_CIPHER_CTX_set_flags(ctx.get(), EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
    if (padded) {
        EVP_EncryptInit_ex(ctx.get(), EVP_aes_192_wrap_pad(), nullptr, kek.data(), nullptr);
    } else {
        EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_wrap(), nullptr, kek.data(), nullptr);
    }
    std::vector<unsigned char> out(cek.size() + 16);
    int len = 0;
    EVP_EncryptUpdate(ctx.get(), out.data(), &len, cek.data(), static_cast<int>(cek.size()));
    out.resize(len);
    return out;
}

const EVP_CIPHER* stitched_tls_cipher(bool sha256)
{
    if (sha256) {
        return EVP_aes_128_cbc_hmac_sha256();
    }
    return EVP_aes_256_cbc_hmac_sha1();
}

const EVP_CIPHER* pick_gcm_by_key_size(size_t keyBytes)
{
    return keyBytes == 16 ? EVP_aes_128_gcm() : keyBytes == 24 ? EVP_aes_192_gcm() : EVP_aes_256_gcm();
}

std::vector<unsigned char> default_cipher(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                          std::span<const unsigned char> pt)
{
    return run(kDefaultCipherGetter(), key, iv, pt);
}

std::vector<unsigned char> cbc_by_index(int i, std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                        std::span<const unsigned char> pt)
{
    return run(kCbcGetters[i](), key, iv, pt);
}

std::vector<unsigned char> encrypt_with_macro(std::span<const unsigned char> key, std::span<const unsigned char> iv,
                                              std::span<const unsigned char> pt)
{
    return run(APP_CIPHER, key, iv, pt);
}

class CipherCtx {
public:
    void init(std::span<const unsigned char> key, std::span<const unsigned char> iv)
    {
        auto cipher = EVP_aes_128_gcm();
        ctx_.reset(EVP_CIPHER_CTX_new());
        EVP_EncryptInit_ex(ctx_.get(), cipher, nullptr, key.data(), iv.data());
        keyLength_ = EVP_CIPHER_get_key_length(cipher);
    }

private:
    CipherCtxPtr ctx_;
    int keyLength_ = 0;
};

// CMAC_* is deprecated in 3.0 but still shipped; AES is named by the EVP getter argument.
std::vector<unsigned char> cmac_legacy(std::span<const unsigned char> key, std::span<const unsigned char> msg)
{
    CMAC_CTX* ctx = CMAC_CTX_new();
    CMAC_Init(ctx, key.data(), key.size(), EVP_aes_128_cbc(), nullptr);
    CMAC_Update(ctx, msg.data(), msg.size());
    std::vector<unsigned char> mac(16);
    size_t macLen = 0;
    CMAC_Final(ctx, mac.data(), &macLen);
    CMAC_CTX_free(ctx);
    return mac;
}
