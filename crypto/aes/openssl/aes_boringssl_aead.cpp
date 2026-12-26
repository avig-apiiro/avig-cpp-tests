// BoringSSL (Chromium, gRPC, Android, Envoy) and LibreSSL: EVP_AEAD API in <openssl/aead.h>; AES named by the getter.
// BoringSSL has no EVP_CIPHER_fetch and no EVP_aes_*_ccm/ocb/wrap getters; it adds AES_ctr128_encrypt and AES_wrap_key_padded.
// Expected EncryptionAlgorithm usages:
//   AES | seal_aes_gcm           | EVP_aead_aes_256_gcm            | KeyLength=256 Mode=GCM
//   AES | seal_aes_gcm           | EVP_aead_aes_128_gcm            | KeyLength=128 Mode=GCM
//   AES | AeadBox::AeadBox       | EVP_aead_aes_256_gcm_siv        | KeyLength=256 Mode=GCM-SIV (bssl::ScopedEVP_AEAD_CTX)
//   AES | open_randnonce         | EVP_aead_aes_128_gcm_randnonce  | KeyLength=128 Mode=GCM
//   AES | tls_aeads              | EVP_aead_aes_128_gcm_tls13      | KeyLength=128 Mode=GCM
//   AES | tls_aeads              | EVP_aead_aes_256_gcm_tls12      | KeyLength=256 Mode=GCM
//   AES | tls_aeads              | EVP_aead_aes_128_ctr_hmac_sha256 | KeyLength=128 Mode=CTR (AES-CTR + HMAC-SHA256)
//   AES | tls_aeads              | EVP_aead_aes_256_eax            | KeyLength=256 Mode=EAX
//   AES | tls_aeads              | EVP_aead_aes_128_ccm_bluetooth  | KeyLength=128 Mode=CCM
//   AES | owned_ctx              | EVP_aead_aes_192_gcm            | KeyLength=192 Mode=GCM (bssl::UniquePtr<EVP_AEAD_CTX>)
//   AES | boring_ctr             | AES_set_encrypt_key             | KeyLength=256
//   AES | boring_ctr             | AES_ctr128_encrypt              | Mode=CTR
//   AES | boring_wrap_pad        | AES_set_encrypt_key             | KeyLength=128
//   AES | boring_wrap_pad        | AES_wrap_key_padded             | Mode=KWP
// Expected NOT detected:
//   EVP_AEAD_CTX_new / EVP_AEAD_CTX_init / EVP_AEAD_CTX_seal / EVP_AEAD_CTX_open | AEAD-agnostic; AES only via the getter argument
//   EVP_AEAD_key_length / EVP_AEAD_nonce_length | introspection

#include <openssl/aead.h>
#include <openssl/aes.h>

#include <span>
#include <vector>

std::vector<uint8_t> seal_aes_gcm(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                                  std::span<const uint8_t> pt, std::span<const uint8_t> ad)
{
    const EVP_AEAD* aead = key.size() == 32 ? EVP_aead_aes_256_gcm() : EVP_aead_aes_128_gcm();
    EVP_AEAD_CTX* ctx = EVP_AEAD_CTX_new(aead, key.data(), key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH);
    std::vector<uint8_t> out(pt.size() + EVP_AEAD_max_overhead(aead));
    size_t outLen = 0;
    EVP_AEAD_CTX_seal(ctx, out.data(), &outLen, out.size(), nonce.data(), nonce.size(), pt.data(), pt.size(),
                      ad.data(), ad.size());
    EVP_AEAD_CTX_free(ctx);
    out.resize(outLen);
    return out;
}

class AeadBox {
public:
    explicit AeadBox(std::span<const uint8_t> key)
    {
        EVP_AEAD_CTX_init(ctx_.get(), EVP_aead_aes_256_gcm_siv(), key.data(), key.size(),
                          EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr);
    }

    size_t nonce_length() const { return EVP_AEAD_nonce_length(EVP_AEAD_CTX_aead(ctx_.get())); }

private:
    bssl::ScopedEVP_AEAD_CTX ctx_;
};

bool open_randnonce(std::span<const uint8_t> key, std::span<const uint8_t> ct, std::vector<uint8_t>& out)
{
    bssl::ScopedEVP_AEAD_CTX ctx;
    if (!EVP_AEAD_CTX_init(ctx.get(), EVP_aead_aes_128_gcm_randnonce(), key.data(), key.size(),
                           EVP_AEAD_DEFAULT_TAG_LENGTH, nullptr)) {
        return false;
    }
    out.resize(ct.size());
    size_t outLen = 0;
    return EVP_AEAD_CTX_open(ctx.get(), out.data(), &outLen, out.size(), nullptr, 0, ct.data(), ct.size(), nullptr, 0);
}

std::vector<const EVP_AEAD*> tls_aeads()
{
    return {EVP_aead_aes_128_gcm_tls13(), EVP_aead_aes_256_gcm_tls12(), EVP_aead_aes_128_ctr_hmac_sha256(),
            EVP_aead_aes_256_eax(), EVP_aead_aes_128_ccm_bluetooth()};
}

bssl::UniquePtr<EVP_AEAD_CTX> owned_ctx(std::span<const uint8_t> key)
{
    return bssl::UniquePtr<EVP_AEAD_CTX>(
        EVP_AEAD_CTX_new(EVP_aead_aes_192_gcm(), key.data(), key.size(), EVP_AEAD_DEFAULT_TAG_LENGTH));
}

void boring_ctr(const uint8_t key[32], uint8_t iv[AES_BLOCK_SIZE], std::span<const uint8_t> in, std::span<uint8_t> out)
{
    AES_KEY k;
    AES_set_encrypt_key(key, 256, &k);
    uint8_t ecount[AES_BLOCK_SIZE] = {};
    unsigned int num = 0;
    AES_ctr128_encrypt(in.data(), out.data(), in.size(), &k, iv, ecount, &num);
}

std::vector<uint8_t> boring_wrap_pad(const uint8_t kek[16], std::span<const uint8_t> cek)
{
    AES_KEY k;
    AES_set_encrypt_key(kek, 128, &k);
    std::vector<uint8_t> out(cek.size() + 15);
    size_t outLen = 0;
    AES_wrap_key_padded(&k, out.data(), &outLen, out.size(), cek.data(), cek.size());
    out.resize(outLen);
    return out;
}
