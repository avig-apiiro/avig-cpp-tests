// libsodium 1.0.x: AES exists only as AES-256-GCM, through crypto_aead_aes256gcm_* (hardware-only: needs AES-NI/ARM crypto,
// check crypto_aead_aes256gcm_is_available() first). AES, key size (256) and mode (GCM) are all in the function name.
// Code normally includes the umbrella <sodium.h>, not <sodium/crypto_aead_aes256gcm.h>.
// Expected EncryptionAlgorithm usages:
//   AES | make_key                | crypto_aead_aes256gcm_keygen                    | KeyLength=256 Mode=GCM
//   AES | seal                    | crypto_aead_aes256gcm_encrypt                   | KeyLength=256 Mode=GCM
//   AES | open                    | crypto_aead_aes256gcm_decrypt                   | KeyLength=256 Mode=GCM
//   AES | seal_detached           | crypto_aead_aes256gcm_encrypt_detached          | KeyLength=256 Mode=GCM
//   AES | open_detached           | crypto_aead_aes256gcm_decrypt_detached          | KeyLength=256 Mode=GCM
//   AES | PrecomputedGcm::PrecomputedGcm | crypto_aead_aes256gcm_beforenm         | KeyLength=256 Mode=GCM
//   AES | PrecomputedGcm::seal    | crypto_aead_aes256gcm_encrypt_afternm           | KeyLength=256 Mode=GCM
//   AES | PrecomputedGcm::open    | crypto_aead_aes256gcm_decrypt_afternm           | KeyLength=256 Mode=GCM
//   AES | PrecomputedGcm::seal_detached | crypto_aead_aes256gcm_encrypt_detached_afternm | KeyLength=256 Mode=GCM
//   AES | PrecomputedGcm::open_detached | crypto_aead_aes256gcm_decrypt_detached_afternm | KeyLength=256 Mode=GCM
//   AES | kSeal                   | crypto_aead_aes256gcm_encrypt                   | KeyLength=256 Mode=GCM (function pointer, no call)
// Expected NOT detected:
//   crypto_aead_aes256gcm_is_available | CPU capability probe, no encryption
//   crypto_aead_aes256gcm_KEYBYTES / _NPUBBYTES / _ABYTES / crypto_aead_aes256gcm_keybytes() | size constants/getters
//   crypto_aead_aes256gcm_state | state type alone (the beforenm call next to it is the signal)
//   sodium_init | library init

#include <sodium.h>

#include <array>
#include <stdexcept>
#include <vector>

using Key = std::array<unsigned char, crypto_aead_aes256gcm_KEYBYTES>;
using Nonce = std::array<unsigned char, crypto_aead_aes256gcm_NPUBBYTES>;

using SealFn = int (*)(unsigned char*, unsigned long long*, const unsigned char*, unsigned long long,
                       const unsigned char*, unsigned long long, const unsigned char*, const unsigned char*,
                       const unsigned char*);
static const SealFn kSeal = crypto_aead_aes256gcm_encrypt;

static void require_aes()
{
    if (sodium_init() < 0 || !crypto_aead_aes256gcm_is_available()) {
        throw std::runtime_error("AES-256-GCM not available on this CPU");
    }
}

Key make_key()
{
    require_aes();
    Key k{};
    crypto_aead_aes256gcm_keygen(k.data());
    return k;
}

std::vector<unsigned char> seal(const Key& k, const Nonce& n, const std::vector<unsigned char>& pt,
                                const std::vector<unsigned char>& ad)
{
    std::vector<unsigned char> ct(pt.size() + crypto_aead_aes256gcm_ABYTES);
    unsigned long long ctLen = 0;
    crypto_aead_aes256gcm_encrypt(ct.data(), &ctLen, pt.data(), pt.size(), ad.data(), ad.size(), nullptr, n.data(),
                                  k.data());
    ct.resize(ctLen);
    return ct;
}

bool open(const Key& k, const Nonce& n, const std::vector<unsigned char>& ct, std::vector<unsigned char>& pt)
{
    pt.resize(ct.size());
    unsigned long long ptLen = 0;
    if (crypto_aead_aes256gcm_decrypt(pt.data(), &ptLen, nullptr, ct.data(), ct.size(), nullptr, 0, n.data(),
                                      k.data()) != 0) {
        return false;
    }
    pt.resize(ptLen);
    return true;
}

void seal_detached(const Key& k, const Nonce& n, const unsigned char* pt, size_t len, unsigned char* ct,
                   unsigned char mac[crypto_aead_aes256gcm_ABYTES])
{
    unsigned long long macLen = 0;
    crypto_aead_aes256gcm_encrypt_detached(ct, mac, &macLen, pt, len, nullptr, 0, nullptr, n.data(), k.data());
}

bool open_detached(const Key& k, const Nonce& n, const unsigned char* ct, size_t len, const unsigned char* mac,
                   unsigned char* pt)
{
    return crypto_aead_aes256gcm_decrypt_detached(pt, nullptr, ct, len, mac, nullptr, 0, n.data(), k.data()) == 0;
}

class PrecomputedGcm {
public:
    explicit PrecomputedGcm(const Key& k) { crypto_aead_aes256gcm_beforenm(&state_, k.data()); }

    std::vector<unsigned char> seal(const Nonce& n, const std::vector<unsigned char>& pt) const
    {
        std::vector<unsigned char> ct(pt.size() + crypto_aead_aes256gcm_ABYTES);
        unsigned long long ctLen = 0;
        crypto_aead_aes256gcm_encrypt_afternm(ct.data(), &ctLen, pt.data(), pt.size(), nullptr, 0, nullptr, n.data(),
                                              &state_);
        ct.resize(ctLen);
        return ct;
    }

    bool open(const Nonce& n, const std::vector<unsigned char>& ct, std::vector<unsigned char>& pt) const
    {
        pt.resize(ct.size());
        unsigned long long ptLen = 0;
        return crypto_aead_aes256gcm_decrypt_afternm(pt.data(), &ptLen, nullptr, ct.data(), ct.size(), nullptr, 0,
                                                     n.data(), &state_) == 0;
    }

    void seal_detached(const Nonce& n, const unsigned char* pt, size_t len, unsigned char* ct, unsigned char* mac) const
    {
        unsigned long long macLen = 0;
        crypto_aead_aes256gcm_encrypt_detached_afternm(ct, mac, &macLen, pt, len, nullptr, 0, nullptr, n.data(),
                                                       &state_);
    }

    bool open_detached(const Nonce& n, const unsigned char* ct, size_t len, const unsigned char* mac,
                       unsigned char* pt) const
    {
        return crypto_aead_aes256gcm_decrypt_detached_afternm(pt, nullptr, ct, len, mac, nullptr, 0, n.data(),
                                                              &state_) == 0;
    }

private:
    crypto_aead_aes256gcm_state state_{};
};

int seal_via_pointer(unsigned char* c, unsigned long long* clen, const unsigned char* m, unsigned long long mlen,
                     const Nonce& n, const Key& k)
{
    return kSeal(c, clen, m, mlen, nullptr, 0, nullptr, n.data(), k.data());
}
