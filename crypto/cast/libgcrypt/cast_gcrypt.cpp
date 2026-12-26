// libgcrypt CAST5 (gcrypt.h). CAST5 is named only by the enum constant GCRY_CIPHER_CAST5 (value 3), by the
// case-insensitive name "CAST5" passed to gcry_cipher_map_name (no aliases, no OIDs), or for CMAC by
// GCRY_MAC_CMAC_CAST5 / "CMAC_CAST5". libgcrypt's CAST5 accepts only 16-byte keys (KeyLength=128 always); the mode is the
// GCRY_CIPHER_MODE_* argument. libgcrypt has no CAST-256. GnuPG/OpenPGP C++ code is the typical user.
//
// Expected EncryptionAlgorithm usages:
//   CAST | open_cbc                     | gcry_cipher_open(&h, GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CBC, 0)      | Mode=CBC KeyLength=128
//   CAST | open_cbc_cts                 | gcry_cipher_open(&h, GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CBC, GCRY_CIPHER_CBC_CTS) | Mode=CBC-CTS
//   CAST | open_modes                   | gcry_cipher_open(..., GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_ECB, 0)      | Mode=ECB
//   CAST | open_modes                   | gcry_cipher_open(..., GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CFB, 0)      | Mode=CFB
//   CAST | open_modes                   | gcry_cipher_open(..., GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CFB8, 0)     | Mode=CFB8
//   CAST | open_modes                   | gcry_cipher_open(..., GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_OFB, 0)      | Mode=OFB
//   CAST | open_modes                   | gcry_cipher_open(..., GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CTR, 0)      | Mode=CTR
//   CAST | open_modes                   | gcry_cipher_open(..., GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_EAX, 0)      | Mode=EAX
//   CAST | open_by_name                 | gcry_cipher_map_name("CAST5")                                         | (algorithm only)
//   CAST | open_by_name_lowercase       | gcry_cipher_map_name("cast5")                                         | (case-insensitive)
//   CAST | cmac                         | gcry_mac_open(&m, GCRY_MAC_CMAC_CAST5, 0, nullptr)                    | CryptoFunction=MAC
//   CAST | cmac_by_name                 | gcry_mac_map_name("CMAC_CAST5")                                       | CryptoFunction=MAC
//   CAST | algorithm_in_constant        | constexpr int kOpenPgpCipher = GCRY_CIPHER_CAST5 (passed later)        | (constant reference; stretch: data flow)
//   CAST | key_length_query             | gcry_cipher_get_algo_keylen(GCRY_CIPHER_CAST5)                         | (reference only; judgement call)
//   CAST | GcryCast::GcryCast           | gcry_cipher_open into a std::unique_ptr with custom deleter            | Mode=CBC
// Expected NOT detected:
//   gcry_cipher_setkey / gcry_cipher_setiv / gcry_cipher_encrypt / gcry_cipher_close | algorithm-agnostic
//   static_cast<size_t> / reinterpret_cast<const unsigned char *>                    | C++ cast operators

#include <gcrypt.h>

#include <memory>
#include <string>
#include <type_traits>
#include <vector>

gcry_error_t open_cbc(gcry_cipher_hd_t *h, const unsigned char key[16], const unsigned char iv[8])
{
    gcry_error_t err = gcry_cipher_open(h, GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CBC, 0);
    if (err != 0) {
        return err;
    }
    gcry_cipher_setkey(*h, key, 16);
    return gcry_cipher_setiv(*h, iv, 8);
}

gcry_error_t open_cbc_cts(gcry_cipher_hd_t *h)
{
    return gcry_cipher_open(h, GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CBC, GCRY_CIPHER_CBC_CTS);
}

void open_modes(gcry_cipher_hd_t h[6])
{
    gcry_cipher_open(&h[0], GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_ECB, 0);
    gcry_cipher_open(&h[1], GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CFB, 0);
    gcry_cipher_open(&h[2], GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CFB8, 0);
    gcry_cipher_open(&h[3], GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_OFB, 0);
    gcry_cipher_open(&h[4], GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CTR, 0);
    gcry_cipher_open(&h[5], GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_EAX, 0);
}

gcry_error_t open_by_name(gcry_cipher_hd_t *h)
{
    int algo = gcry_cipher_map_name("CAST5");
    return gcry_cipher_open(h, algo, GCRY_CIPHER_MODE_CFB, 0);
}

int open_by_name_lowercase()
{
    return gcry_cipher_map_name("cast5");
}

gcry_error_t cmac(const unsigned char key[16], const std::string &msg, unsigned char tag[8])
{
    gcry_mac_hd_t m = nullptr;
    gcry_error_t err = gcry_mac_open(&m, GCRY_MAC_CMAC_CAST5, 0, nullptr);
    if (err != 0) {
        return err;
    }
    gcry_mac_setkey(m, key, 16);
    gcry_mac_write(m, msg.data(), msg.size());
    size_t len = 8;
    err = gcry_mac_read(m, tag, &len);
    gcry_mac_close(m);
    return err;
}

int cmac_by_name()
{
    return gcry_mac_map_name("CMAC_CAST5");
}

constexpr int kOpenPgpCipher = GCRY_CIPHER_CAST5;

gcry_error_t algorithm_in_constant(gcry_cipher_hd_t *h)
{
    return gcry_cipher_open(h, kOpenPgpCipher, GCRY_CIPHER_MODE_CFB, GCRY_CIPHER_ENABLE_SYNC);
}

size_t key_length_query()
{
    return gcry_cipher_get_algo_keylen(GCRY_CIPHER_CAST5);
}

struct CipherCloser {
    void operator()(gcry_cipher_hd_t h) const { gcry_cipher_close(h); }
};

class GcryCast {
public:
    explicit GcryCast(const std::string &key)
    {
        gcry_cipher_hd_t raw = nullptr;
        gcry_cipher_open(&raw, GCRY_CIPHER_CAST5, GCRY_CIPHER_MODE_CBC, 0);
        handle_.reset(raw);
        gcry_cipher_setkey(handle_.get(), reinterpret_cast<const unsigned char *>(key.data()),
                           static_cast<size_t>(key.size()));
    }

    std::vector<unsigned char> seal(std::vector<unsigned char> padded, const unsigned char iv[8])
    {
        gcry_cipher_setiv(handle_.get(), iv, 8);
        gcry_cipher_encrypt(handle_.get(), padded.data(), padded.size(), nullptr, 0);
        return padded;
    }

private:
    std::unique_ptr<std::remove_pointer_t<gcry_cipher_hd_t>, CipherCloser> handle_;
};
