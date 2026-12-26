// Expected EncryptionAlgorithm usages:
//   RC2 | open_cbc_128                | GCRY_CIPHER_RFC2268_128 (gcry_cipher_open, GCRY_CIPHER_MODE_CBC)       | KeyLength=128 Mode=CBC
//   RC2 | open_ecb_40                 | GCRY_CIPHER_RFC2268_40 (gcry_cipher_open, GCRY_CIPHER_MODE_ECB)        | KeyLength=40 Mode=ECB
//   RC2 | other_modes                 | GCRY_CIPHER_RFC2268_128 with GCRY_CIPHER_MODE_CFB / OFB / CTR          | Mode=CFB / OFB / CTR
//   RC2 | GcryCipher ctor             | GCRY_CIPHER_RFC2268_128 (member initializer + std::unique_ptr wrapper) | Mode=CBC
//   RC2 | by_name                     | gcry_cipher_map_name("RFC2268_128")                                     | KeyLength=128
//   RC2 | by_name_lower               | gcry_cipher_map_name("rfc2268_40") (case-insensitive)                   | KeyLength=40
//   RC2 | by_pkcs12_oid               | gcry_cipher_map_name("1.2.840.113549.1.12.1.6") (pbeWithSHA1And40BitRC2) | KeyLength=40 Mode=CBC
//   RC2 | by_pkcs12_oid               | gcry_cipher_map_name("oid.1.2.840.113549.1.12.1.5")                      | KeyLength=128 Mode=CBC
//   RC2 | cmac_rc2                    | GCRY_MAC_CMAC_RFC2268 (gcry_mac_open)                                    | KeyLength=128 (CMAC over RC2)
//   RC2 | cmac_rc2_by_name            | gcry_mac_map_name("CMAC_RFC2268")                                        | KeyLength=128 (CMAC over RC2)
//   RC2 | constexpr_algo              | GCRY_CIPHER_RFC2268_40 (constexpr int)                                   | KeyLength=40
// Expected NOT detected:
//   gcry_cipher_setkey / gcry_cipher_encrypt | algorithm-agnostic; the algorithm is fixed at gcry_cipher_open
//
// The 40/128 in the enum name is the RC2 EFFECTIVE key length; libgcrypt takes the effective bits from the key length
// passed to gcry_cipher_setkey (5..128 bytes) - there is no separate effective-bits control.

#include <gcrypt.h>

#include <memory>

namespace {

struct CipherCloser {
    void operator()(gcry_cipher_hd_t handle) const
    {
        gcry_cipher_close(handle);
    }
};

using CipherPtr = std::unique_ptr<gcry_cipher_handle, CipherCloser>;

}

gcry_cipher_hd_t open_cbc_128(const unsigned char key[16], const unsigned char iv[8])
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_cipher_open(&handle, GCRY_CIPHER_RFC2268_128, GCRY_CIPHER_MODE_CBC, 0);
    gcry_cipher_setkey(handle, key, 16);
    gcry_cipher_setiv(handle, iv, 8);
    return handle;
}

gcry_cipher_hd_t open_ecb_40(const unsigned char key[5])
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_cipher_open(&handle, GCRY_CIPHER_RFC2268_40, GCRY_CIPHER_MODE_ECB, GCRY_CIPHER_SECURE);
    gcry_cipher_setkey(handle, key, 5);
    return handle;
}

void other_modes(gcry_cipher_hd_t* handles)
{
    gcry_cipher_open(&handles[0], GCRY_CIPHER_RFC2268_128, GCRY_CIPHER_MODE_CFB, 0);
    gcry_cipher_open(&handles[1], GCRY_CIPHER_RFC2268_128, GCRY_CIPHER_MODE_OFB, 0);
    gcry_cipher_open(&handles[2], GCRY_CIPHER_RFC2268_128, GCRY_CIPHER_MODE_CTR, 0);
}

class GcryCipher {
public:
    GcryCipher() : algo_(GCRY_CIPHER_RFC2268_128)
    {
        gcry_cipher_hd_t handle = nullptr;
        gcry_cipher_open(&handle, algo_, GCRY_CIPHER_MODE_CBC, 0);
        handle_.reset(handle);
    }

private:
    int algo_;
    CipherPtr handle_;
};

int by_name()
{
    return gcry_cipher_map_name("RFC2268_128");
}

int by_name_lower()
{
    return gcry_cipher_map_name("rfc2268_40");
}

int by_pkcs12_oid(bool strong)
{
    if (strong) {
        return gcry_cipher_map_name("oid.1.2.840.113549.1.12.1.5");
    }
    return gcry_cipher_map_name("1.2.840.113549.1.12.1.6");
}

gcry_mac_hd_t cmac_rc2(const unsigned char key[16])
{
    gcry_mac_hd_t mac = nullptr;
    gcry_mac_open(&mac, GCRY_MAC_CMAC_RFC2268, 0, nullptr);
    gcry_mac_setkey(mac, key, 16);
    return mac;
}

int cmac_rc2_by_name()
{
    return gcry_mac_map_name("CMAC_RFC2268");
}

constexpr int kExportAlgo = GCRY_CIPHER_RFC2268_40;

int constexpr_algo()
{
    return kExportAlgo;
}
