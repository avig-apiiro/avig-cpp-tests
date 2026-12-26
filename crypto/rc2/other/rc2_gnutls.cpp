// GnuTLS exposes only 40-bit RC2-CBC (GNUTLS_CIPHER_RC2_40_CBC, name "RC2-40") and the PKCS#12 RC2-40 PBE schema.
// Expected EncryptionAlgorithm usages:
//   RC2 | init_rc2_40             | GNUTLS_CIPHER_RC2_40_CBC (gnutls_cipher_init)                   | KeyLength=40 Mode=CBC
//   RC2 | by_name                 | gnutls_cipher_get_id("RC2-40") (case-insensitive)               | KeyLength=40 Mode=CBC
//   RC2 | export_pkcs8_rc2_40     | GNUTLS_PKCS_PKCS12_RC2_40 (gnutls_x509_privkey_export_pkcs8)     | KeyLength=40 Mode=CBC (PKCS#12 PBE)
//   RC2 | encrypt_bag_rc2_40      | GNUTLS_PKCS_USE_PKCS12_RC2_40 (gnutls_pkcs12_bag_encrypt)        | KeyLength=40 Mode=CBC (PKCS#12 PBE)
//   RC2 | legacy_pkcs8_flag       | GNUTLS_PKCS8_USE_PKCS12_RC2_40                                   | KeyLength=40 Mode=CBC (PKCS#12 PBE)
// Expected NOT detected:
//   GNUTLS_CIPHER_ARCFOUR_128 / GNUTLS_CIPHER_ARCFOUR_40 | RC4
//   GNUTLS_PKCS_PKCS12_ARCFOUR                           | PKCS#12 PBE with RC4

#include <gnutls/crypto.h>
#include <gnutls/gnutls.h>
#include <gnutls/pkcs12.h>
#include <gnutls/x509.h>

#include <cstddef>

gnutls_cipher_hd_t init_rc2_40(gnutls_datum_t* key, gnutls_datum_t* iv)
{
    gnutls_cipher_hd_t handle = nullptr;
    gnutls_cipher_init(&handle, GNUTLS_CIPHER_RC2_40_CBC, key, iv);
    return handle;
}

gnutls_cipher_algorithm_t by_name()
{
    return gnutls_cipher_get_id("RC2-40");
}

int export_pkcs8_rc2_40(gnutls_x509_privkey_t key, const char* pass, void* out, size_t* outSize)
{
    return gnutls_x509_privkey_export_pkcs8(key, GNUTLS_X509_FMT_PEM, pass, GNUTLS_PKCS_PKCS12_RC2_40, out, outSize);
}

int encrypt_bag_rc2_40(gnutls_pkcs12_bag_t bag, const char* pass)
{
    return gnutls_pkcs12_bag_encrypt(bag, pass, GNUTLS_PKCS_USE_PKCS12_RC2_40);
}

unsigned legacy_pkcs8_flag()
{
    return GNUTLS_PKCS8_USE_PKCS12_RC2_40;
}

void not_rc2_arcfour(gnutls_datum_t* key)
{
    gnutls_cipher_hd_t handle = nullptr;
    gnutls_cipher_init(&handle, GNUTLS_CIPHER_ARCFOUR_128, key, nullptr);
    gnutls_cipher_init(&handle, GNUTLS_CIPHER_ARCFOUR_40, key, nullptr);
    unsigned flag = GNUTLS_PKCS_PKCS12_ARCFOUR;
    (void)flag;
}
