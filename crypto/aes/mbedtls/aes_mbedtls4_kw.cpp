// Mbed TLS 4.x / TF-PSA-Crypto 1.x: <mbedtls/nist_kw.h> stays public but its API changed to take a PSA key id.
// AES is named by PSA_KEY_TYPE_AES on the KEK; mbedtls_nist_kw_wrap itself is cipher-agnostic.
// Expected EncryptionAlgorithm usages:
//   AES | wrap_with_psa_kek       | psa_set_key_type PSA_KEY_TYPE_AES | KeyLength=256 Mode=KW / KWP (MBEDTLS_KW_MODE_KW, MBEDTLS_KW_MODE_KWP)
// Expected NOT detected:
//   mbedtls_nist_kw_wrap / mbedtls_nist_kw_unwrap | cipher-agnostic (4.x signature: psa key id first)

#include <psa/crypto.h>
// psa/crypto.h first: TF-PSA-Crypto 1.3.0 nist_kw.h uses size_t without including a header that defines it.
#include <mbedtls/nist_kw.h>

#include <cstddef>
#include <cstdint>
#include <vector>

std::vector<uint8_t> wrap_with_psa_kek(const uint8_t kek[32], const uint8_t* cek, size_t n, bool padded)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_key_id_t id = 0;
    psa_import_key(&attr, kek, 32, &id);

    std::vector<uint8_t> out(n + 16);
    size_t outLen = 0;
    mbedtls_nist_kw_wrap(id, padded ? MBEDTLS_KW_MODE_KWP : MBEDTLS_KW_MODE_KW, cek, n, out.data(), out.size(), &outLen);
    psa_destroy_key(id);
    out.resize(outLen);
    return out;
}
