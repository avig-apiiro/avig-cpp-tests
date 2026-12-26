// Mbed TLS 2.28 LTS (the last line with ARC4; 3.0 removed arc4.h, MBEDTLS_CIPHER_ARC4_128 and the RC4 PSA support).
// The algorithm is named by symbols: the mbedtls_arc4_* functions / mbedtls_arc4_context type (mbedtls/arc4.h), the
// enum constants MBEDTLS_CIPHER_ARC4_128 / MBEDTLS_CIPHER_ID_ARC4 (mbedtls/cipher.h), the PSA key type
// PSA_KEY_TYPE_ARC4 (psa/crypto.h), and the deprecated PSA_ALG_ARC4 alias of PSA_ALG_STREAM_CIPHER. By string, only
// mbedtls_cipher_info_from_string("ARC4-128") (exact, case-sensitive strcmp). Key length: the keylen argument of
// mbedtls_arc4_setup (bytes), 128 in the generic cipher layer (the only ARC4 cipher type), or the PSA key bits.
//
// Expected EncryptionAlgorithm usages:
//   RC4 | Arc4Stream                   | mbedtls_arc4_init / mbedtls_arc4_setup / mbedtls_arc4_crypt / mbedtls_arc4_free | KeyLength=128 (16-byte key)
//   RC4 | arc4_one_shot                | mbedtls_arc4_setup                                 | KeyLength=runtime (key_len bytes)
//   RC4 | cipher_layer_by_type         | MBEDTLS_CIPHER_ARC4_128 (argument of mbedtls_cipher_info_from_type) | KeyLength=128
//   RC4 | cipher_layer_by_string       | "ARC4-128" (argument of mbedtls_cipher_info_from_string) | KeyLength=128
//   RC4 | cipher_layer_by_values       | MBEDTLS_CIPHER_ID_ARC4 (argument of mbedtls_cipher_info_from_values) | KeyLength=128
//   RC4 | psa_import_arc4_key          | PSA_KEY_TYPE_ARC4 (argument of psa_set_key_type)   | KeyLength=128 (psa_set_key_bits)
//   RC4 | psa_deprecated_alg           | PSA_ALG_ARC4 (deprecated alias)                     |
// Expected NOT detected:
//   PSA_ALG_STREAM_CIPHER alone        | also ChaCha20; RC4 only with PSA_KEY_TYPE_ARC4
//   MBEDTLS_MODE_STREAM                | mode, shared with ChaCha20
//   mbedtls_cipher_setup / mbedtls_cipher_setkey / mbedtls_cipher_update | generic plumbing

#define MBEDTLS_DEPRECATED_WARNING
#include <mbedtls/arc4.h>
#include <mbedtls/cipher.h>
#include <psa/crypto.h>

#include <cstddef>
#include <memory>
#include <vector>

class Arc4Stream
{
public:
    explicit Arc4Stream(const unsigned char (&key)[16])
    {
        mbedtls_arc4_init(&ctx_);
        mbedtls_arc4_setup(&ctx_, key, sizeof(key));
    }

    ~Arc4Stream()
    {
        mbedtls_arc4_free(&ctx_);
    }

    int process(const unsigned char *in, unsigned char *out, std::size_t len)
    {
        return mbedtls_arc4_crypt(&ctx_, len, in, out);
    }

private:
    mbedtls_arc4_context ctx_;
};

std::vector<unsigned char> arc4_one_shot(const unsigned char *key, unsigned int key_len,
                                         const std::vector<unsigned char> &in)
{
    auto ctx = std::make_unique<mbedtls_arc4_context>();
    std::vector<unsigned char> out(in.size());
    mbedtls_arc4_init(ctx.get());
    mbedtls_arc4_setup(ctx.get(), key, key_len);
    mbedtls_arc4_crypt(ctx.get(), in.size(), in.data(), out.data());
    mbedtls_arc4_free(ctx.get());
    return out;
}

namespace {

int run_cipher_layer(const mbedtls_cipher_info_t *info, const unsigned char (&key)[16], const unsigned char *in,
                     std::size_t len, unsigned char *out)
{
    mbedtls_cipher_context_t ctx;
    std::size_t written = 0;
    mbedtls_cipher_init(&ctx);
    int rc = mbedtls_cipher_setup(&ctx, info);
    if (rc == 0) {
        rc = mbedtls_cipher_setkey(&ctx, key, 128, MBEDTLS_ENCRYPT);
    }
    if (rc == 0) {
        rc = mbedtls_cipher_update(&ctx, in, len, out, &written);
    }
    mbedtls_cipher_free(&ctx);
    return rc;
}

}

int cipher_layer_by_type(const unsigned char (&key)[16], const unsigned char *in, std::size_t len, unsigned char *out)
{
    return run_cipher_layer(mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_ARC4_128), key, in, len, out);
}

int cipher_layer_by_string(const unsigned char (&key)[16], const unsigned char *in, std::size_t len,
                           unsigned char *out)
{
    return run_cipher_layer(mbedtls_cipher_info_from_string("ARC4-128"), key, in, len, out);
}

int cipher_layer_by_values(const unsigned char (&key)[16], const unsigned char *in, std::size_t len,
                           unsigned char *out)
{
    const auto *info = mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_ARC4, 128, MBEDTLS_MODE_STREAM);
    return run_cipher_layer(info, key, in, len, out);
}

psa_status_t psa_import_arc4_key(const unsigned char (&key)[16], mbedtls_svc_key_id_t *id)
{
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_ARC4);
    psa_set_key_bits(&attributes, 128);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attributes, PSA_ALG_STREAM_CIPHER);
    return psa_import_key(&attributes, key, sizeof(key), id);
}

psa_algorithm_t psa_deprecated_alg()
{
    return PSA_ALG_ARC4;
}
