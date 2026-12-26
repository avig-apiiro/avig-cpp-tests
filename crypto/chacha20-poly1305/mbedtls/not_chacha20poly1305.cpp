// Expected EncryptionAlgorithm usages:
//   (none for ChaCha20-Poly1305)
// Expected NOT detected:
//   mbedtls_chacha20_setkey / mbedtls_chacha20_crypt           | plain ChaCha20 (mbedtls/chacha20), label "ChaCha20"
//   mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20)     | plain ChaCha20; MBEDTLS_CIPHER_CHACHA20 is a prefix of MBEDTLS_CIPHER_CHACHA20_POLY1305
//   mbedtls_cipher_info_from_string("CHACHA20")                | plain ChaCha20
//   mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_STREAM) | plain ChaCha20: same cipher id, stream mode
//   mbedtls_poly1305_mac                                       | standalone Poly1305 MAC
//   psa_cipher_encrypt(_, PSA_ALG_STREAM_CIPHER, ...) with a PSA_KEY_TYPE_CHACHA20 key | plain ChaCha20
//   MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256                    | TLS ciphersuite id, belongs to TLS detection

#include <mbedtls/chacha20.h>
#include <mbedtls/cipher.h>
#include <mbedtls/poly1305.h>
#include <mbedtls/ssl_ciphersuites.h>
#include <psa/crypto.h>

#include <vector>

int PlainChaCha20(const unsigned char key[32], const unsigned char nonce[12], const std::vector<unsigned char>& in,
                  std::vector<unsigned char>& out)
{
    out.resize(in.size());
    return mbedtls_chacha20_crypt(key, nonce, 0, in.size(), in.data(), out.data());
}

const mbedtls_cipher_info_t* PlainChaCha20ByType()
{
    return mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_CHACHA20);
}

const mbedtls_cipher_info_t* PlainChaCha20ByName()
{
    return mbedtls_cipher_info_from_string("CHACHA20");
}

const mbedtls_cipher_info_t* PlainChaCha20ByValues()
{
    return mbedtls_cipher_info_from_values(MBEDTLS_CIPHER_ID_CHACHA20, 256, MBEDTLS_MODE_STREAM);
}

int Poly1305Only(const unsigned char key[32], const std::vector<unsigned char>& in, unsigned char mac[16])
{
    return mbedtls_poly1305_mac(key, in.data(), in.size(), mac);
}

psa_status_t PsaPlainChaCha20(psa_key_id_t key, const std::vector<uint8_t>& in, std::vector<uint8_t>& out)
{
    size_t outLen = 0;
    out.resize(in.size() + 12);
    return psa_cipher_encrypt(key, PSA_ALG_STREAM_CIPHER, in.data(), in.size(), out.data(), out.size(), &outLen);
}

int Tls13SuiteId()
{
    return MBEDTLS_TLS1_3_CHACHA20_POLY1305_SHA256;
}
