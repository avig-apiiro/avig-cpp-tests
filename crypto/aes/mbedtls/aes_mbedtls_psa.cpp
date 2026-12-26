// PSA Crypto API (<psa/crypto.h>): the only public crypto API in Mbed TLS 4.x / TF-PSA-Crypto 1.x, also available in 3.6.
// AES is named ONLY by the key type PSA_KEY_TYPE_AES passed to psa_set_key_type; the mode is a separate, cipher-agnostic
// PSA_ALG_* constant (PSA_ALG_GCM also works with ARIA/Camellia keys); key bits come from psa_set_key_bits or the
// imported buffer length.
// Expected EncryptionAlgorithm usages:
//   AES | import_gcm_key          | psa_set_key_type PSA_KEY_TYPE_AES  | KeyLength=256 Mode=GCM (psa_set_key_bits 256, PSA_ALG_GCM)
//   AES | generate_cbc_key        | psa_set_key_type PSA_KEY_TYPE_AES  | KeyLength=128 Mode=CBC Padding=PKCS7 (PSA_ALG_CBC_PKCS7)
//   AES | import_ctr_key          | psa_set_key_type PSA_KEY_TYPE_AES  | Mode=CTR (bits from buffer length, no literal)
//   AES | import_ccm_short_tag    | psa_set_key_type PSA_KEY_TYPE_AES  | KeyLength=192 Mode=CCM TagLength=8 (PSA_ALG_AEAD_WITH_SHORTENED_TAG)
//   AES | cmac_key                | psa_set_key_type PSA_KEY_TYPE_AES  | KeyLength=128 CryptoFunction=MAC (PSA_ALG_CMAC)
//   AES | kAesAttributes          | psa_set_key_type PSA_KEY_TYPE_AES  | KeyLength=256 Mode=ECB (PSA_ALG_ECB_NO_PADDING)
// Expected NOT detected:
//   PSA_ALG_GCM / PSA_ALG_CCM / PSA_ALG_CTR / PSA_ALG_CBC_PKCS7 / PSA_ALG_CMAC alone | mode constants are cipher-agnostic; they qualify the AES key-type usage
//   psa_aead_encrypt / psa_cipher_encrypt / psa_mac_compute / psa_import_key / psa_generate_key | key-agnostic operations
//   psa_set_key_type PSA_KEY_TYPE_HMAC / PSA_KEY_TYPE_CHACHA20 | see not_aes.cpp

#include <psa/crypto.h>

#include <cstddef>
#include <cstdint>
#include <vector>

psa_key_id_t import_gcm_key(const uint8_t key[32])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT | PSA_KEY_USAGE_DECRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_GCM);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_key_id_t id = 0;
    psa_import_key(&attr, key, 32, &id);
    return id;
}

std::vector<uint8_t> seal(psa_key_id_t id, const uint8_t nonce[12], const uint8_t* pt, size_t n)
{
    std::vector<uint8_t> out(n + 16);
    size_t outLen = 0;
    psa_aead_encrypt(id, PSA_ALG_GCM, nonce, 12, nullptr, 0, pt, n, out.data(), out.size(), &outLen);
    out.resize(outLen);
    return out;
}

psa_key_id_t generate_cbc_key()
{
    psa_key_attributes_t attr = psa_key_attributes_init();
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CBC_PKCS7);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 128);
    psa_key_id_t id = 0;
    psa_generate_key(&attr, &id);
    return id;
}

psa_key_id_t import_ctr_key(const std::vector<uint8_t>& key)
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_CTR);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_key_id_t id = 0;
    psa_import_key(&attr, key.data(), key.size(), &id);
    return id;
}

psa_key_id_t import_ccm_short_tag(const uint8_t key[24])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    psa_set_key_algorithm(&attr, PSA_ALG_AEAD_WITH_SHORTENED_TAG(PSA_ALG_CCM, 8));
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 192);
    psa_key_id_t id = 0;
    psa_import_key(&attr, key, 24, &id);
    return id;
}

psa_key_id_t cmac_key(const uint8_t key[16])
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_MESSAGE);
    psa_set_key_algorithm(&attr, PSA_ALG_CMAC);
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 128);
    psa_key_id_t id = 0;
    psa_import_key(&attr, key, 16, &id);
    return id;
}

static psa_key_attributes_t kAesAttributes()
{
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_AES);
    psa_set_key_bits(&attr, 256);
    psa_set_key_algorithm(&attr, PSA_ALG_ECB_NO_PADDING);
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_ENCRYPT);
    return attr;
}

size_t ecb_block(const uint8_t key[32], const uint8_t in[16], uint8_t out[16])
{
    psa_key_attributes_t attr = kAesAttributes();
    psa_key_id_t id = 0;
    psa_import_key(&attr, key, 32, &id);
    size_t outLen = 0;
    psa_cipher_encrypt(id, PSA_ALG_ECB_NO_PADDING, in, 16, out, 16, &outLen);
    psa_destroy_key(id);
    return outLen;
}
