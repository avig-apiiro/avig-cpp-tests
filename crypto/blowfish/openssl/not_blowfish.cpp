// False-positive traps for Blowfish detection in OpenSSL code.
// Expected EncryptionAlgorithm usages:
//   (none for Blowfish in this file)
// Expected NOT detected:
//   EVP_cast5_cbc / EVP_CIPHER_fetch(..., "CAST5-CBC") | another 64-bit legacy-provider cipher (CAST), not Blowfish
//   EVP_idea_cbc / EVP_rc2_cbc / EVP_des_ede3_cbc | other 64-bit block ciphers from the same legacy family
//   EVP_CIPHER_fetch(..., "BFLOAT16-TABLE") | made-up string that starts with "BF"; the name regex must be anchored
//   EVP_get_cipherbyname("bf-cbc-hmac") | not a real OpenSSL name (returns NULL); an unanchored "bf-cbc" substring would match
//   OSSL_PROVIDER_load(nullptr, "legacy") | provider load, algorithm-agnostic
//   EVP_get_digestbyname("BLAKE2b512") | digest starting with "BL"; must not hit a case-insensitive "bl.*fish"-style regex
//   bf_state / BF_PAGE_SIZE | user identifiers that start with bf / BF_
//   EVP_aes_128_cbc | AES

#include <openssl/evp.h>
#include <openssl/provider.h>

#include <cstddef>

constexpr std::size_t BF_PAGE_SIZE = 4096;

struct bf_state {
    int counter;
};

const EVP_CIPHER *cast_instead()
{
    OSSL_PROVIDER_load(nullptr, "legacy");
    return EVP_cast5_cbc();
}

EVP_CIPHER *cast_by_name()
{
    return EVP_CIPHER_fetch(nullptr, "CAST5-CBC", "provider=legacy");
}

void other_legacy_ciphers(const EVP_CIPHER *out[3])
{
    out[0] = EVP_idea_cbc();
    out[1] = EVP_rc2_cbc();
    out[2] = EVP_des_ede3_cbc();
}

EVP_CIPHER *prefixed_name()
{
    return EVP_CIPHER_fetch(nullptr, "BFLOAT16-TABLE", nullptr);
}

const EVP_CIPHER *suffixed_name()
{
    return EVP_get_cipherbyname("bf-cbc-hmac");
}

const EVP_MD *blake()
{
    return EVP_get_digestbyname("BLAKE2b512");
}

int user_identifiers(bf_state *s)
{
    s->counter += static_cast<int>(BF_PAGE_SIZE);
    return s->counter;
}

const EVP_CIPHER *aes()
{
    return EVP_aes_128_cbc();
}
