// BoringSSL variant: build against BoringSSL's include/ (openssl/cipher.h, openssl/nid.h), not OpenSSL.
// Expected EncryptionAlgorithm usages:
//   RC2 | boring_cbc               | EVP_rc2_cbc                         | KeyLength=128 Mode=CBC
//   RC2 | boring_export            | EVP_rc2_40_cbc                      | KeyLength=40 Mode=CBC
//   RC2 | boring_by_name           | EVP_get_cipherbyname("RC2-CBC")     | KeyLength=128 Mode=CBC (case-insensitive, only "rc2-cbc" is registered)
//   RC2 | boring_by_nid            | EVP_get_cipherbynid(NID_rc2_cbc)    | KeyLength=128 Mode=CBC
//   RC2 | boring_effective_bits    | EVP_rc2_cbc (+ EVP_CTRL_SET_RC2_KEY_BITS 64) | KeyLength=64 Mode=CBC
// Expected NOT detected:
//   EVP_rc4 / EVP_get_cipherbyname("rc4") | RC4, a different label (BoringSSL lists "rc2-cbc" and "rc4" side by side)

#include <openssl/cipher.h>
#include <openssl/nid.h>

const EVP_CIPHER* boring_cbc()
{
    return EVP_rc2_cbc();
}

const EVP_CIPHER* boring_export()
{
    return EVP_rc2_40_cbc();
}

const EVP_CIPHER* boring_by_name()
{
    return EVP_get_cipherbyname("RC2-CBC");
}

const EVP_CIPHER* boring_by_nid()
{
    return EVP_get_cipherbynid(NID_rc2_cbc);
}

int boring_effective_bits(EVP_CIPHER_CTX* ctx, const uint8_t* key, const uint8_t* iv)
{
    EVP_EncryptInit_ex(ctx, EVP_rc2_cbc(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_SET_RC2_KEY_BITS, 64, nullptr);
    return EVP_EncryptInit_ex(ctx, nullptr, nullptr, key, iv);
}
