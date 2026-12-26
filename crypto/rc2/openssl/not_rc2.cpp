// Expected EncryptionAlgorithm usages:
//   (none for RC2)
// Expected NOT detected:
//   EVP_rc4 / EVP_rc4_40 / EVP_rc4_hmac_md5            | RC4 stream cipher (RC4 label); "rc" + digit prefix shared with RC2
//   EVP_CIPHER_fetch "RC4" / "RC4-40" / "rc4-hmac-md5" | RC4 names
//   EVP_get_cipherbynid(NID_rc4)                       | RC4
//   NID_pbe_WithSHA1And128BitRC4 / NID_pbe_WithSHA1And40BitRC4 | PKCS#12 PBE with RC4 (contains "RC" and a bit count)
//   EVP_rc5_32_12_16_cbc / "RC5-CBC"                    | RC5 (RC5 label; OPENSSL_NO_RC5 in default builds)
//   RC4_set_key / RC4                                   | RC4 low-level
//   RC5_32_set_key                                      | RC5 low-level
//   EVP_get_cipherbyname(version) with "1.0.0-rc2"      | release-candidate suffix in a version string, not a cipher name
//   EVP_CIPHER_get0_name / EVP_CIPHER_is_a(c, name)     | algorithm-agnostic query
//   OPENSSL_NO_RC2                                      | feature macro, no usage
//   local variable named rc2 / function crc2_update     | identifiers that contain "rc2" are user code

#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/rc4.h>

#ifndef OPENSSL_NO_RC5
#include <openssl/rc5.h>
#endif

#include <cstdint>
#include <string>

const EVP_CIPHER* rc4_getters(int which)
{
    if (which == 0) {
        return EVP_rc4();
    }
    if (which == 1) {
        return EVP_rc4_40();
    }
    return EVP_rc4_hmac_md5();
}

void rc4_by_name()
{
    EVP_CIPHER* a = EVP_CIPHER_fetch(nullptr, "RC4", nullptr);
    EVP_CIPHER* b = EVP_CIPHER_fetch(nullptr, "RC4-40", nullptr);
    EVP_CIPHER* c = EVP_CIPHER_fetch(nullptr, "rc4-hmac-md5", nullptr);
    EVP_CIPHER_free(a);
    EVP_CIPHER_free(b);
    EVP_CIPHER_free(c);
    EVP_get_cipherbynid(NID_rc4);
}

int rc4_pbe_nids(int legacy)
{
    return legacy ? NID_pbe_WithSHA1And40BitRC4 : NID_pbe_WithSHA1And128BitRC4;
}

void rc4_lowlevel(const unsigned char* key, const unsigned char* in, unsigned char* out, size_t len)
{
    RC4_KEY schedule;
    RC4_set_key(&schedule, 16, key);
    RC4(&schedule, len, in, out);
}

#ifndef OPENSSL_NO_RC5
void rc5_usage(const unsigned char* key)
{
    RC5_32_KEY schedule;
    RC5_32_set_key(&schedule, 16, key, RC5_12_ROUNDS);
    EVP_rc5_32_12_16_cbc();
    EVP_CIPHER_fetch(nullptr, "RC5-CBC", nullptr);
}
#endif

const EVP_CIPHER* version_string_is_not_a_cipher()
{
    std::string version = "1.0.0-rc2";
    return EVP_get_cipherbyname(version.c_str());
}

bool is_named(const EVP_CIPHER* cipher, const char* name)
{
    return EVP_CIPHER_is_a(cipher, name) && EVP_CIPHER_get0_name(cipher) != nullptr;
}

std::uint32_t crc2_update(std::uint32_t rc2, std::uint8_t byte)
{
    return (rc2 << 1) ^ byte;
}
