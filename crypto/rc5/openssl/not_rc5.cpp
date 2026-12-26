// False-positive traps for RC5 detection in OpenSSL code: RC2/RC4 share the "RC" prefix, CRC-5 contains "rc5"/"RC5",
// RC6 is a different algorithm (OpenSSL has none, but the string can appear), and strings mentioning RC5 that are not
// cipher lookups.
// Expected EncryptionAlgorithm usages:
//   (none for RC5 in this file)
// Expected NOT detected:
//   EVP_rc2_cbc / EVP_rc2_40_cbc        | RC2, different algorithm (own LIM label "RC2")
//   EVP_rc4 / RC4_set_key / RC4         | RC4 stream cipher (own LIM label "RC4")
//   EVP_get_cipherbyname("RC2-CBC")     | RC2 name, not RC5
//   EVP_CIPHER_fetch(..., "RC4-40", ...) | RC4 name
//   EVP_CIPHER_fetch(..., "RC6", ...)   | RC6 is a different algorithm (and unknown to OpenSSL) - regex must not be ^RC\d
//   EVP_CIPHER_fetch(..., "RC5-CBC-PAD-LIKE", ...) | unanchored-regex trap: not an OpenSSL RC5 name
//   EVP_get_cipherbyname("1.2.840.113549.3.2") | RC2-CBC OID (RC5-CBC is ...3.8)
//   crc5_usb / Crc5Checksum             | CRC-5 checksum, user code containing "rc5"
//   log_line("disabled RC5-CBC ...")    | RC5 name in a log string, not a cipher lookup argument
//   OSSL_PROVIDER_load(nullptr, "legacy") | algorithm-agnostic

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/evp.h>
#include <openssl/provider.h>
#include <openssl/rc4.h>

#include <cstdint>
#include <cstdio>
#include <string>

const EVP_CIPHER *rc2_ciphers(bool export_grade)
{
    return export_grade ? EVP_rc2_40_cbc() : EVP_rc2_cbc();
}

void rc4_lowlevel(const unsigned char *key, const unsigned char *in, unsigned char *out, size_t len)
{
    RC4_KEY ks;
    RC4_set_key(&ks, 16, key);
    RC4(&ks, len, in, out);
}

const EVP_CIPHER *rc4_evp()
{
    return EVP_rc4();
}

const EVP_CIPHER *rc2_by_name()
{
    return EVP_get_cipherbyname("RC2-CBC");
}

EVP_CIPHER *rc4_40_fetch()
{
    OSSL_PROVIDER_load(nullptr, "legacy");
    return EVP_CIPHER_fetch(nullptr, "RC4-40", nullptr);
}

EVP_CIPHER *rc6_fetch()
{
    return EVP_CIPHER_fetch(nullptr, "RC6", nullptr);
}

EVP_CIPHER *unanchored_trap()
{
    return EVP_CIPHER_fetch(nullptr, "RC5-CBC-PAD-LIKE", nullptr);
}

const EVP_CIPHER *rc2_oid()
{
    return EVP_get_cipherbyname("1.2.840.113549.3.2");
}

std::uint8_t crc5_usb(const std::uint8_t *data, size_t len)
{
    std::uint8_t crc = 0x1f;
    for (size_t i = 0; i < len; ++i) {
        crc ^= data[i];
        for (int b = 0; b < 8; ++b) {
            crc = (crc & 1) ? static_cast<std::uint8_t>((crc >> 1) ^ 0x14) : static_cast<std::uint8_t>(crc >> 1);
        }
    }
    return crc & 0x1f;
}

struct Crc5Checksum {
    std::uint8_t value;
};

void log_line(const std::string &msg)
{
    std::fputs(msg.c_str(), stderr);
}

void report_disabled()
{
    log_line("disabled RC5-CBC because OPENSSL_NO_RC5 is set");
}
