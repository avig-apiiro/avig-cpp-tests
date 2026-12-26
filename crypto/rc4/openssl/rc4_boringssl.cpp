// BoringSSL variant (Chromium, Android, gRPC vendored builds). EVP_rc4 lives in openssl/cipher.h (openssl/evp.h
// includes it); there is no EVP_rc4_40, no EVP_rc4_hmac_md5, no EVP_CIPHER_fetch and no providers.
// EVP_get_cipherbyname is case-insensitive (OPENSSL_strcasecmp) and knows only "rc4" for RC4.
// The low-level openssl/rc4.h keeps RC4_KEY / RC4_set_key / RC4 (not marked deprecated; len is `unsigned`).
//
// Expected EncryptionAlgorithm usages:
//   RC4 | boring_rc4_getter            | EVP_rc4                          | KeyLength=128
//   RC4 | boring_by_name               | EVP_get_cipherbyname("RC4")      | KeyLength=128
//   RC4 | boring_by_nid                | EVP_get_cipherbynid(NID_rc4)     | KeyLength=128
//   RC4 | boring_lowlevel              | RC4_set_key + RC4                | KeyLength=128 (16-byte key)
// Expected NOT detected:
//   EVP_CipherInit_ex / EVP_CipherUpdate | generic plumbing

#include <openssl/cipher.h>
#include <openssl/nid.h>
#include <openssl/rc4.h>

#include <cstdint>
#include <memory>
#include <vector>

const EVP_CIPHER *boring_rc4_getter()
{
    return EVP_rc4();
}

const EVP_CIPHER *boring_by_name()
{
    return EVP_get_cipherbyname("RC4");
}

const EVP_CIPHER *boring_by_nid()
{
    return EVP_get_cipherbynid(NID_rc4);
}

std::vector<uint8_t> boring_lowlevel(const uint8_t (&key)[16], const std::vector<uint8_t> &in)
{
    RC4_KEY schedule;
    std::vector<uint8_t> out(in.size());
    RC4_set_key(&schedule, sizeof(key), key);
    RC4(&schedule, in.size(), in.data(), out.data());
    return out;
}

bool boring_encrypt(const uint8_t (&key)[16], const std::vector<uint8_t> &in, std::vector<uint8_t> &out)
{
    bssl::UniquePtr<EVP_CIPHER_CTX> ctx(EVP_CIPHER_CTX_new());
    int len = 0;
    out.resize(in.size());
    if (!EVP_CipherInit_ex(ctx.get(), boring_rc4_getter(), nullptr, key, nullptr, 1)) {
        return false;
    }
    return EVP_CipherUpdate(ctx.get(), out.data(), &len, in.data(), static_cast<int>(in.size())) == 1;
}
