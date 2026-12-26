// PKCS#12 password-based encryption with RC4 (lower priority edge case). The PBE algorithm is selected by a NID
// constant whose name contains RC4 and its key size; the strings "PBE-SHA1-RC4-128" / "PBE-SHA1-RC4-40" (and the long
// names "pbeWithSHA1And128BitRC4" / "pbeWithSHA1And40BitRC4") name the same objects. The encryption really is RC4.
//
// Expected EncryptionAlgorithm usages:
//   RC4 | export_pkcs12_with_rc4       | NID_pbe_WithSHA1And128BitRC4 (nid_key argument of PKCS12_create) | KeyLength=128
//   RC4 | export_pkcs12_with_rc4       | NID_pbe_WithSHA1And40BitRC4 (nid_cert argument of PKCS12_create) | KeyLength=40
//   RC4 | encrypt_p8_with_rc4          | NID_pbe_WithSHA1And128BitRC4 (pbe_nid argument of PKCS8_encrypt) | KeyLength=128
//   RC4 | pbe_nid_from_name            | "PBE-SHA1-RC4-40" (argument of OBJ_txt2nid)                     | KeyLength=40
// Expected NOT detected:
//   PKCS12_create / PKCS8_encrypt themselves | generic; the algorithm comes from the NID argument

#include <openssl/objects.h>
#include <openssl/pkcs12.h>
#include <openssl/x509.h>

#include <memory>

using Pkcs12Ptr = std::unique_ptr<PKCS12, decltype(&PKCS12_free)>;

Pkcs12Ptr export_pkcs12_with_rc4(const char *password, EVP_PKEY *key, X509 *cert)
{
    return Pkcs12Ptr(PKCS12_create(password, "identity", key, cert, nullptr,
                                   NID_pbe_WithSHA1And128BitRC4, NID_pbe_WithSHA1And40BitRC4,
                                   PKCS12_DEFAULT_ITER, 1, 0),
                     &PKCS12_free);
}

X509_SIG *encrypt_p8_with_rc4(PKCS8_PRIV_KEY_INFO *p8, const char *password, int password_len)
{
    return PKCS8_encrypt(NID_pbe_WithSHA1And128BitRC4, nullptr, password, password_len, nullptr, 0,
                         PKCS12_DEFAULT_ITER, p8);
}

int pbe_nid_from_name()
{
    return OBJ_txt2nid("PBE-SHA1-RC4-40");
}
