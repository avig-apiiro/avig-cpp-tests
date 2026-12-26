// Windows CNG (bcrypt.h / ncrypt.h). The algorithm is named by a wide-string constant (BCRYPT_DES_ALGORITHM == L"DES")
// or by a pseudo-handle (Windows 10+). The mode is a separate BCryptSetProperty call (default chaining mode is CBC).
//
// Expected EncryptionAlgorithm usages:
//   DES | open_des_provider            | BCRYPT_DES_ALGORITHM (argument of BCryptOpenAlgorithmProvider) | KeyLength=56 (Mode=ECB from BCryptSetProperty, stretch)
//   DES | open_des_by_literal          | BCryptOpenAlgorithmProvider(..., L"DES", ...)                  | KeyLength=56 Mode=CBC (CNG default)
//   DES | open_desx_provider           | BCRYPT_DESX_ALGORITHM                                          | Variant=DESX
//   DES | pseudo_handles               | BCRYPT_DES_CBC_ALG_HANDLE                                      | KeyLength=56 Mode=CBC
//   DES | pseudo_handles               | BCRYPT_DES_ECB_ALG_HANDLE                                      | KeyLength=56 Mode=ECB
//   DES | pseudo_handles               | BCRYPT_DES_CFB_ALG_HANDLE                                      | KeyLength=56 Mode=CFB
//   DES | pseudo_handles               | BCRYPT_DESX_CBC_ALG_HANDLE                                     | Variant=DESX Mode=CBC
//   DES | ncrypt_persisted_key         | NCRYPT_DES_ALGORITHM (argument of NCryptCreatePersistedKey)    | KeyLength=56
//   DES | DesProvider ctor             | BCRYPT_DES_ALGORITHM (handle owned by std::unique_ptr with custom deleter) | KeyLength=56
// Expected NOT detected:
//   BCRYPT_CHAINING_MODE / BCRYPT_CHAIN_MODE_ECB | mode property only; does not name the algorithm
//   BCryptGenerateSymmetricKey / BCryptEncrypt   | generic plumbing

#include <windows.h>

#include <bcrypt.h>
#include <ncrypt.h>

#include <memory>
#include <type_traits>
#include <vector>

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ncrypt.lib")

NTSTATUS open_des_provider(BCRYPT_ALG_HANDLE *alg)
{
    NTSTATUS status = BCryptOpenAlgorithmProvider(alg, BCRYPT_DES_ALGORITHM, nullptr, 0);
    if (!BCRYPT_SUCCESS(status)) {
        return status;
    }
    return BCryptSetProperty(*alg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_ECB)),
                             sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
}

NTSTATUS open_des_by_literal(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, L"DES", MS_PRIMITIVE_PROVIDER, 0);
}

NTSTATUS open_desx_provider(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_DESX_ALGORITHM, nullptr, 0);
}

std::vector<UCHAR> pseudo_handles(PUCHAR key, ULONG key_len, PUCHAR iv, ULONG iv_len, PUCHAR in, ULONG in_len)
{
    BCRYPT_KEY_HANDLE cbc_key = nullptr;
    BCryptGenerateSymmetricKey(BCRYPT_DES_CBC_ALG_HANDLE, &cbc_key, nullptr, 0, key, key_len, 0);
    ULONG out_len = 0;
    BCryptEncrypt(cbc_key, in, in_len, nullptr, iv, iv_len, nullptr, 0, &out_len, BCRYPT_BLOCK_PADDING);
    std::vector<UCHAR> out(out_len);
    BCryptEncrypt(cbc_key, in, in_len, nullptr, iv, iv_len, out.data(), out_len, &out_len, BCRYPT_BLOCK_PADDING);
    BCryptDestroyKey(cbc_key);

    BCRYPT_KEY_HANDLE ecb_key = nullptr;
    BCryptGenerateSymmetricKey(BCRYPT_DES_ECB_ALG_HANDLE, &ecb_key, nullptr, 0, key, key_len, 0);
    BCryptDestroyKey(ecb_key);

    BCRYPT_KEY_HANDLE cfb_key = nullptr;
    BCryptGenerateSymmetricKey(BCRYPT_DES_CFB_ALG_HANDLE, &cfb_key, nullptr, 0, key, key_len, 0);
    BCryptDestroyKey(cfb_key);

    BCRYPT_KEY_HANDLE desx_key = nullptr;
    BCryptGenerateSymmetricKey(BCRYPT_DESX_CBC_ALG_HANDLE, &desx_key, nullptr, 0, key, key_len, 0);
    BCryptDestroyKey(desx_key);
    return out;
}

SECURITY_STATUS ncrypt_persisted_key(NCRYPT_PROV_HANDLE prov, NCRYPT_KEY_HANDLE *key)
{
    return NCryptCreatePersistedKey(prov, key, NCRYPT_DES_ALGORITHM, L"legacy-des-key", 0, 0);
}

struct AlgHandleCloser
{
    void operator()(void *handle) const
    {
        BCryptCloseAlgorithmProvider(handle, 0);
    }
};

using AlgHandlePtr = std::unique_ptr<std::remove_pointer_t<BCRYPT_ALG_HANDLE>, AlgHandleCloser>;

class DesProvider
{
public:
    DesProvider()
    {
        BCRYPT_ALG_HANDLE raw = nullptr;
        BCryptOpenAlgorithmProvider(&raw, BCRYPT_DES_ALGORITHM, nullptr, 0);
        handle_.reset(raw);
    }

private:
    AlgHandlePtr handle_;
};
