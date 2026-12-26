// Windows CNG (bcrypt.h). The algorithm is named by the wide-string identifier BCRYPT_RC4_ALGORITHM (L"RC4") passed to
// BCryptOpenAlgorithmProvider, often written as the literal L"RC4" (CNG compares algorithm ids case-insensitively),
// or by the Windows 10+ pseudo-handle BCRYPT_RC4_ALG_HANDLE passed straight to BCryptGenerateSymmetricKey.
// Key length is the runtime cbSecret of BCryptGenerateSymmetricKey (bytes). There is no chaining mode for RC4
// (BCRYPT_CHAINING_MODE does not apply).
//
// Expected EncryptionAlgorithm usages:
//   RC4 | open_rc4_provider            | BCRYPT_RC4_ALGORITHM (argument of BCryptOpenAlgorithmProvider) |
//   RC4 | open_rc4_literal             | L"RC4" (argument of BCryptOpenAlgorithmProvider)              |
//   RC4 | rc4_key_from_pseudo_handle   | BCRYPT_RC4_ALG_HANDLE (argument of BCryptGenerateSymmetricKey) | KeyLength=128 (16-byte secret)
//   RC4 | kRc4AlgorithmId constant     | BCRYPT_RC4_ALGORITHM (constexpr LPCWSTR initializer)          |
//   RC4 | ScopedRc4Provider            | BCRYPT_RC4_ALGORITHM inside a std::unique_ptr wrapper factory  |
// Expected NOT detected:
//   BCryptEncrypt / BCryptGenerateSymmetricKey (with a non-RC4 handle) | generic plumbing
//   BCRYPT_CHAINING_MODE                                              | mode property name, shared by all ciphers

#include <windows.h>

#include <bcrypt.h>

#include <memory>
#include <type_traits>

#pragma comment(lib, "bcrypt.lib")

namespace {

constexpr LPCWSTR kRc4AlgorithmId = BCRYPT_RC4_ALGORITHM;

}

struct AlgCloser
{
    void operator()(void *handle) const
    {
        BCryptCloseAlgorithmProvider(handle, 0);
    }
};

using ScopedAlgHandle = std::unique_ptr<std::remove_pointer_t<BCRYPT_ALG_HANDLE>, AlgCloser>;

NTSTATUS open_rc4_provider(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_RC4_ALGORITHM, nullptr, 0);
}

NTSTATUS open_rc4_literal(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, L"RC4", MS_PRIMITIVE_PROVIDER, 0);
}

NTSTATUS rc4_key_from_pseudo_handle(const UCHAR (&secret)[16], BCRYPT_KEY_HANDLE *key)
{
    return BCryptGenerateSymmetricKey(BCRYPT_RC4_ALG_HANDLE, key, nullptr, 0, const_cast<PUCHAR>(secret),
                                      sizeof(secret), 0);
}

NTSTATUS open_with_constant(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, kRc4AlgorithmId, nullptr, 0);
}

ScopedAlgHandle ScopedRc4Provider()
{
    BCRYPT_ALG_HANDLE raw = nullptr;
    if (BCryptOpenAlgorithmProvider(&raw, BCRYPT_RC4_ALGORITHM, nullptr, 0) != 0) {
        return ScopedAlgHandle(nullptr);
    }
    return ScopedAlgHandle(raw);
}

NTSTATUS encrypt_rc4(BCRYPT_ALG_HANDLE alg, PUCHAR secret, ULONG secret_len, PUCHAR data, ULONG data_len)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    NTSTATUS status = BCryptGenerateSymmetricKey(alg, &key, nullptr, 0, secret, secret_len, 0);
    if (status != 0) {
        return status;
    }
    ULONG written = 0;
    status = BCryptEncrypt(key, data, data_len, nullptr, nullptr, 0, data, data_len, &written, 0);
    BCryptDestroyKey(key);
    return status;
}
