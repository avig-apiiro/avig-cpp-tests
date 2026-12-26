// Expected EncryptionAlgorithm usages:
//   RC2 | open_provider             | BCryptOpenAlgorithmProvider(..., BCRYPT_RC2_ALGORITHM, ...)       | KeyLength=128 (default) Mode=CBC (default)
//   RC2 | open_provider_literal     | BCryptOpenAlgorithmProvider(..., L"RC2", ...)                     | Mode=CBC (default)
//   RC2 | ecb_provider              | BCRYPT_RC2_ALGORITHM + BCRYPT_CHAINING_MODE = BCRYPT_CHAIN_MODE_ECB | Mode=ECB
//   RC2 | set_effective_key_length  | BCRYPT_EFFECTIVE_KEY_LENGTH (BCryptSetProperty, 40)               | KeyLength=40 (effective bits)
//   RC2 | pseudo_handles            | BCRYPT_RC2_CBC_ALG_HANDLE                                         | Mode=CBC
//   RC2 | pseudo_handles            | BCRYPT_RC2_ECB_ALG_HANDLE                                         | Mode=ECB
//   RC2 | pseudo_handles            | BCRYPT_RC2_CFB_ALG_HANDLE                                         | Mode=CFB
//   RC2 | Rc2Provider ctor          | BCRYPT_RC2_ALGORITHM (std::unique_ptr with custom deleter)        | -
//   RC2 | ncrypt_algorithm_name     | NCRYPT_RC2_ALGORITHM                                              | (constant; stretch)
// Expected NOT detected:
//   BCryptGenerateSymmetricKey / BCryptEncrypt | algorithm-agnostic; the algorithm is on the provider handle

#include <windows.h>
#include <bcrypt.h>
#include <ncrypt.h>

#include <memory>
#include <vector>

namespace {

struct AlgCloser {
    void operator()(void* handle) const
    {
        BCryptCloseAlgorithmProvider(static_cast<BCRYPT_ALG_HANDLE>(handle), 0);
    }
};

using AlgPtr = std::unique_ptr<void, AlgCloser>;

}

BCRYPT_ALG_HANDLE open_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_RC2_ALGORITHM, nullptr, 0);
    return alg;
}

BCRYPT_ALG_HANDLE open_provider_literal()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, L"RC2", MS_PRIMITIVE_PROVIDER, 0);
    return alg;
}

BCRYPT_ALG_HANDLE ecb_provider()
{
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_RC2_ALGORITHM, nullptr, 0);
    BCryptSetProperty(alg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_ECB)),
                      sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
    return alg;
}

NTSTATUS set_effective_key_length(BCRYPT_KEY_HANDLE key)
{
    DWORD effectiveBits = 40;
    return BCryptSetProperty(key, BCRYPT_EFFECTIVE_KEY_LENGTH, reinterpret_cast<PUCHAR>(&effectiveBits),
                             sizeof(effectiveBits), 0);
}

std::vector<BCRYPT_KEY_HANDLE> pseudo_handles(PUCHAR secret, ULONG secretLen)
{
    std::vector<BCRYPT_KEY_HANDLE> keys(3);
    BCryptGenerateSymmetricKey(BCRYPT_RC2_CBC_ALG_HANDLE, &keys[0], nullptr, 0, secret, secretLen, 0);
    BCryptGenerateSymmetricKey(BCRYPT_RC2_ECB_ALG_HANDLE, &keys[1], nullptr, 0, secret, secretLen, 0);
    BCryptGenerateSymmetricKey(BCRYPT_RC2_CFB_ALG_HANDLE, &keys[2], nullptr, 0, secret, secretLen, 0);
    return keys;
}

class Rc2Provider {
public:
    Rc2Provider()
    {
        BCRYPT_ALG_HANDLE alg = nullptr;
        BCryptOpenAlgorithmProvider(&alg, BCRYPT_RC2_ALGORITHM, nullptr, 0);
        alg_.reset(alg);
    }

    BCRYPT_ALG_HANDLE get() const
    {
        return alg_.get();
    }

private:
    AlgPtr alg_;
};

LPCWSTR ncrypt_algorithm_name()
{
    return NCRYPT_RC2_ALGORITHM;
}
