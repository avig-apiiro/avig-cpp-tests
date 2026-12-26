// Windows CNG <bcrypt.h> (Vista+) and NCrypt <ncrypt.h>. 3DES is named by a WIDE-STRING algorithm identifier:
//   BCRYPT_3DES_ALGORITHM     = L"3DES"      (3-key, 24-byte key; KeyLength=168)
//   BCRYPT_3DES_112_ALGORITHM = L"3DES_112"  (2-key, 16-byte key; KeyLength=112)
// or, on Windows 10+, by a pseudo-handle constant that also fixes the mode: BCRYPT_3DES_{CBC,ECB,CFB}_ALG_HANDLE and
// BCRYPT_3DES_112_{CBC,ECB,CFB}_ALG_HANDLE. The CNG default chaining mode for block ciphers is CBC; it is changed with
// BCryptSetProperty(h, BCRYPT_CHAINING_MODE, BCRYPT_CHAIN_MODE_ECB/_CFB, ...) on the algorithm or key handle.
// Expected EncryptionAlgorithm usages:
//   DESede | open_3key                | BCryptOpenAlgorithmProvider(&h, BCRYPT_3DES_ALGORITHM, ...)      | KeyLength=168 Mode=CBC
//   DESede | open_2key                | BCryptOpenAlgorithmProvider(&h, BCRYPT_3DES_112_ALGORITHM, ...)  | KeyLength=112 Mode=CBC
//   DESede | open_literal             | BCryptOpenAlgorithmProvider(&h, L"3DES", ...)                    | KeyLength=168 Mode=CBC
//   DESede | open_literal_2key        | BCryptOpenAlgorithmProvider(&h, L"3DES_112", MS_PRIMITIVE_PROVIDER, ...) | KeyLength=112 Mode=CBC
//   DESede | open_ecb                 | BCRYPT_3DES_ALGORITHM + BCryptSetProperty(..., BCRYPT_CHAIN_MODE_ECB) (mode: stretch, second statement) | KeyLength=168 Mode=ECB
//   DESede | pseudo_handle_cbc        | BCryptGenerateSymmetricKey(BCRYPT_3DES_CBC_ALG_HANDLE, ...)      | KeyLength=168 Mode=CBC
//   DESede | pseudo_handle_variants   | BCRYPT_3DES_ECB_ALG_HANDLE                                       | KeyLength=168 Mode=ECB
//   DESede | pseudo_handle_variants   | BCRYPT_3DES_CFB_ALG_HANDLE                                       | KeyLength=168 Mode=CFB
//   DESede | pseudo_handle_variants   | BCRYPT_3DES_112_CBC_ALG_HANDLE                                   | KeyLength=112 Mode=CBC
//   DESede | pseudo_handle_variants   | BCRYPT_3DES_112_ECB_ALG_HANDLE                                   | KeyLength=112 Mode=ECB
//   DESede | pseudo_handle_variants   | BCRYPT_3DES_112_CFB_ALG_HANDLE                                   | KeyLength=112 Mode=CFB
//   DESede | AlgHandle::open_3des     | BCryptOpenAlgorithmProvider(..., BCRYPT_3DES_ALGORITHM, ...) inside an RAII class | KeyLength=168 Mode=CBC
//   DESede | ncrypt_persisted_key     | NCryptCreatePersistedKey(..., NCRYPT_3DES_ALGORITHM, ...)        | KeyLength=168
// Expected NOT detected:
//   BCryptGenerateSymmetricKey / BCryptEncrypt / BCryptCloseAlgorithmProvider (with a non-3DES handle) | generic plumbing
//   BCRYPT_CHAIN_MODE_CBC / BCRYPT_CHAINING_MODE alone                                                 | algorithm-agnostic

#include <windows.h>

#include <bcrypt.h>
#include <ncrypt.h>

namespace {

class AlgHandle
{
public:
    AlgHandle() = default;
    ~AlgHandle()
    {
        if (handle_ != nullptr) {
            BCryptCloseAlgorithmProvider(handle_, 0);
        }
    }
    AlgHandle(const AlgHandle &) = delete;
    AlgHandle &operator=(const AlgHandle &) = delete;

    NTSTATUS open_3des() { return BCryptOpenAlgorithmProvider(&handle_, BCRYPT_3DES_ALGORITHM, nullptr, 0); }
    BCRYPT_ALG_HANDLE get() const { return handle_; }

private:
    BCRYPT_ALG_HANDLE handle_ = nullptr;
};

NTSTATUS encrypt_with(BCRYPT_ALG_HANDLE alg, PUCHAR key, ULONG key_len, PUCHAR iv, PUCHAR data, ULONG len,
                      PUCHAR out, ULONG out_len)
{
    BCRYPT_KEY_HANDLE hkey = nullptr;
    NTSTATUS status = BCryptGenerateSymmetricKey(alg, &hkey, nullptr, 0, key, key_len, 0);
    if (status != 0) {
        return status;
    }
    ULONG written = 0;
    status = BCryptEncrypt(hkey, data, len, nullptr, iv, 8, out, out_len, &written, BCRYPT_BLOCK_PADDING);
    BCryptDestroyKey(hkey);
    return status;
}

} // namespace

NTSTATUS open_3key(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_3DES_ALGORITHM, nullptr, 0);
}

NTSTATUS open_2key(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, BCRYPT_3DES_112_ALGORITHM, nullptr, 0);
}

NTSTATUS open_literal(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, L"3DES", nullptr, 0);
}

NTSTATUS open_literal_2key(BCRYPT_ALG_HANDLE *alg)
{
    return BCryptOpenAlgorithmProvider(alg, L"3DES_112", MS_PRIMITIVE_PROVIDER, 0);
}

NTSTATUS open_ecb(BCRYPT_ALG_HANDLE *alg)
{
    NTSTATUS status = BCryptOpenAlgorithmProvider(alg, BCRYPT_3DES_ALGORITHM, nullptr, 0);
    if (status != 0) {
        return status;
    }
    return BCryptSetProperty(*alg, BCRYPT_CHAINING_MODE, reinterpret_cast<PUCHAR>(const_cast<wchar_t *>(BCRYPT_CHAIN_MODE_ECB)),
                             sizeof(BCRYPT_CHAIN_MODE_ECB), 0);
}

NTSTATUS pseudo_handle_cbc(PUCHAR key24, PUCHAR iv, PUCHAR data, ULONG len, PUCHAR out, ULONG out_len)
{
    return encrypt_with(BCRYPT_3DES_CBC_ALG_HANDLE, key24, 24, iv, data, len, out, out_len);
}

void pseudo_handle_variants(BCRYPT_ALG_HANDLE *handles)
{
    handles[0] = BCRYPT_3DES_ECB_ALG_HANDLE;
    handles[1] = BCRYPT_3DES_CFB_ALG_HANDLE;
    handles[2] = BCRYPT_3DES_112_CBC_ALG_HANDLE;
    handles[3] = BCRYPT_3DES_112_ECB_ALG_HANDLE;
    handles[4] = BCRYPT_3DES_112_CFB_ALG_HANDLE;
}

NTSTATUS raii_open(PUCHAR key24, PUCHAR iv, PUCHAR data, ULONG len, PUCHAR out, ULONG out_len)
{
    AlgHandle alg;
    NTSTATUS status = alg.open_3des();
    if (status != 0) {
        return status;
    }
    return encrypt_with(alg.get(), key24, 24, iv, data, len, out, out_len);
}

SECURITY_STATUS ncrypt_persisted_key(NCRYPT_PROV_HANDLE prov, NCRYPT_KEY_HANDLE *key)
{
    return NCryptCreatePersistedKey(prov, key, NCRYPT_3DES_ALGORITHM, L"legacy-3des", 0, 0);
}
