// False-positive traps for the DH label in Windows crypto code.
// Expected EncryptionAlgorithm usages:
//   (none for DH)
// Expected NOT detected:
//   ecdh_p256: BCryptOpenAlgorithmProvider BCRYPT_ECDH_P256_ALGORITHM (L"ECDH_P256")  | ECDH -> EC; value contains "DH"
//   ecdh_agree: BCryptSecretAgreement / BCryptDeriveKey on an ECDH key                | generic
//   ecdh_pseudo: BCRYPT_ECDH_P384_ALG_HANDLE                                           | ECDH -> EC
//   dss_provider: CryptAcquireContextW(MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH) + CALG_DSS_SIGN | DSA signing on the DSS+DH provider
// Not sampled: Schannel TLS credentials can list CALG_DH_EPHEM in SCHANNEL_CRED::palgSupportedAlgs; that is TLS config,
// the same constant as dh_capi.cpp, distinguished only by being stored into a TLS credential rather than passed to CryptGenKey.

#include <windows.h>
#include <bcrypt.h>
#include <wincrypt.h>

BCRYPT_KEY_HANDLE ecdh_p256(BCRYPT_ALG_HANDLE* alg)
{
    BCRYPT_KEY_HANDLE key = nullptr;
    if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(alg, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0)) &&
        BCRYPT_SUCCESS(BCryptGenerateKeyPair(*alg, &key, 256, 0)))
    {
        BCryptFinalizeKeyPair(key, 0);
    }
    return key;
}

NTSTATUS ecdh_agree(BCRYPT_KEY_HANDLE own, BCRYPT_KEY_HANDLE peer, PUCHAR out, ULONG outLen, ULONG* written)
{
    BCRYPT_SECRET_HANDLE secret = nullptr;
    NTSTATUS status = BCryptSecretAgreement(own, peer, &secret, 0);
    if (BCRYPT_SUCCESS(status))
    {
        status = BCryptDeriveKey(secret, BCRYPT_KDF_HASH, nullptr, out, outLen, written, 0);
        BCryptDestroySecret(secret);
    }
    return status;
}

BCRYPT_KEY_HANDLE ecdh_pseudo()
{
    BCRYPT_KEY_HANDLE key = nullptr;
    BCryptGenerateKeyPair(BCRYPT_ECDH_P384_ALG_HANDLE, &key, 384, 0);
    return key;
}

HCRYPTKEY dss_provider(HCRYPTPROV* provider)
{
    HCRYPTKEY key = 0;
    if (CryptAcquireContextW(provider, nullptr, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT))
    {
        CryptGenKey(*provider, CALG_DSS_SIGN, (2048 << 16), &key);
    }
    return key;
}
