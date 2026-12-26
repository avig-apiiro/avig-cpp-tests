// Legacy Windows CryptoAPI (wincrypt.h) Diffie-Hellman. DH is named by the ALG_ID constants CALG_DH_EPHEM (ephemeral)
// and CALG_DH_SF (store-and-forward) passed to CryptGenKey. KeyLength is the upper 16 bits of the dwFlags argument
// ((bits << 16) | flags). The provider (PROV_DSS_DH / MS_ENH_DSS_DH_PROV / PROV_DH_SCHANNEL) also serves DSS
// signatures and Schannel, so it is not a DH signal by itself.
// Expected EncryptionAlgorithm usages:
//   DH | ephemeral_key        | CryptGenKey arg 2 CALG_DH_EPHEM               | CryptoFunction=keygen KeyLength=2048 ((2048 << 16) in arg 3)
//   DH | store_and_forward    | CryptGenKey arg 2 CALG_DH_SF                  | CryptoFunction=keygen KeyLength=1024
// Expected NOT detected:
//   CryptAcquireContextW(MS_ENH_DSS_DH_PROV, PROV_DSS_DH)  | provider also does DSS (optional weak signal)
//   CryptSetKeyParam(KP_P / KP_G / KP_X) / CryptExportKey(PUBLICKEYBLOB) / CryptImportKey | generic
//   CryptGenKey(hProv, AT_KEYEXCHANGE, ...)                 | means RSA or DH depending on the provider; not static

#include <windows.h>
#include <wincrypt.h>

HCRYPTKEY ephemeral_key(HCRYPTPROV* provider)
{
    HCRYPTKEY key = 0;
    if (!CryptAcquireContextW(provider, nullptr, MS_ENH_DSS_DH_PROV_W, PROV_DSS_DH, CRYPT_VERIFYCONTEXT))
    {
        return 0;
    }
    if (!CryptGenKey(*provider, CALG_DH_EPHEM, (2048 << 16) | CRYPT_EXPORTABLE | CRYPT_PREGEN, &key))
    {
        return 0;
    }
    return key;
}

HCRYPTKEY store_and_forward(HCRYPTPROV provider)
{
    HCRYPTKEY key = 0;
    CryptGenKey(provider, CALG_DH_SF, (1024 << 16) | CRYPT_EXPORTABLE, &key);
    return key;
}

BOOL set_prime(HCRYPTKEY key, CRYPT_DATA_BLOB* p, CRYPT_DATA_BLOB* g)
{
    return CryptSetKeyParam(key, KP_P, reinterpret_cast<BYTE*>(p), 0) &&
           CryptSetKeyParam(key, KP_G, reinterpret_cast<BYTE*>(g), 0) && CryptSetKeyParam(key, KP_X, nullptr, 0);
}
