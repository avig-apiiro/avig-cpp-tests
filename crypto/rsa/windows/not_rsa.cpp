// Windows false-positive traps for RSA.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   CryptAcquireContextW(..., MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) + CryptGenRandom / CryptCreateHash(CALG_SHA_256)
//                                                      | the provider TYPE is named "RSA_AES"/"RSA_FULL" but the code only hashes / gets random bytes
//   MS_ENHANCED_PROV / PROV_RSA_FULL alone            | same: provider selection, not an RSA operation
//   szOID_RSA_data / szOID_RSA_signingTime / szOID_RSA_MD5 / szOID_RSA_emailAddr | "RSA" = RSA Data Security OID arc 1.2.840.113549, not the RSA algorithm
//   BCryptOpenAlgorithmProvider BCRYPT_ECDSA_P256_ALGORITHM / BCRYPT_ECDH_P256_ALGORITHM / BCRYPT_DH_ALGORITHM | other algorithms
//   BCryptSignHash(..., 0) with an ECDSA key (pseudo-handle BCRYPT_ECDSA_P256_ALG_HANDLE) | ECDSA, no RSA padding flag
//   BCryptEncrypt(..., BCRYPT_BLOCK_PADDING) with an AES key | symmetric
//   BCryptImportKeyPair BCRYPT_ECCPUBLIC_BLOB          | EC key blob
//   SCHANNEL_CRED::palgSupportedAlgs = {CALG_RSA_KEYX, CALG_ECDH_EPHEM} | TLS key-exchange configuration -> TLS detection, not an RSA use

#include <windows.h>

#include <bcrypt.h>
#include <wincrypt.h>
#define SECURITY_WIN32
#include <schannel.h>

#include <vector>

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "bcrypt.lib")

std::vector<BYTE> random_and_hash_with_rsa_named_provider(const std::vector<BYTE>& msg)
{
    HCRYPTPROV prov = 0;
    CryptAcquireContextW(&prov, nullptr, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_VERIFYCONTEXT);
    std::vector<BYTE> salt(16);
    CryptGenRandom(prov, static_cast<DWORD>(salt.size()), salt.data());
    HCRYPTHASH hash = 0;
    CryptCreateHash(prov, CALG_SHA_256, 0, 0, &hash);
    CryptHashData(hash, msg.data(), static_cast<DWORD>(msg.size()), 0);
    CryptDestroyHash(hash);
    CryptReleaseContext(prov, 0);
    HCRYPTPROV legacy = 0;
    CryptAcquireContextW(&legacy, nullptr, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    CryptReleaseContext(legacy, 0);
    return salt;
}

const char* rsadsi_arc_oids(int which)
{
    switch (which)
    {
        case 0:
            return szOID_RSA_data;
        case 1:
            return szOID_RSA_signingTime;
        case 2:
            return szOID_RSA_MD5;
        default:
            return szOID_RSA_emailAddr;
    }
}

void other_cng_algorithms(std::vector<UCHAR> hash, std::vector<UCHAR> blob)
{
    BCRYPT_ALG_HANDLE ecdsa = nullptr;
    BCRYPT_ALG_HANDLE ecdh = nullptr;
    BCRYPT_ALG_HANDLE dh = nullptr;
    BCryptOpenAlgorithmProvider(&ecdsa, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
    BCryptOpenAlgorithmProvider(&ecdh, BCRYPT_ECDH_P256_ALGORITHM, nullptr, 0);
    BCryptOpenAlgorithmProvider(&dh, BCRYPT_DH_ALGORITHM, nullptr, 0);
    BCRYPT_KEY_HANDLE ec_key = nullptr;
    BCryptGenerateKeyPair(BCRYPT_ECDSA_P256_ALG_HANDLE, &ec_key, 256, 0);
    BCryptFinalizeKeyPair(ec_key, 0);
    ULONG sig_len = 0;
    BCryptSignHash(ec_key, nullptr, hash.data(), static_cast<ULONG>(hash.size()), nullptr, 0, &sig_len, 0);
    BCRYPT_KEY_HANDLE imported = nullptr;
    BCryptImportKeyPair(ecdsa, nullptr, BCRYPT_ECCPUBLIC_BLOB, &imported, blob.data(), static_cast<ULONG>(blob.size()), 0);
}

std::vector<UCHAR> aes_block_padding(BCRYPT_KEY_HANDLE aes_key, std::vector<UCHAR> in, std::vector<UCHAR> iv)
{
    ULONG out_len = 0;
    BCryptEncrypt(aes_key, in.data(), static_cast<ULONG>(in.size()), nullptr, iv.data(), static_cast<ULONG>(iv.size()), nullptr, 0,
                  &out_len, BCRYPT_BLOCK_PADDING);
    std::vector<UCHAR> out(out_len);
    BCryptEncrypt(aes_key, in.data(), static_cast<ULONG>(in.size()), nullptr, iv.data(), static_cast<ULONG>(iv.size()), out.data(),
                  out_len, &out_len, BCRYPT_BLOCK_PADDING);
    return out;
}

SCHANNEL_CRED tls_credentials()
{
    static ALG_ID algs[] = {CALG_RSA_KEYX, CALG_ECDH_EPHEM};
    SCHANNEL_CRED cred{};
    cred.dwVersion = SCHANNEL_CRED_VERSION;
    cred.cSupportedAlgs = 2;
    cred.palgSupportedAlgs = algs;
    return cred;
}
