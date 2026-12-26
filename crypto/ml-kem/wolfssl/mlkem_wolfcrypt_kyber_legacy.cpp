// wolfSSL <= 5.7.x (5.7.6-stable checked): pre-FIPS-203 headers <wolfssl/wolfcrypt/kyber.h> (API) and
// <wolfssl/wolfcrypt/wc_kyber.h> (complete KyberKey type, needed for stack keys), real functions
// wc_KyberKey_* (type FIRST in Init). Types KYBER512 / KYBER768 / KYBER1024 (= KYBER_LEVEL1/3/5, flag KYBER_ORIGINAL)
// select round-3 Kyber; 5.7.x also defines WC_ML_KEM_512 / _768 / _1024 in kyber.h, which select FIPS 203 ML-KEM
// through the same wc_KyberKey_* functions.
// Build against wolfSSL 5.7.x headers only.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | legacy_keygen | wc_KyberKey_Init arg 1 KYBER768      | ParameterSet=ML-KEM-768
//   ML-KEM | legacy_keygen | wc_KyberKey_MakeKey                  | CryptoFunction=keygen
//   ML-KEM | legacy_encap  | wc_KyberKey_Init arg 1 KYBER_LEVEL1  | ParameterSet=ML-KEM-512
//   ML-KEM | legacy_encap  | wc_KyberKey_DecodePublicKey          | (ML-KEM)
//   ML-KEM | legacy_encap  | wc_KyberKey_Encapsulate              | CryptoFunction=encapsulate
//   ML-KEM | legacy_decap  | wc_KyberKey_Init arg 1 KYBER1024     | ParameterSet=ML-KEM-1024
//   ML-KEM | legacy_decap  | wc_KyberKey_Decapsulate              | CryptoFunction=decapsulate
//   ML-KEM | legacy_fips203| wc_KyberKey_Init arg 1 WC_ML_KEM_768 | ParameterSet=ML-KEM-768 (FIPS 203 through the Kyber-named API)
// Expected NOT detected:
//   KYBER768_CIPHER_TEXT_SIZE / KYBER_SS_SZ | size constants only

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/kyber.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_kyber.h>

#include <vector>

int legacy_keygen(WC_RNG* rng, KyberKey* key)
{
    int rc = wc_KyberKey_Init(KYBER768, key, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_KyberKey_MakeKey(key, rng);
    }
    return rc;
}

int legacy_encap(WC_RNG* rng, const std::vector<unsigned char>& peer, unsigned char* ct, unsigned char* ss)
{
    KyberKey key;
    int rc = wc_KyberKey_Init(KYBER_LEVEL1, &key, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_KyberKey_DecodePublicKey(&key, peer.data(), static_cast<word32>(peer.size()));
    }
    if (rc == 0)
    {
        rc = wc_KyberKey_Encapsulate(&key, ct, ss, rng);
    }
    wc_KyberKey_Free(&key);
    return rc;
}

int legacy_decap(KyberKey* key, const unsigned char* ct, word32 ctLen, unsigned char* ss)
{
    int rc = wc_KyberKey_Init(KYBER1024, key, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_KyberKey_Decapsulate(key, ss, ct, ctLen);
    }
    return rc;
}

int legacy_fips203(WC_RNG* rng, KyberKey* key)
{
    int rc = wc_KyberKey_Init(WC_ML_KEM_768, key, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_KyberKey_MakeKey(key, rng);
    }
    return rc;
}
