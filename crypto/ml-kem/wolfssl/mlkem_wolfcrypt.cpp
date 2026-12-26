// wolfSSL wolfCrypt ML-KEM (5.9.6-stable checked). Header: <wolfssl/wolfcrypt/wc_mlkem.h> in 5.9.x;
// <wolfssl/wolfcrypt/mlkem.h> in 5.8.0-5.8.4 (same API); <wolfssl/wolfcrypt/kyber.h> in <= 5.7.x (see
// mlkem_wolfcrypt_kyber_legacy.cpp). Always include <wolfssl/options.h> (or user_settings.h) first.
// Every function names ML-KEM in the symbol (wc_MlKemKey_*); the parameter set is the int `type` argument of
// wc_MlKemKey_Init / wc_MlKemKey_New: WC_ML_KEM_512 / WC_ML_KEM_768 / WC_ML_KEM_1024 (FIPS 203), or
// KYBER512 / KYBER768 / KYBER1024 (= KYBER_LEVEL1/3/5, pre-standard round-3 Kyber, flag MLKEM_KYBER).
// Since 5.8 the old wc_KyberKey_* names are macros that expand to wc_MlKemKey_* (note: wc_KyberKey_Init has the
// type FIRST: wc_KyberKey_Init(type, key, heap, devId)).
// Expected EncryptionAlgorithm usages:
//   ML-KEM | keygen_768        | wc_MlKemKey_Init arg 2 WC_ML_KEM_768            | ParameterSet=ML-KEM-768
//   ML-KEM | keygen_768        | wc_MlKemKey_MakeKey                             | CryptoFunction=keygen (ParameterSet from the Init in the same function)
//   ML-KEM | keygen_768        | wc_MlKemKey_EncodePublicKey                     | (ML-KEM, no extra property)
//   ML-KEM | encapsulate_1024  | wc_MlKemKey_Init arg 2 WC_ML_KEM_1024           | ParameterSet=ML-KEM-1024
//   ML-KEM | encapsulate_1024  | wc_MlKemKey_DecodePublicKey                     | (ML-KEM)
//   ML-KEM | encapsulate_1024  | wc_MlKemKey_Encapsulate                         | CryptoFunction=encapsulate
//   ML-KEM | decapsulate_512   | wc_MlKemKey_New arg 1 WC_ML_KEM_512             | ParameterSet=ML-KEM-512
//   ML-KEM | decapsulate_512   | wc_MlKemKey_DecodePrivateKey                    | (ML-KEM)
//   ML-KEM | decapsulate_512   | wc_MlKemKey_Decapsulate                         | CryptoFunction=decapsulate
//   ML-KEM | decapsulate_512   | wc_MlKemKey_Delete                              | (ML-KEM)
//   ML-KEM | kyber_type        | wc_MlKemKey_Init arg 2 KYBER768                 | ParameterSet=ML-KEM-768 (pre-standard Kyber)
//   ML-KEM | kyber_compat_macro| wc_KyberKey_Init arg 1 KYBER_LEVEL5             | ParameterSet=ML-KEM-1024 (pre-standard Kyber, compat macro)
//   ML-KEM | kyber_compat_macro| wc_KyberKey_MakeKey                             | CryptoFunction=keygen
//   ML-KEM | MlKemHolder       | wc_MlKemKey_Init arg 2 kLevel (constexpr int = WC_ML_KEM_768) | ParameterSet=ML-KEM-768 (needs constant resolution)
// Expected NOT detected:
//   wc_InitRng / wc_FreeRng | RNG
//   WC_ML_KEM_768_CIPHER_TEXT_SIZE / WC_ML_KEM_SS_SZ | size constants only

#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>

#include <cstdint>
#include <vector>

std::vector<unsigned char> keygen_768(WC_RNG* rng, MlKemKey* key)
{
    std::vector<unsigned char> pub;
    if (wc_MlKemKey_Init(key, WC_ML_KEM_768, nullptr, INVALID_DEVID) != 0)
    {
        return pub;
    }
    if (wc_MlKemKey_MakeKey(key, rng) != 0)
    {
        return pub;
    }
    word32 len = 0;
    wc_MlKemKey_PublicKeySize(key, &len);
    pub.resize(len);
    wc_MlKemKey_EncodePublicKey(key, pub.data(), len);
    return pub;
}

int encapsulate_1024(WC_RNG* rng, const std::vector<unsigned char>& peer, std::vector<unsigned char>& ct,
                     unsigned char (&ss)[WC_ML_KEM_SS_SZ])
{
    MlKemKey key;
    int rc = wc_MlKemKey_Init(&key, WC_ML_KEM_1024, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_MlKemKey_DecodePublicKey(&key, peer.data(), static_cast<word32>(peer.size()));
    }
    if (rc == 0)
    {
        word32 ctLen = 0;
        wc_MlKemKey_CipherTextSize(&key, &ctLen);
        ct.resize(ctLen);
        rc = wc_MlKemKey_Encapsulate(&key, ct.data(), ss, rng);
    }
    wc_MlKemKey_Free(&key);
    return rc;
}

int decapsulate_512(const std::vector<unsigned char>& priv, const std::vector<unsigned char>& ct,
                    unsigned char (&ss)[WC_ML_KEM_SS_SZ])
{
    MlKemKey* key = wc_MlKemKey_New(WC_ML_KEM_512, nullptr, INVALID_DEVID);
    if (key == nullptr)
    {
        return -1;
    }
    int rc = wc_MlKemKey_DecodePrivateKey(key, priv.data(), static_cast<word32>(priv.size()));
    if (rc == 0)
    {
        rc = wc_MlKemKey_Decapsulate(key, ss, ct.data(), static_cast<word32>(ct.size()));
    }
    wc_MlKemKey_Delete(key, &key);
    return rc;
}

int kyber_type(WC_RNG* rng)
{
    MlKemKey key;
    int rc = wc_MlKemKey_Init(&key, KYBER768, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_MlKemKey_MakeKey(&key, rng);
    }
    wc_MlKemKey_Free(&key);
    return rc;
}

int kyber_compat_macro(WC_RNG* rng)
{
    KyberKey key;
    int rc = wc_KyberKey_Init(KYBER_LEVEL5, &key, nullptr, INVALID_DEVID);
    if (rc == 0)
    {
        rc = wc_KyberKey_MakeKey(&key, rng);
    }
    wc_KyberKey_Free(&key);
    return rc;
}

class MlKemHolder
{
  public:
    static constexpr int kLevel = WC_ML_KEM_768;

    explicit MlKemHolder(WC_RNG* rng)
    {
        m_ok = wc_MlKemKey_Init(&m_key, kLevel, nullptr, INVALID_DEVID) == 0 && wc_MlKemKey_MakeKey(&m_key, rng) == 0;
    }

    ~MlKemHolder()
    {
        wc_MlKemKey_Free(&m_key);
    }

    MlKemHolder(const MlKemHolder&) = delete;
    MlKemHolder& operator=(const MlKemHolder&) = delete;

  private:
    MlKemKey m_key{};
    bool m_ok = false;
};
