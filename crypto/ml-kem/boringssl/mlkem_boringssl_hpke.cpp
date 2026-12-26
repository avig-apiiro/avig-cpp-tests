// BoringSSL / AWS-LC HPKE with a pure ML-KEM KEM (draft-ietf-hpke-pq; KEM ids 0x0040/0x0041/0x0042).
// <openssl/hpke.h>: EVP_hpke_mlkem768() / EVP_hpke_mlkem1024() (both libraries); EVP_hpke_mlkem512() is AWS-LC only.
// The KEM getter names ML-KEM and the level. EVP_hpke_xwing() (BoringSSL) is the hybrid and must not match.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | hpke_keygen_768    | EVP_hpke_mlkem768 (arg of EVP_HPKE_KEY_generate)     | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | hpke_seal_1024     | EVP_hpke_mlkem1024 (arg of EVP_HPKE_CTX_setup_sender) | ParameterSet=ML-KEM-1024 CryptoFunction=encapsulate
//   ML-KEM | hpke_load_768      | EVP_hpke_mlkem768 (arg of EVP_HPKE_KEY_init)          | ParameterSet=ML-KEM-768
//   ML-KEM | kHpkeKemId         | EVP_HPKE_MLKEM768 (KEM id constant)                   | ParameterSet=ML-KEM-768 (optional)
// Expected NOT detected:
//   EVP_HPKE_KEY_generate / EVP_HPKE_CTX_setup_sender / EVP_HPKE_CTX_setup_recipient | generic; the KEM argument decides
//   EVP_hpke_hkdf_sha256 / EVP_hpke_aes_128_gcm                                    | KDF / AEAD of the suite, not ML-KEM
//   hpke_hybrid_keygen: EVP_hpke_xwing                                              | hybrid X-Wing -> "Hybrid-ML-KEM" (BoringSSL only)

#include <openssl/hpke.h>

#include <cstdint>
#include <vector>

[[maybe_unused]] static const uint16_t kHpkeKemId = EVP_HPKE_MLKEM768;

bool hpke_keygen_768(EVP_HPKE_KEY* key)
{
    return EVP_HPKE_KEY_generate(key, EVP_hpke_mlkem768()) == 1;
}

std::vector<uint8_t> hpke_seal_1024(EVP_HPKE_CTX* ctx, const std::vector<uint8_t>& peerPublic)
{
    std::vector<uint8_t> enc(EVP_HPKE_MAX_ENC_LENGTH);
    size_t encLen = 0;
    static const uint8_t kInfo[] = {'d', 'e', 'm', 'o'};
    if (!EVP_HPKE_CTX_setup_sender(ctx, enc.data(), &encLen, enc.size(), EVP_hpke_mlkem1024(), EVP_hpke_hkdf_sha256(),
                                   EVP_hpke_aes_128_gcm(), peerPublic.data(), peerPublic.size(), kInfo, sizeof(kInfo)))
    {
        return {};
    }
    enc.resize(encLen);
    return enc;
}

bool hpke_load_768(EVP_HPKE_KEY* key, const std::vector<uint8_t>& seed)
{
    return EVP_HPKE_KEY_init(key, EVP_hpke_mlkem768(), seed.data(), seed.size()) == 1;
}

bool hpke_hybrid_keygen(EVP_HPKE_KEY* key)
{
    return EVP_HPKE_KEY_generate(key, EVP_hpke_xwing()) == 1;
}
