// BoringSSL X-Wing KEM (draft-connolly-cfrg-xwing-kem: ML-KEM-768 + X25519 with a SHA3 combiner), added 2025-04.
// The algorithm is named by the symbol: every XWING_* function, the struct XWING_private_key, the XWING_*_BYTES
// size macros, and the HPKE KEM getter EVP_hpke_xwing() (HPKE KEM id EVP_HPKE_XWING = 0x647a). There is no
// EVP_PKEY type or string name for X-Wing in BoringSSL. Header: openssl/xwing (and openssl/hpke for HPKE).
// Expected EncryptionAlgorithm usages:
//   Hybrid-ML-KEM | xwing_keygen              | XWING_generate_key                    | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | xwing_public_from_private | XWING_public_from_private             | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | xwing_encapsulate         | XWING_encap                           | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   Hybrid-ML-KEM | xwing_encapsulate_derand  | XWING_encap_external_entropy          | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   Hybrid-ML-KEM | xwing_decapsulate         | XWING_decap                           | ParameterSet=ML-KEM-768 CryptoFunction=decapsulate
//   Hybrid-ML-KEM | xwing_serialize           | XWING_marshal_private_key / XWING_parse_private_key | ParameterSet=ML-KEM-768
//   Hybrid-ML-KEM | XWingKeyPair (class)      | XWING_generate_key in member function, XWING_private_key member | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | hpke_xwing_receiver_key   | EVP_hpke_xwing passed to EVP_HPKE_KEY_generate | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   Hybrid-ML-KEM | hpke_xwing_seal           | EVP_hpke_xwing passed to EVP_HPKE_CTX_setup_sender | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
// Expected NOT detected:
//   EVP_hpke_hkdf_sha256 / EVP_hpke_aes_256_gcm  | HPKE KDF / AEAD of the same suite (HKDF / AES labels, not this one)

#include <openssl/bytestring.h>
#include <openssl/hpke.h>
#include <openssl/xwing.h>

#include <array>
#include <cstdint>
#include <vector>

bool xwing_keygen(uint8_t publicKey[XWING_PUBLIC_KEY_BYTES], XWING_private_key* privateKey)
{
    return XWING_generate_key(publicKey, privateKey) == 1;
}

bool xwing_public_from_private(const XWING_private_key& privateKey, std::array<uint8_t, XWING_PUBLIC_KEY_BYTES>& out)
{
    return XWING_public_from_private(out.data(), &privateKey) == 1;
}

bool xwing_encapsulate(const uint8_t* peerPublicKey, std::vector<uint8_t>& ciphertext, std::vector<uint8_t>& secret)
{
    ciphertext.resize(XWING_CIPHERTEXT_BYTES);
    secret.resize(XWING_SHARED_SECRET_BYTES);
    return XWING_encap(ciphertext.data(), secret.data(), peerPublicKey) == 1;
}

bool xwing_encapsulate_derand(const uint8_t* peerPublicKey, const uint8_t eseed[64], uint8_t* ciphertext,
                              uint8_t* secret)
{
    return XWING_encap_external_entropy(ciphertext, secret, peerPublicKey, eseed) == 1;
}

bool xwing_decapsulate(const XWING_private_key* privateKey, const uint8_t* ciphertext,
                       uint8_t secret[XWING_SHARED_SECRET_BYTES])
{
    return XWING_decap(secret, ciphertext, privateKey) == 1;
}

bool xwing_serialize(const XWING_private_key& privateKey, std::vector<uint8_t>& encoded, XWING_private_key* roundTrip)
{
    bssl::ScopedCBB cbb;
    uint8_t* data = nullptr;
    size_t length = 0;
    if (!CBB_init(cbb.get(), XWING_PRIVATE_KEY_BYTES) || !XWING_marshal_private_key(cbb.get(), &privateKey)
        || !CBB_finish(cbb.get(), &data, &length))
    {
        return false;
    }
    encoded.assign(data, data + length);
    OPENSSL_free(data);
    CBS cbs;
    CBS_init(&cbs, encoded.data(), encoded.size());
    return XWING_parse_private_key(roundTrip, &cbs) == 1;
}

class XWingKeyPair
{
public:
    bool Generate()
    {
        return XWING_generate_key(publicKey_.data(), &privateKey_) == 1;
    }

private:
    std::array<uint8_t, XWING_PUBLIC_KEY_BYTES> publicKey_{};
    XWING_private_key privateKey_{};
};

bssl::UniquePtr<EVP_HPKE_KEY> hpke_xwing_receiver_key()
{
    bssl::UniquePtr<EVP_HPKE_KEY> key(EVP_HPKE_KEY_new());
    if (!key || !EVP_HPKE_KEY_generate(key.get(), EVP_hpke_xwing()))
    {
        return nullptr;
    }
    return key;
}

bool hpke_xwing_seal(const uint8_t* recipientPublicKey, size_t recipientPublicKeyLength, std::vector<uint8_t>& enc)
{
    bssl::ScopedEVP_HPKE_CTX ctx;
    enc.resize(EVP_HPKE_MAX_ENC_LENGTH);
    size_t encLength = 0;
    const uint8_t info[] = {'a', 'p', 'p'};
    bool ok = EVP_HPKE_CTX_setup_sender(ctx.get(), enc.data(), &encLength, enc.size(), EVP_hpke_xwing(),
                                        EVP_hpke_hkdf_sha256(), EVP_hpke_aes_256_gcm(), recipientPublicKey,
                                        recipientPublicKeyLength, info, sizeof(info));
    enc.resize(encLength);
    return ok;
}
