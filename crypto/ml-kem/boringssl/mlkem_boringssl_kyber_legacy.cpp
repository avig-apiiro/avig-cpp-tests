// BoringSSL pre-standard Kyber768 (round 3), REMOVED from public headers in Aug 2025. Header was <openssl/kyber.h>
// (2023-02..2024-02) and then <openssl/experimental/kyber.h> behind OPENSSL_UNSTABLE_EXPERIMENTAL_KYBER until removal.
// Only Kyber768 existed; the symbol does not carry the level, KYBER_* is always 768.
// Build only against a BoringSSL checkout from 2024-02..2025-08 (e.g. Chromium/Envoy pins of that period).
// Expected EncryptionAlgorithm usages:
//   ML-KEM | kyber_keygen     | KYBER_generate_key        | ParameterSet=ML-KEM-768 CryptoFunction=keygen (pre-standard Kyber768)
//   ML-KEM | kyber_keygen     | KYBER_public_from_private | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | kyber_encap      | KYBER_parse_public_key    | ParameterSet=ML-KEM-768
//   ML-KEM | kyber_encap      | KYBER_encap               | ParameterSet=ML-KEM-768 CryptoFunction=encapsulate
//   ML-KEM | kyber_decap      | KYBER_decap               | ParameterSet=ML-KEM-768 CryptoFunction=decapsulate
//   ML-KEM | kyber_marshal    | KYBER_marshal_public_key / KYBER_marshal_private_key | ParameterSet=ML-KEM-768
// Expected NOT detected:
//   KYBER_PUBLIC_KEY_BYTES / KYBER_CIPHERTEXT_BYTES | size constants only

#define OPENSSL_UNSTABLE_EXPERIMENTAL_KYBER
#include <openssl/bytestring.h>
#include <openssl/experimental/kyber.h>

#include <cstdint>
#include <vector>

void kyber_keygen(uint8_t (&encodedPublic)[KYBER_PUBLIC_KEY_BYTES], KYBER_private_key* priv, KYBER_public_key* pub)
{
    KYBER_generate_key(encodedPublic, priv);
    KYBER_public_from_private(pub, priv);
}

bool kyber_encap(const std::vector<uint8_t>& peer, uint8_t (&ciphertext)[KYBER_CIPHERTEXT_BYTES],
                 uint8_t (&secret)[KYBER_SHARED_SECRET_BYTES])
{
    CBS cbs;
    CBS_init(&cbs, peer.data(), peer.size());
    KYBER_public_key pub;
    if (!KYBER_parse_public_key(&pub, &cbs))
    {
        return false;
    }
    KYBER_encap(ciphertext, secret, &pub);
    return true;
}

void kyber_decap(const KYBER_private_key& priv, const uint8_t (&ciphertext)[KYBER_CIPHERTEXT_BYTES],
                 uint8_t (&secret)[KYBER_SHARED_SECRET_BYTES])
{
    KYBER_decap(secret, ciphertext, &priv);
}

bool kyber_marshal(CBB* out, const KYBER_public_key& pub, const KYBER_private_key& priv)
{
    return KYBER_marshal_public_key(out, &pub) && KYBER_marshal_private_key(out, &priv);
}
