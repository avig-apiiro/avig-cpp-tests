// BoringSSL (and LibreSSL, which has the same EVP_AEAD API in <openssl/evp.h>).
// Expected EncryptionAlgorithm usages:
//   (none with label ChaCha20)
// Expected NOT detected:
//   EVP_aead_chacha20_poly1305  | ChaCha20-Poly1305 AEAD - separate label
//   EVP_aead_xchacha20_poly1305 | XChaCha20-Poly1305 AEAD - separate label; contains "xchacha20" as a substring

#include <openssl/aead.h>

const EVP_AEAD *pick_aead(bool extendedNonce)
{
    if (extendedNonce) {
        return EVP_aead_xchacha20_poly1305();
    }
    return EVP_aead_chacha20_poly1305();
}
