// Expected EncryptionAlgorithm usages:
//   (none with label ChaCha20)
// Expected NOT detected:
//   Botan::AEAD_Mode::create("ChaCha20Poly1305", ...)   | ChaCha20-Poly1305 AEAD - separate label; string starts with "ChaCha20"
//   Botan::Cipher_Mode::create("ChaCha20Poly1305", ...) | same AEAD through the generic factory
//   botan_cipher_init(..., "ChaCha20Poly1305", ...)     | same AEAD through FFI
//   Botan::StreamCipher::create("Salsa20")              | Salsa20 family (XSalsa20 = Salsa20 + 24-byte IV), different algorithm
//   Botan::ChaCha_RNG                                   | ChaCha20-based CSPRNG, not an encryption use
//   Botan::StreamCipher::create("CTR(AES-256)")         | different algorithm (AES)

#include <botan/aead.h>
#include <botan/chacha_rng.h>
#include <botan/ffi.h>
#include <botan/stream_cipher.h>

#include <memory>

std::unique_ptr<Botan::AEAD_Mode> aead_direct()
{
    return Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> aead_generic()
{
    return Botan::Cipher_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Decryption);
}

int aead_ffi()
{
    botan_cipher_t c = nullptr;
    return botan_cipher_init(&c, "ChaCha20Poly1305", BOTAN_CIPHER_INIT_FLAG_ENCRYPT);
}

void salsa_and_ctr()
{
    auto salsa = Botan::StreamCipher::create("Salsa20");
    auto ctr = Botan::StreamCipher::create("CTR(AES-256)");
}

void rng(uint8_t *out, size_t len)
{
    Botan::ChaCha_RNG prng;
    prng.randomize(out, len);
}
