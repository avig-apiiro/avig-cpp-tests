// Botan 2.x (EOL since 2025 but still packaged by many distros). In Botan 2 the concrete classes were public
// (botan/chacha20poly1305.h); in Botan 3 that header moved to botan/internal and only the string factory remains.
//
// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | ConcreteEncryption  | Botan::ChaCha20Poly1305_Encryption (botan/chacha20poly1305)          | KeyLength=256
//   ChaCha20-Poly1305 | ConcreteDecryption  | Botan::ChaCha20Poly1305_Decryption (botan/chacha20poly1305)          | KeyLength=256
//   ChaCha20-Poly1305 | Botan2GetAead       | Botan::get_aead("ChaCha20Poly1305", Botan::ENCRYPTION)               | KeyLength=256
//   ChaCha20-Poly1305 | Botan2Factory       | Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::DECRYPTION)      | KeyLength=256
// Expected NOT detected:
//   Botan::ENCRYPTION / Botan::DECRYPTION | direction enum only

#include <botan/aead.h>
#include <botan/chacha20poly1305.h>

#include <memory>
#include <vector>

void ConcreteEncryption(const Botan::secure_vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                        Botan::secure_vector<uint8_t>& buf)
{
    Botan::ChaCha20Poly1305_Encryption enc;
    enc.set_key(key);
    enc.start(nonce);
    enc.finish(buf);
}

void ConcreteDecryption(const Botan::secure_vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                        Botan::secure_vector<uint8_t>& buf)
{
    auto dec = std::make_unique<Botan::ChaCha20Poly1305_Decryption>();
    dec->set_key(key);
    dec->start(nonce);
    dec->finish(buf);
}

std::unique_ptr<Botan::AEAD_Mode> Botan2GetAead()
{
    return std::unique_ptr<Botan::AEAD_Mode>(Botan::get_aead("ChaCha20Poly1305", Botan::ENCRYPTION));
}

std::unique_ptr<Botan::AEAD_Mode> Botan2Factory()
{
    return Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::DECRYPTION);
}
