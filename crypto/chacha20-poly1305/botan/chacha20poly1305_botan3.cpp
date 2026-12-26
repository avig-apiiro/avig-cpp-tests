// Botan 3.x. The algorithm is named only by the string "ChaCha20Poly1305" (exact, case-sensitive).
// XChaCha20-Poly1305 is the same string with a 24-byte nonce passed to start(); 8- and 12-byte nonces give the
// original and IETF variants. The variant is therefore a runtime property.
//
// Expected EncryptionAlgorithm usages:
//   ChaCha20-Poly1305 | EncryptAead            | Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption)          | KeyLength=256
//   ChaCha20-Poly1305 | DecryptAead            | Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Decryption) | KeyLength=256
//   ChaCha20-Poly1305 | EncryptCipherMode      | Botan::Cipher_Mode::create_or_throw("ChaCha20Poly1305", ...)                          | KeyLength=256
//   ChaCha20-Poly1305 | CreateCipherMode       | Botan::Cipher_Mode::create(kAlgo, ...) (kAlgo = "ChaCha20Poly1305")                    | KeyLength=256 (needs constant resolution)
//   ChaCha20-Poly1305 | EncryptXChaCha         | Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", ...) with a 24-byte nonce        | KeyLength=256 Variant=XChaCha20-Poly1305 (runtime only)
//   ChaCha20-Poly1305 | DeprecatedGetAead      | Botan::get_aead("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption)                     | KeyLength=256 (deprecated)
//   ChaCha20-Poly1305 | DeprecatedGetCipherMode| Botan::get_cipher_mode("ChaCha20Poly1305", Botan::Cipher_Dir::Decryption)              | KeyLength=256 (deprecated)
//   ChaCha20-Poly1305 | EncryptWithPipe        | Botan::get_cipher("ChaCha20Poly1305", key, iv, Botan::Cipher_Dir::Encryption)          | KeyLength=256
//   ChaCha20-Poly1305 | EncryptWithFfi         | botan_cipher_init(&c, "ChaCha20Poly1305", BOTAN_CIPHER_INIT_FLAG_ENCRYPT)              | KeyLength=256
// Expected NOT detected:
//   set_key / set_associated_data / start / finish | generic Cipher_Mode methods
//   Botan::AutoSeeded_RNG                          | RNG

#include <botan/aead.h>
#include <botan/auto_rng.h>
#include <botan/cipher_mode.h>
#include <botan/ffi.h>
#include <botan/filters.h>
#include <botan/pipe.h>

#include <memory>
#include <string>
#include <vector>

namespace {

constexpr auto kAlgo = "ChaCha20Poly1305";

}  // namespace

Botan::secure_vector<uint8_t> EncryptAead(const Botan::secure_vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                                          const std::vector<uint8_t>& aad, const std::string& plain)
{
    auto enc = Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->set_associated_data(aad);
    Botan::secure_vector<uint8_t> buf(plain.begin(), plain.end());
    enc->start(nonce);
    enc->finish(buf);
    return buf;
}

Botan::secure_vector<uint8_t> DecryptAead(const Botan::secure_vector<uint8_t>& key, const std::vector<uint8_t>& nonce,
                                          Botan::secure_vector<uint8_t> sealed)
{
    std::unique_ptr<Botan::AEAD_Mode> dec =
        Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Decryption);
    dec->set_key(key);
    dec->start(nonce);
    dec->finish(sealed);
    return sealed;
}

Botan::secure_vector<uint8_t> EncryptCipherMode(const Botan::secure_vector<uint8_t>& key,
                                                const std::vector<uint8_t>& nonce,
                                                Botan::secure_vector<uint8_t> buf)
{
    auto mode = Botan::Cipher_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
    mode->set_key(key);
    mode->start(nonce);
    mode->finish(buf);
    return buf;
}

std::unique_ptr<Botan::Cipher_Mode> CreateCipherMode()
{
    return Botan::Cipher_Mode::create(kAlgo, Botan::Cipher_Dir::Encryption);
}

Botan::secure_vector<uint8_t> EncryptXChaCha(const Botan::secure_vector<uint8_t>& key, Botan::secure_vector<uint8_t> buf,
                                             std::vector<uint8_t>& nonceOut)
{
    Botan::AutoSeeded_RNG rng;
    auto enc = Botan::AEAD_Mode::create_or_throw("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    nonceOut = rng.random_vec<std::vector<uint8_t>>(24);
    enc->start(nonceOut);
    enc->finish(buf);
    return buf;
}

std::unique_ptr<Botan::AEAD_Mode> DeprecatedGetAead()
{
    return std::unique_ptr<Botan::AEAD_Mode>(Botan::get_aead("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption));
}

std::unique_ptr<Botan::Cipher_Mode> DeprecatedGetCipherMode()
{
    return std::unique_ptr<Botan::Cipher_Mode>(
        Botan::get_cipher_mode("ChaCha20Poly1305", Botan::Cipher_Dir::Decryption));
}

std::string EncryptWithPipe(const Botan::SymmetricKey& key, const Botan::InitializationVector& iv,
                            const std::string& plain)
{
    Botan::Pipe pipe(Botan::get_cipher("ChaCha20Poly1305", key, iv, Botan::Cipher_Dir::Encryption));
    pipe.process_msg(plain);
    return pipe.read_all_as_string(0);
}

int EncryptWithFfi(const uint8_t key[32])
{
    botan_cipher_t cipher = nullptr;
    if (botan_cipher_init(&cipher, "ChaCha20Poly1305", BOTAN_CIPHER_INIT_FLAG_ENCRYPT) != 0) {
        return -1;
    }
    int rc = botan_cipher_set_key(cipher, key, 32);
    botan_cipher_destroy(cipher);
    return rc;
}
