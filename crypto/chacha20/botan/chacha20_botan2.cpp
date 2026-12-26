// Botan 2.x: <botan/chacha.h> was a public header; Botan::ChaCha can be constructed directly.
// Expected EncryptionAlgorithm usages:
//   ChaCha20 | direct_default_rounds | Botan::ChaCha (default ctor, 20 rounds)  | KeyLength=256
//   ChaCha20 | direct_explicit_20    | Botan::ChaCha(20)                        | KeyLength=256
//   ChaCha20 | direct_unique_ptr     | std::make_unique<Botan::ChaCha>(20)      | KeyLength=256
//   ChaCha20 | direct_chacha8        | Botan::ChaCha(8)                         | KeyLength=256 Rounds=8 (see RESEARCH.md decision)
//   ChaCha20 | legacy_dir_enum       | Botan::Cipher_Mode::create("ChaCha(20)", Botan::Cipher_Dir::ENCRYPTION) | KeyLength=256
// Expected NOT detected:
//   (none)

#include <botan/chacha.h>
#include <botan/cipher_mode.h>

#include <memory>
#include <vector>

void direct_default_rounds(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, std::vector<uint8_t> &buf)
{
    Botan::ChaCha chacha;
    chacha.set_key(key.data(), key.size());
    chacha.set_iv(iv.data(), iv.size());
    chacha.cipher1(buf.data(), buf.size());
}

void direct_explicit_20(const std::vector<uint8_t> &key, std::vector<uint8_t> &buf)
{
    Botan::ChaCha chacha(20);
    chacha.set_key(key.data(), key.size());
    chacha.write_keystream(buf.data(), buf.size());
}

std::unique_ptr<Botan::StreamCipher> direct_unique_ptr()
{
    return std::make_unique<Botan::ChaCha>(20);
}

std::unique_ptr<Botan::StreamCipher> direct_chacha8()
{
    return std::unique_ptr<Botan::StreamCipher>(new Botan::ChaCha(8));
}

std::unique_ptr<Botan::Cipher_Mode> legacy_dir_enum()
{
    return Botan::Cipher_Mode::create("ChaCha(20)", Botan::Cipher_Dir::ENCRYPTION);
}
