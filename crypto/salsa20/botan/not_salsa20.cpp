// Botan 2.x / 3.x. Salsa20-related symbols and strings that must NOT get the Salsa20 label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label Salsa20)
// Expected NOT detected:
//   Botan::PasswordHashFamily::create("Scrypt") / create_or_throw("Scrypt") | scrypt KDF (uses Salsa20/8 core internally)
//   Botan::Scrypt (botan/scrypt.h) / Botan::scrypt(...)                     | scrypt KDF
//   botan_pwdhash("Scrypt", ...) / botan_scrypt(...)                         | scrypt KDF through FFI
//   Botan::Salsa20::salsa_core / Botan::Salsa20::hsalsa20 (Botan 2 public statics) | core permutation / HSalsa20 subkey derivation, not encryption
//   Botan::StreamCipher::create("ChaCha20") / "ChaCha(20)"                  | ChaCha20, different algorithm
//   Botan::StreamCipher::create("XSalsa20") / "Salsa20/12" / "salsa20"      | not Botan algorithm names (create returns nullptr in Botan 3, comparison is exact and case-sensitive)
//   Botan::Cipher_Mode::create("ChaCha20Poly1305", ...)                     | ChaCha20-Poly1305 AEAD

#include <botan/cipher_mode.h>
#include <botan/ffi.h>
#include <botan/pwdhash.h>
#include <botan/salsa20.h>
#include <botan/scrypt.h>
#include <botan/stream_cipher.h>

#include <array>
#include <string>
#include <vector>

std::vector<uint8_t> derive_scrypt(const std::string &password, const std::vector<uint8_t> &salt)
{
    std::vector<uint8_t> out(32);
    auto family = Botan::PasswordHashFamily::create_or_throw("Scrypt");
    auto hash = family->from_params(32768, 8, 1);
    hash->derive_key(out.data(), out.size(), password.data(), password.size(), salt.data(), salt.size());
    if (auto maybe = Botan::PasswordHashFamily::create("Scrypt"))
    {
        maybe->from_params(16384, 8, 1)->derive_key(out.data(), out.size(), password.data(), password.size(), salt.data(),
                                                   salt.size());
    }
    Botan::Scrypt direct(16384, 8, 1);
    direct.derive_key(out.data(), out.size(), password.data(), password.size(), salt.data(), salt.size());
    return out;
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"

void legacy_scrypt(std::vector<uint8_t> &out, std::string_view password, const std::vector<uint8_t> &salt)
{
    Botan::scrypt(out.data(), out.size(), password, salt.data(), salt.size(), 16384, 8, 1);
}

#pragma GCC diagnostic pop

int ffi_scrypt(std::vector<uint8_t> &out, const std::string &password, const std::vector<uint8_t> &salt)
{
    if (botan_pwdhash("Scrypt", 16384, 8, 1, out.data(), out.size(), password.c_str(), password.size(), salt.data(),
                      salt.size()) != 0)
    {
        return -1;
    }
    return botan_scrypt(out.data(), out.size(), password.c_str(), salt.data(), salt.size(), 16384, 8, 1);
}

void core_helpers(uint8_t block[64], const uint32_t input[16], uint32_t subkey[8])
{
    Botan::Salsa20::salsa_core(block, input, 8);
    Botan::Salsa20::hsalsa20(subkey, input);
}

void other_names()
{
    auto chacha = Botan::StreamCipher::create("ChaCha20");
    auto chacha_rounds = Botan::StreamCipher::create("ChaCha(20)");
    auto not_a_name = Botan::StreamCipher::create("XSalsa20");
    auto not_a_name_either = Botan::StreamCipher::create("Salsa20/12");
    auto wrong_case = Botan::StreamCipher::create("salsa20");
    auto aead = Botan::Cipher_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
}
