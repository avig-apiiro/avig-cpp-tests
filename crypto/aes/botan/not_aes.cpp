// False-positive traps for AES detection in Botan 3 code.
// Expected EncryptionAlgorithm usages:
//   (none for AES in this file)
// Expected NOT detected:
//   Cipher_Mode::create "Serpent/GCM" / "Twofish/CBC/PKCS7" / "Camellia-256/OCB" / "ARIA-128/GCM" / "SM4/CTR-BE" | other block ciphers in the same mode grammar
//   AEAD_Mode::create "ChaCha20Poly1305" / "Ascon-AEAD128" | different AEADs
//   BlockCipher::create "AES" | not a valid Botan name (needs a size suffix); returns nullptr
//   BlockCipher::create "aes-128" | Botan names are case-sensitive; returns nullptr
//   Botan::CryptoBox::encrypt | password box built on Serpent/CTR-BE + HMAC(SHA-512), not AES
//   MessageAuthenticationCode::create "HMAC(SHA-256)" / "CMAC(Serpent)" | MAC not over AES
//   TLS policy string "AES-256/GCM" inside allowed_ciphers() override | TLS policy (separate detection), not a direct AES call

#include <botan/aead.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/cryptobox.h>
#include <botan/mac.h>
#include <botan/rng.h>
#include <botan/tls_policy.h>

#include <memory>
#include <string>
#include <vector>

void other_ciphers()
{
    auto a = Botan::Cipher_Mode::create("Serpent/GCM", Botan::Cipher_Dir::Encryption);
    auto b = Botan::Cipher_Mode::create("Twofish/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    auto c = Botan::Cipher_Mode::create("Camellia-256/OCB", Botan::Cipher_Dir::Encryption);
    auto d = Botan::Cipher_Mode::create("ARIA-128/GCM", Botan::Cipher_Dir::Encryption);
    auto e = Botan::Cipher_Mode::create("SM4/CTR-BE", Botan::Cipher_Dir::Encryption);
    auto f = Botan::AEAD_Mode::create("ChaCha20Poly1305", Botan::Cipher_Dir::Encryption);
    auto g = Botan::AEAD_Mode::create("Ascon-AEAD128", Botan::Cipher_Dir::Encryption);
}

void invalid_names()
{
    auto noSize = Botan::BlockCipher::create("AES");
    auto lower = Botan::BlockCipher::create("aes-128");
}

#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
std::string password_box(const std::vector<uint8_t>& pt, const std::string& password, Botan::RandomNumberGenerator& rng)
{
    return Botan::CryptoBox::encrypt(pt.data(), pt.size(), password, rng);
}
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

void other_macs()
{
    auto hmac = Botan::MessageAuthenticationCode::create("HMAC(SHA-256)");
    auto cmacSerpent = Botan::MessageAuthenticationCode::create("CMAC(Serpent)");
}

class StrictPolicy : public Botan::TLS::Strict_Policy {
public:
    std::vector<std::string> allowed_ciphers() const override { return {"AES-256/GCM", "ChaCha20Poly1305"}; }
};
