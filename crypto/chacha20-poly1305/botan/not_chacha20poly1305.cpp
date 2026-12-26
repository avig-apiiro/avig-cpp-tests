// Expected EncryptionAlgorithm usages:
//   (none for ChaCha20-Poly1305)
// Expected NOT detected:
//   Botan::StreamCipher::create("ChaCha(20)")           | plain ChaCha20 stream cipher, label "ChaCha20"
//   Botan::StreamCipher::create("ChaCha20")             | plain ChaCha20 alias; a prefix of "ChaCha20Poly1305", so the argument regex must be anchored
//   Botan::Cipher_Mode::create("ChaCha(20)", ...)       | Cipher_Mode falls back to a plain stream cipher, label "ChaCha20"
//   Botan::MessageAuthenticationCode::create("Poly1305") | standalone Poly1305 MAC
//   Botan::AEAD_Mode::create("AES-256/GCM", ...)        | AES-GCM
//   Botan::AEAD_Mode::create("ChaCha20-Poly1305", ...)  | not a Botan name; returns nullptr at runtime (only "ChaCha20Poly1305" works)
//   TlsPolicy::allowed_ciphers() returning "ChaCha20Poly1305" | TLS cipher policy string, belongs to TLS detection

#include <botan/aead.h>
#include <botan/cipher_mode.h>
#include <botan/mac.h>
#include <botan/stream_cipher.h>
#include <botan/tls_policy.h>

#include <memory>
#include <string>
#include <vector>

std::unique_ptr<Botan::StreamCipher> PlainChaCha()
{
    return Botan::StreamCipher::create_or_throw("ChaCha(20)");
}

std::unique_ptr<Botan::StreamCipher> PlainChaChaAlias()
{
    return Botan::StreamCipher::create("ChaCha20");
}

std::unique_ptr<Botan::Cipher_Mode> PlainChaChaAsMode()
{
    return Botan::Cipher_Mode::create("ChaCha(20)", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::MessageAuthenticationCode> Poly1305Only()
{
    return Botan::MessageAuthenticationCode::create_or_throw("Poly1305");
}

std::unique_ptr<Botan::AEAD_Mode> AesGcm()
{
    return Botan::AEAD_Mode::create_or_throw("AES-256/GCM", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::AEAD_Mode> WrongSpelling()
{
    return Botan::AEAD_Mode::create("ChaCha20-Poly1305", Botan::Cipher_Dir::Encryption);
}

class TlsPolicy final : public Botan::TLS::Policy {
   public:
      std::vector<std::string> allowed_ciphers() const override { return {"ChaCha20Poly1305", "AES-256/GCM"}; }
};
