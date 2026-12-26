// Botan 3.x: the ChaCha class header is internal, so ChaCha20 is reachable only by name through the factories.
// Expected EncryptionAlgorithm usages:
//   ChaCha20 | stream_create_chacha20    | Botan::StreamCipher::create("ChaCha20")            | KeyLength=256
//   ChaCha20 | stream_create_rounds      | Botan::StreamCipher::create_or_throw("ChaCha(20)") | KeyLength=256
//   ChaCha20 | stream_create_bare        | Botan::StreamCipher::create("ChaCha")              | KeyLength=256 (rounds default 20)
//   ChaCha20 | stream_create_chacha12    | Botan::StreamCipher::create("ChaCha(12)")          | KeyLength=256 Rounds=12 (see RESEARCH.md decision)
//   ChaCha20 | xchacha_via_24_byte_nonce | Botan::StreamCipher::create("ChaCha(20)") + set_iv(24 bytes) | KeyLength=256 (XChaCha20 only at runtime)
//   ChaCha20 | mode_create               | Botan::Cipher_Mode::create("ChaCha(20)", Encryption) | KeyLength=256
//   ChaCha20 | mode_create_or_throw_dec  | Botan::Cipher_Mode::create_or_throw("ChaCha20", Decryption) | KeyLength=256
//   ChaCha20 | named_constant            | Botan::StreamCipher::create(kStreamAlgo) with constexpr "ChaCha(20)" | KeyLength=256 (stretch: constant propagation)
//   ChaCha20 | ChaChaChannel::ChaChaChannel | Botan::StreamCipher::create_or_throw("ChaCha20") in member initializer | KeyLength=256
// Expected NOT detected:
//   Botan::StreamCipher::create(algoFromConfig) | algorithm name is not a literal

#include <botan/cipher_mode.h>
#include <botan/stream_cipher.h>

#include <array>
#include <memory>
#include <span>
#include <string>
#include <vector>

void stream_create_chacha20(std::span<const uint8_t> key, std::span<const uint8_t> nonce, std::vector<uint8_t> &buf)
{
    auto cipher = Botan::StreamCipher::create("ChaCha20");
    cipher->set_key(key);
    cipher->set_iv(nonce);
    cipher->cipher1(buf.data(), buf.size());
}

std::unique_ptr<Botan::StreamCipher> stream_create_rounds()
{
    return Botan::StreamCipher::create_or_throw("ChaCha(20)");
}

void stream_create_bare(std::span<const uint8_t> key, std::span<uint8_t> inout)
{
    std::unique_ptr<Botan::StreamCipher> cipher = Botan::StreamCipher::create("ChaCha");
    cipher->set_key(key);
    cipher->set_iv(nullptr, 0);
    cipher->encipher(inout);
}

std::unique_ptr<Botan::StreamCipher> stream_create_chacha12()
{
    return Botan::StreamCipher::create("ChaCha(12)");
}

void xchacha_via_24_byte_nonce(std::span<const uint8_t> key, const std::array<uint8_t, 24> &nonce, std::span<uint8_t> inout)
{
    auto cipher = Botan::StreamCipher::create_or_throw("ChaCha(20)");
    cipher->set_key(key);
    cipher->set_iv(nonce.data(), nonce.size());
    cipher->encrypt(inout);
}

Botan::secure_vector<uint8_t> mode_create(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                                          Botan::secure_vector<uint8_t> data)
{
    auto enc = Botan::Cipher_Mode::create("ChaCha(20)", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(nonce);
    enc->finish(data);
    return data;
}

Botan::secure_vector<uint8_t> mode_create_or_throw_dec(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                                                       Botan::secure_vector<uint8_t> data)
{
    auto dec = Botan::Cipher_Mode::create_or_throw("ChaCha20", Botan::Cipher_Dir::Decryption);
    dec->set_key(key);
    dec->start(nonce);
    dec->finish(data);
    return data;
}

constexpr const char *kStreamAlgo = "ChaCha(20)";

std::unique_ptr<Botan::StreamCipher> named_constant()
{
    return Botan::StreamCipher::create(kStreamAlgo);
}

class ChaChaChannel {
public:
    explicit ChaChaChannel(std::span<const uint8_t> key) : cipher_(Botan::StreamCipher::create_or_throw("ChaCha20"))
    {
        cipher_->set_key(key);
    }

    void seal(std::span<const uint8_t> nonce, std::span<uint8_t> inout)
    {
        cipher_->set_iv(nonce);
        cipher_->encipher(inout);
    }

private:
    std::unique_ptr<Botan::StreamCipher> cipher_;
};

std::unique_ptr<Botan::StreamCipher> from_config(const std::string &algoFromConfig)
{
    return Botan::StreamCipher::create(algoFromConfig);
}
