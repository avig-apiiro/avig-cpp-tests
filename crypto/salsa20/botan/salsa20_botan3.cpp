// Botan 3.x. The Salsa20 class header is internal; Salsa20 is reachable only by the string "Salsa20" passed to a
// factory (exact, case-sensitive comparison `algo_spec == "Salsa20"` in StreamCipher::create; Cipher_Mode::create
// forwards a spec without "/" to StreamCipher::create). There is no other spelling: no "XSalsa20", no
// "Salsa20(12)", no "Salsa20/8". XSalsa20 is the same "Salsa20" object keyed with a 24-byte IV (valid IV lengths
// 0, 8, 24), visible only at runtime. Always 20 rounds. Key is 16 or 32 bytes (Key_Length_Specification(16, 32, 16)),
// known only from the set_key argument.
//
// Expected EncryptionAlgorithm usages:
//   Salsa20 | encrypt_stream_create          | Botan::StreamCipher::create("Salsa20")           | KeyLength=256 (32-byte key)
//   Salsa20 | encrypt_stream_create_or_throw | Botan::StreamCipher::create_or_throw("Salsa20")  | KeyLength=128 (16-byte key)
//   Salsa20 | xsalsa20_by_iv_length          | Botan::StreamCipher::create_or_throw("Salsa20") + 24-byte set_iv | KeyLength=256 Variant=XSalsa20 (runtime only)
//   Salsa20 | encrypt_cipher_mode            | Botan::Cipher_Mode::create("Salsa20", Botan::Cipher_Dir::Encryption) | KeyLength=runtime
//   Salsa20 | decrypt_cipher_mode_or_throw   | Botan::Cipher_Mode::create_or_throw("Salsa20", Botan::Cipher_Dir::Decryption) | KeyLength=runtime
//   Salsa20 | StreamFactory::make            | kStreamAlgo constant "Salsa20" passed to StreamCipher::create_or_throw (stretch: constant propagation) | KeyLength=runtime
// Expected NOT detected:
//   Botan::StreamCipher::create(algo) with a runtime string | name unknown statically

#include <botan/cipher_mode.h>
#include <botan/stream_cipher.h>

#include <array>
#include <memory>
#include <string>
#include <vector>

std::vector<uint8_t> encrypt_stream_create(const std::array<uint8_t, 32> &key, const std::array<uint8_t, 8> &iv,
                                           std::vector<uint8_t> data)
{
    auto cipher = Botan::StreamCipher::create("Salsa20");
    if (!cipher)
    {
        return {};
    }
    cipher->set_key(key);
    cipher->set_iv(iv);
    cipher->encipher(data);
    return data;
}

std::vector<uint8_t> encrypt_stream_create_or_throw(const std::array<uint8_t, 16> &key, const uint8_t iv[8],
                                                    std::vector<uint8_t> data)
{
    std::unique_ptr<Botan::StreamCipher> cipher = Botan::StreamCipher::create_or_throw("Salsa20");
    cipher->set_key(key.data(), key.size());
    cipher->set_iv(iv, 8);
    cipher->cipher1(data.data(), data.size());
    return data;
}

std::vector<uint8_t> xsalsa20_by_iv_length(const std::array<uint8_t, 32> &key, const std::array<uint8_t, 24> &nonce,
                                           std::vector<uint8_t> data)
{
    auto xsalsa = Botan::StreamCipher::create_or_throw("Salsa20");
    xsalsa->set_key(key);
    xsalsa->set_iv(nonce);
    xsalsa->encrypt(data);
    return data;
}

Botan::secure_vector<uint8_t> encrypt_cipher_mode(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                                  Botan::secure_vector<uint8_t> data)
{
    auto mode = Botan::Cipher_Mode::create("Salsa20", Botan::Cipher_Dir::Encryption);
    if (!mode)
    {
        return {};
    }
    mode->set_key(key);
    mode->start(iv);
    mode->finish(data);
    return data;
}

Botan::secure_vector<uint8_t> decrypt_cipher_mode_or_throw(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                                           Botan::secure_vector<uint8_t> data)
{
    auto mode = Botan::Cipher_Mode::create_or_throw("Salsa20", Botan::Cipher_Dir::Decryption);
    mode->set_key(key);
    mode->start(iv);
    mode->finish(data);
    return data;
}

namespace {

constexpr const char *kStreamAlgo = "Salsa20";

}

class StreamFactory
{
public:
    static std::unique_ptr<Botan::StreamCipher> make(const std::vector<uint8_t> &key)
    {
        auto cipher = Botan::StreamCipher::create_or_throw(kStreamAlgo);
        cipher->set_key(key);
        return cipher;
    }
};

std::unique_ptr<Botan::StreamCipher> runtime_named(const std::string &algo)
{
    return Botan::StreamCipher::create(algo);
}
