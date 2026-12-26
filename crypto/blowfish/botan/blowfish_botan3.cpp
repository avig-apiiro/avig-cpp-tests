// Botan 3 Blowfish. botan/blowfish.h is an internal header in Botan 3 (the blowfish module declares no public header),
// so application code names Blowfish only by the case-sensitive string "Blowfish" inside an algorithm spec.
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | block_cipher                 | Botan::BlockCipher::create("Blowfish")                          | (raw block)
//   Blowfish | block_cipher_or_throw        | Botan::BlockCipher::create_or_throw("Blowfish")                 | (raw block) KeyLength=128 (key.size() 16, runtime)
//   Blowfish | cbc_pkcs7                    | Botan::Cipher_Mode::create("Blowfish/CBC/PKCS7", Cipher_Dir::Encryption) | Mode=CBC Padding=PKCS7
//   Blowfish | cbc_default_padding          | Cipher_Mode::create_or_throw("Blowfish/CBC", Cipher_Dir::Decryption) | Mode=CBC Padding=PKCS7 (default)
//   Blowfish | cbc_no_padding               | Cipher_Mode::create("Blowfish/CBC/NoPadding", ...)              | Mode=CBC Padding=NoPadding
//   Blowfish | cbc_cts                      | Cipher_Mode::create("Blowfish/CBC/CTS", ...)                    | Mode=CBC-CTS
//   Blowfish | cfb_modes                    | Cipher_Mode::create("Blowfish/CFB", ...)                        | Mode=CFB (64-bit feedback)
//   Blowfish | cfb_modes                    | Cipher_Mode::create("Blowfish/CFB(8)", ...)                     | Mode=CFB8
//   Blowfish | canonical_form               | Cipher_Mode::create("CBC(Blowfish,PKCS7)", ...)                 | Mode=CBC Padding=PKCS7
//   Blowfish | stream_forms                 | Botan::StreamCipher::create("CTR(Blowfish)")                    | Mode=CTR
//   Blowfish | stream_forms                 | StreamCipher::create_or_throw("CTR-BE(Blowfish)")               | Mode=CTR
//   Blowfish | stream_forms                 | StreamCipher::create("OFB(Blowfish)")                           | Mode=OFB
//   Blowfish | stream_as_mode               | Cipher_Mode::create("Blowfish/CTR-BE", ...)                     | Mode=CTR
//   Blowfish | eax_aead                     | Botan::AEAD_Mode::create("Blowfish/EAX", ...)                   | Mode=EAX
//   Blowfish | cmac                         | Botan::MessageAuthenticationCode::create("CMAC(Blowfish)")      | CryptoFunction=MAC
//   Blowfish | spec_from_constant           | Cipher_Mode::create(kLegacySpec, ...) with constexpr "Blowfish/CBC/PKCS7" | Mode=CBC (stretch: constant propagation)
//   Blowfish | pipe_filter                  | Botan::get_cipher("Blowfish/CBC/PKCS7", key, iv, Cipher_Dir::Encryption) | Mode=CBC Padding=PKCS7
//   Blowfish | LegacyBox::LegacyBox         | Cipher_Mode::create_or_throw("Blowfish/CBC/PKCS7", ...) into std::unique_ptr member | Mode=CBC
// Expected NOT detected:
//   Botan::AutoSeeded_RNG / Botan::SymmetricKey / Botan::InitializationVector | algorithm-agnostic
//   Botan::Pipe | filter plumbing

#include <botan/auto_rng.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/aead.h>
#include <botan/filters.h>
#include <botan/mac.h>
#include <botan/pipe.h>
#include <botan/stream_cipher.h>
#include <botan/symkey.h>

#include <memory>
#include <string>
#include <vector>

using Botan::Cipher_Dir;

std::vector<uint8_t> block_cipher(const std::vector<uint8_t> &key, std::vector<uint8_t> block)
{
    auto bf = Botan::BlockCipher::create("Blowfish");
    bf->set_key(key);
    bf->encrypt(block);
    return block;
}

void block_cipher_or_throw(std::vector<uint8_t> &block)
{
    Botan::AutoSeeded_RNG rng;
    std::unique_ptr<Botan::BlockCipher> bf = Botan::BlockCipher::create_or_throw("Blowfish");
    bf->set_key(rng.random_vec(16));
    bf->decrypt(block);
}

Botan::secure_vector<uint8_t> cbc_pkcs7(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                        const std::string &plain)
{
    auto enc = Botan::Cipher_Mode::create("Blowfish/CBC/PKCS7", Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv);
    Botan::secure_vector<uint8_t> buf(plain.begin(), plain.end());
    enc->finish(buf);
    return buf;
}

Botan::secure_vector<uint8_t> cbc_default_padding(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                                  Botan::secure_vector<uint8_t> buf)
{
    auto dec = Botan::Cipher_Mode::create_or_throw("Blowfish/CBC", Cipher_Dir::Decryption);
    dec->set_key(key);
    dec->start(iv);
    dec->finish(buf);
    return buf;
}

std::unique_ptr<Botan::Cipher_Mode> cbc_no_padding()
{
    return Botan::Cipher_Mode::create("Blowfish/CBC/NoPadding", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> cbc_cts()
{
    return Botan::Cipher_Mode::create("Blowfish/CBC/CTS", Cipher_Dir::Encryption);
}

void cfb_modes(std::unique_ptr<Botan::Cipher_Mode> out[2])
{
    out[0] = Botan::Cipher_Mode::create("Blowfish/CFB", Cipher_Dir::Encryption);
    out[1] = Botan::Cipher_Mode::create("Blowfish/CFB(8)", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> canonical_form()
{
    return Botan::Cipher_Mode::create("CBC(Blowfish,PKCS7)", Cipher_Dir::Encryption);
}

void stream_forms(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, std::vector<uint8_t> &buf)
{
    auto ctr = Botan::StreamCipher::create("CTR(Blowfish)");
    ctr->set_key(key);
    ctr->set_iv(iv);
    ctr->cipher1(buf);

    auto ctr_be = Botan::StreamCipher::create_or_throw("CTR-BE(Blowfish)");
    auto ofb = Botan::StreamCipher::create("OFB(Blowfish)");
    (void)ctr_be;
    (void)ofb;
}

std::unique_ptr<Botan::Cipher_Mode> stream_as_mode()
{
    return Botan::Cipher_Mode::create("Blowfish/CTR-BE", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::AEAD_Mode> eax_aead()
{
    return Botan::AEAD_Mode::create("Blowfish/EAX", Cipher_Dir::Encryption);
}

std::vector<uint8_t> cmac(const std::vector<uint8_t> &key, const std::string &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create("CMAC(Blowfish)");
    mac->set_key(key);
    mac->update(msg);
    return mac->final_stdvec();
}

constexpr const char *kLegacySpec = "Blowfish/CBC/PKCS7";

std::unique_ptr<Botan::Cipher_Mode> spec_from_constant()
{
    return Botan::Cipher_Mode::create(kLegacySpec, Cipher_Dir::Encryption);
}

std::string pipe_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv, const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("Blowfish/CBC/PKCS7", key, iv, Cipher_Dir::Encryption));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}

class LegacyBox {
public:
    explicit LegacyBox(const std::vector<uint8_t> &key)
        : mode_(Botan::Cipher_Mode::create_or_throw("Blowfish/CBC/PKCS7", Cipher_Dir::Encryption))
    {
        mode_->set_key(key);
    }

private:
    std::unique_ptr<Botan::Cipher_Mode> mode_;
};
