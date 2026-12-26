// Botan 3 CAST-128. botan/cast128.h is an internal header in Botan 3 (the cast128 module declares no public header), so
// application code names CAST-128 only by a case-sensitive string inside an algorithm spec: "CAST-128" (reported name)
// or its alias "CAST5". Botan 3 has no CAST-256 (removed in 3.0). Botan's CAST-128 accepts keys of 11..16 bytes.
//
// Expected EncryptionAlgorithm usages:
//   CAST | block_cipher                 | Botan::BlockCipher::create("CAST-128")                          | (raw block)
//   CAST | block_cipher_alias           | Botan::BlockCipher::create_or_throw("CAST5")                    | (raw block) KeyLength=128 (key 16 bytes, runtime)
//   CAST | cbc_pkcs7                    | Botan::Cipher_Mode::create("CAST-128/CBC/PKCS7", Cipher_Dir::Encryption) | Mode=CBC Padding=PKCS7
//   CAST | cbc_default_padding          | Cipher_Mode::create_or_throw("CAST-128/CBC", Cipher_Dir::Decryption) | Mode=CBC Padding=PKCS7 (default)
//   CAST | cbc_alias_no_padding         | Cipher_Mode::create("CAST5/CBC/NoPadding", ...)                 | Mode=CBC Padding=NoPadding
//   CAST | cbc_cts                      | Cipher_Mode::create("CAST-128/CBC/CTS", ...)                    | Mode=CBC-CTS
//   CAST | cfb_modes                    | Cipher_Mode::create("CAST-128/CFB", ...)                        | Mode=CFB (64-bit feedback)
//   CAST | cfb_modes                    | Cipher_Mode::create("CAST-128/CFB(8)", ...)                     | Mode=CFB8
//   CAST | canonical_form               | Cipher_Mode::create("CBC(CAST-128,PKCS7)", ...)                 | Mode=CBC Padding=PKCS7
//   CAST | stream_forms                 | Botan::StreamCipher::create("CTR(CAST-128)")                    | Mode=CTR
//   CAST | stream_forms                 | StreamCipher::create_or_throw("CTR-BE(CAST5)")                  | Mode=CTR
//   CAST | stream_forms                 | StreamCipher::create("OFB(CAST-128)")                           | Mode=OFB
//   CAST | stream_as_mode               | Cipher_Mode::create("CAST-128/CTR-BE", ...)                     | Mode=CTR
//   CAST | eax_aead                     | Botan::AEAD_Mode::create("CAST-128/EAX", ...)                   | Mode=EAX
//   CAST | cmac                         | Botan::MessageAuthenticationCode::create("CMAC(CAST-128)")      | CryptoFunction=MAC
//   CAST | cascade                      | Botan::BlockCipher::create("Cascade(Serpent,CAST-128)")         | (CAST-128 nested in a cascade; stretch: unanchored match)
//   CAST | spec_from_constant           | Cipher_Mode::create(kLegacySpec, ...) with constexpr "CAST-128/CBC/PKCS7" | Mode=CBC (stretch: constant propagation)
//   CAST | pipe_filter                  | Botan::get_cipher("CAST-128/CBC/PKCS7", key, iv, Cipher_Dir::Encryption) | Mode=CBC Padding=PKCS7
//   CAST | LegacyBox::LegacyBox         | Cipher_Mode::create_or_throw("CAST-128/CBC/PKCS7", ...) into std::unique_ptr member | Mode=CBC
// Expected NOT detected:
//   Botan::AutoSeeded_RNG / Botan::SymmetricKey / Botan::InitializationVector | algorithm-agnostic
//   Botan::Pipe | filter plumbing
//   static_cast<size_t>(...) in block_cipher_alias | C++ cast operator

#include <botan/aead.h>
#include <botan/auto_rng.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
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
    auto cast = Botan::BlockCipher::create("CAST-128");
    cast->set_key(key);
    cast->encrypt(block);
    return block;
}

void block_cipher_alias(std::vector<uint8_t> &block)
{
    Botan::AutoSeeded_RNG rng;
    std::unique_ptr<Botan::BlockCipher> cast5 = Botan::BlockCipher::create_or_throw("CAST5");
    cast5->set_key(rng.random_vec(static_cast<size_t>(16)));
    cast5->decrypt(block);
}

Botan::secure_vector<uint8_t> cbc_pkcs7(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                        const std::string &plain)
{
    auto enc = Botan::Cipher_Mode::create("CAST-128/CBC/PKCS7", Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv);
    Botan::secure_vector<uint8_t> buf(plain.begin(), plain.end());
    enc->finish(buf);
    return buf;
}

Botan::secure_vector<uint8_t> cbc_default_padding(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                                  Botan::secure_vector<uint8_t> buf)
{
    auto dec = Botan::Cipher_Mode::create_or_throw("CAST-128/CBC", Cipher_Dir::Decryption);
    dec->set_key(key);
    dec->start(iv);
    dec->finish(buf);
    return buf;
}

std::unique_ptr<Botan::Cipher_Mode> cbc_alias_no_padding()
{
    return Botan::Cipher_Mode::create("CAST5/CBC/NoPadding", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> cbc_cts()
{
    return Botan::Cipher_Mode::create("CAST-128/CBC/CTS", Cipher_Dir::Encryption);
}

void cfb_modes(std::unique_ptr<Botan::Cipher_Mode> out[2])
{
    out[0] = Botan::Cipher_Mode::create("CAST-128/CFB", Cipher_Dir::Encryption);
    out[1] = Botan::Cipher_Mode::create("CAST-128/CFB(8)", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> canonical_form()
{
    return Botan::Cipher_Mode::create("CBC(CAST-128,PKCS7)", Cipher_Dir::Encryption);
}

void stream_forms(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, std::vector<uint8_t> &buf)
{
    auto ctr = Botan::StreamCipher::create("CTR(CAST-128)");
    ctr->set_key(key);
    ctr->set_iv(iv);
    ctr->cipher1(buf);

    auto ctr_be = Botan::StreamCipher::create_or_throw("CTR-BE(CAST5)");
    auto ofb = Botan::StreamCipher::create("OFB(CAST-128)");
    (void)ctr_be;
    (void)ofb;
}

std::unique_ptr<Botan::Cipher_Mode> stream_as_mode()
{
    return Botan::Cipher_Mode::create("CAST-128/CTR-BE", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::AEAD_Mode> eax_aead()
{
    return Botan::AEAD_Mode::create("CAST-128/EAX", Cipher_Dir::Encryption);
}

std::vector<uint8_t> cmac(const std::vector<uint8_t> &key, const std::string &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create("CMAC(CAST-128)");
    mac->set_key(key);
    mac->update(msg);
    return mac->final_stdvec();
}

std::unique_ptr<Botan::BlockCipher> cascade()
{
    return Botan::BlockCipher::create("Cascade(Serpent,CAST-128)");
}

constexpr const char *kLegacySpec = "CAST-128/CBC/PKCS7";

std::unique_ptr<Botan::Cipher_Mode> spec_from_constant()
{
    return Botan::Cipher_Mode::create(kLegacySpec, Cipher_Dir::Encryption);
}

std::string pipe_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv, const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("CAST-128/CBC/PKCS7", key, iv, Cipher_Dir::Encryption));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}

class LegacyBox {
public:
    explicit LegacyBox(const std::vector<uint8_t> &key)
        : mode_(Botan::Cipher_Mode::create_or_throw("CAST-128/CBC/PKCS7", Cipher_Dir::Encryption))
    {
        mode_->set_key(key);
    }

private:
    std::unique_ptr<Botan::Cipher_Mode> mode_;
};
