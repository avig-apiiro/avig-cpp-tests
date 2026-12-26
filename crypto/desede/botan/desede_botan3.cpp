// Botan 3.x. The TripleDES class is INTERNAL in Botan 3 (<botan/internal/des.h>), so user code can only reach 3DES by
// a STRING algorithm spec passed to a factory. Accepted block-cipher names (exact, case-sensitive ==):
// "TripleDES", "3DES", "DES-EDE". 2-key vs 3-key is decided only by the key length given to set_key (16 or 24 bytes),
// so KeyLength is not statically known. Mode/padding come from the spec: "TripleDES/CBC/PKCS7" == "CBC(TripleDES,PKCS7)".
// Expected EncryptionAlgorithm usages:
//   DESede | raw_block              | Botan::BlockCipher::create("TripleDES")                           | (no static KeyLength)
//   DESede | raw_block_or_throw     | Botan::BlockCipher::create_or_throw("3DES")                       |
//   DESede | raw_block_des_ede      | Botan::BlockCipher::create_or_throw("DES-EDE")                    |
//   DESede | cbc_pkcs7              | Botan::Cipher_Mode::create("TripleDES/CBC/PKCS7", Encryption)     | Mode=CBC Padding=PKCS7
//   DESede | cbc_nopad_or_throw     | Botan::Cipher_Mode::create_or_throw("3DES/CBC/NoPadding", Decryption) | Mode=CBC Padding=NoPadding
//   DESede | cbc_function_form      | Botan::Cipher_Mode::create("CBC(TripleDES,PKCS7)", Encryption)    | Mode=CBC Padding=PKCS7
//   DESede | cbc_cts                | Botan::Cipher_Mode::create("TripleDES/CBC/CTS", Encryption)       | Mode=CBC-CTS
//   DESede | cfb8                   | Botan::Cipher_Mode::create("TripleDES/CFB(8)", Encryption)        | Mode=CFB8
//   DESede | ctr_stream             | Botan::StreamCipher::create_or_throw("CTR-BE(TripleDES)")         | Mode=CTR
//   DESede | ofb_stream             | Botan::StreamCipher::create("OFB(3DES)")                          | Mode=OFB
//   DESede | eax_aead               | Botan::AEAD_Mode::create("TripleDES/EAX", Encryption)             | Mode=EAX
//   DESede | cmac                   | Botan::MessageAuthenticationCode::create("CMAC(TripleDES)")       | CryptoFunction=mac
//   DESede | from_constant          | Botan::Cipher_Mode::create(kLegacySpec, ...) (stretch: constant propagation) | Mode=CBC Padding=PKCS7
//   DESede | LegacyChannel::LegacyChannel | Botan::Cipher_Mode::create_or_throw("TripleDES/CBC/PKCS7", ...) (member init, auto) | Mode=CBC Padding=PKCS7
// Expected NOT detected:
//   set_key / start / finish / update | generic plumbing
//   Botan::AutoSeeded_RNG              | RNG

#include <botan/aead.h>
#include <botan/auto_rng.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/mac.h>
#include <botan/stream_cipher.h>

#include <cstdint>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace {

constexpr std::string_view kLegacySpec = "TripleDES/CBC/PKCS7";

} // namespace

std::unique_ptr<Botan::BlockCipher> raw_block(std::span<const uint8_t> key)
{
    auto bc = Botan::BlockCipher::create("TripleDES");
    if (bc) {
        bc->set_key(key);
    }
    return bc;
}

std::unique_ptr<Botan::BlockCipher> raw_block_or_throw()
{
    return Botan::BlockCipher::create_or_throw("3DES");
}

std::unique_ptr<Botan::BlockCipher> raw_block_des_ede()
{
    return Botan::BlockCipher::create_or_throw("DES-EDE");
}

std::vector<uint8_t> cbc_pkcs7(std::span<const uint8_t> key, std::span<const uint8_t> iv, std::vector<uint8_t> data)
{
    auto enc = Botan::Cipher_Mode::create("TripleDES/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv);
    Botan::secure_vector<uint8_t> buf(data.begin(), data.end());
    enc->finish(buf);
    return std::vector<uint8_t>(buf.begin(), buf.end());
}

std::unique_ptr<Botan::Cipher_Mode> cbc_nopad_or_throw()
{
    return Botan::Cipher_Mode::create_or_throw("3DES/CBC/NoPadding", Botan::Cipher_Dir::Decryption);
}

std::unique_ptr<Botan::Cipher_Mode> cbc_function_form()
{
    return Botan::Cipher_Mode::create("CBC(TripleDES,PKCS7)", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> cbc_cts()
{
    return Botan::Cipher_Mode::create("TripleDES/CBC/CTS", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> cfb8()
{
    return Botan::Cipher_Mode::create("TripleDES/CFB(8)", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::StreamCipher> ctr_stream()
{
    return Botan::StreamCipher::create_or_throw("CTR-BE(TripleDES)");
}

std::unique_ptr<Botan::StreamCipher> ofb_stream()
{
    return Botan::StreamCipher::create("OFB(3DES)");
}

std::unique_ptr<Botan::AEAD_Mode> eax_aead()
{
    return Botan::AEAD_Mode::create("TripleDES/EAX", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::MessageAuthenticationCode> cmac()
{
    return Botan::MessageAuthenticationCode::create("CMAC(TripleDES)");
}

std::unique_ptr<Botan::Cipher_Mode> from_constant()
{
    return Botan::Cipher_Mode::create(kLegacySpec, Botan::Cipher_Dir::Encryption);
}

class LegacyChannel
{
public:
    explicit LegacyChannel(std::span<const uint8_t> key)
        : mode_(Botan::Cipher_Mode::create_or_throw("TripleDES/CBC/PKCS7", Botan::Cipher_Dir::Encryption))
    {
        mode_->set_key(key);
        Botan::AutoSeeded_RNG rng;
        (void)rng;
    }

private:
    std::unique_ptr<Botan::Cipher_Mode> mode_;
};
