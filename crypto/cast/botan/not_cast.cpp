// False-positive traps for CAST detection in Botan 3 code. Botan's public botan/mem_ops.h exports helpers whose
// names start with "cast" (Botan::cast_char_ptr_to_uint8, Botan::cast_uint8_ptr_to_char) or contain it
// (Botan::typecast_copy); they are byte-pointer conversions, not the CAST cipher. C++ cast operators are everywhere.
//
// Expected EncryptionAlgorithm usages:
//   (none for CAST in this file)
// Expected NOT detected:
//   Botan::cast_char_ptr_to_uint8 / Botan::cast_uint8_ptr_to_char / Botan::typecast_copy | byte-pointer helpers from botan/mem_ops.h
//   static_cast / reinterpret_cast / dynamic_cast<Botan::AEAD_Mode *>         | C++ cast operators
//   BlockCipher::create("Cascade(AES-128,Serpent)")                           | Cascade starts with "Cas"; a /^Cas/ or "CAS" prefix match is wrong
//   BlockCipher::create("Camellia-128")                                       | Camellia starts with "Ca"
//   Cipher_Mode::create("Blowfish/CBC/PKCS7") / BlockCipher::create("IDEA")   | other 64-bit legacy ciphers
//   Cipher_Mode::create("cast-128/CBC/PKCS7")                                 | wrong case: Botan names are case-sensitive, returns nullptr (judgement call, see RESEARCH.md)

#include <botan/aead.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/mem_ops.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

using Botan::Cipher_Dir;

std::vector<std::unique_ptr<Botan::BlockCipher>> other_block_ciphers()
{
    std::vector<std::unique_ptr<Botan::BlockCipher>> out;
    out.push_back(Botan::BlockCipher::create("Cascade(AES-128,Serpent)"));
    out.push_back(Botan::BlockCipher::create("Camellia-128"));
    out.push_back(Botan::BlockCipher::create("IDEA"));
    return out;
}

std::unique_ptr<Botan::Cipher_Mode> blowfish_mode()
{
    return Botan::Cipher_Mode::create("Blowfish/CBC/PKCS7", Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> wrong_case_returns_null()
{
    return Botan::Cipher_Mode::create("cast-128/CBC/PKCS7", Cipher_Dir::Encryption);
}

std::string byte_helpers(const std::string &text, std::vector<uint8_t> &bytes, Botan::Cipher_Mode &mode)
{
    const uint8_t *in = Botan::cast_char_ptr_to_uint8(text.data());
    bytes.assign(in, in + text.size());
    uint32_t word = 0;
    Botan::typecast_copy(word, std::span<const uint8_t, 4>(bytes.data(), 4));
    auto *aead = dynamic_cast<Botan::AEAD_Mode *>(&mode);
    const auto *raw = reinterpret_cast<const char *>(bytes.data());
    std::string out(Botan::cast_uint8_ptr_to_char(bytes.data()), bytes.size());
    return aead != nullptr ? out + raw[0] : out + std::to_string(static_cast<unsigned>(word));
}
