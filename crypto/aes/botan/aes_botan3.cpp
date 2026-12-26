// Botan 3.x: AES is named ONLY by a string algorithm spec passed to a factory (algorithm class headers such as
// <botan/aes.h> are internal in Botan 3). Lookup is exact and case-sensitive: block cipher names are "AES-128",
// "AES-192", "AES-256". Mode specs are "<cipher>/<mode>[(args)][/<padding>]" or the canonical "<MODE>(<cipher>,args)".
// Expected EncryptionAlgorithm usages:
//   AES | cbc_encrypt              | Botan::Cipher_Mode::create "AES-256/CBC/PKCS7"      | KeyLength=256 Mode=CBC Padding=PKCS7
//   AES | cbc_nopad                | Botan::Cipher_Mode::create_or_throw "AES-128/CBC/NoPadding" | KeyLength=128 Mode=CBC Padding=None
//   AES | cbc_default_padding      | Botan::Cipher_Mode::create "AES-192/CBC"            | KeyLength=192 Mode=CBC Padding=PKCS7 (default)
//   AES | cbc_cts                  | Botan::Cipher_Mode::create "AES-128/CBC/CTS"        | KeyLength=128 Mode=CBC Padding=CTS
//   AES | gcm_seal                 | Botan::AEAD_Mode::create_or_throw "AES-256/GCM"     | KeyLength=256 Mode=GCM
//   AES | gcm_short_tag            | Botan::AEAD_Mode::create "AES-128/GCM(12)"          | KeyLength=128 Mode=GCM TagLength=12
//   AES | aead_family              | Botan::AEAD_Mode::create "AES-128/CCM(8,3)"         | KeyLength=128 Mode=CCM TagLength=8
//   AES | aead_family              | Botan::AEAD_Mode::create "AES-256/OCB"              | KeyLength=256 Mode=OCB
//   AES | aead_family              | Botan::AEAD_Mode::create "AES-128/EAX"              | KeyLength=128 Mode=EAX
//   AES | aead_family              | Botan::AEAD_Mode::create "AES-256/SIV"              | KeyLength=256 Mode=SIV
//   AES | aead_family              | Botan::AEAD_Mode::create "AES-256/GCM-SIV"          | KeyLength=256 Mode=GCM-SIV
//   AES | aead_family              | Botan::AEAD_Mode::create "GCM(AES-192)"             | KeyLength=192 Mode=GCM (canonical form)
//   AES | stream_modes             | Botan::Cipher_Mode::create "AES-128/CTR-BE"         | KeyLength=128 Mode=CTR
//   AES | stream_modes             | Botan::StreamCipher::create "CTR(AES-256)"          | KeyLength=256 Mode=CTR
//   AES | stream_modes             | Botan::StreamCipher::create_or_throw "OFB(AES-128)" | KeyLength=128 Mode=OFB
//   AES | stream_modes             | Botan::Cipher_Mode::create "AES-256/CFB(8)"         | KeyLength=256 Mode=CFB8
//   AES | xts_disk                 | Botan::Cipher_Mode::create "AES-256/XTS"            | KeyLength=256 Mode=XTS
//   AES | raw_block                | Botan::BlockCipher::create_or_throw "AES-128"       | KeyLength=128 Mode=ECB (raw block)
//   AES | key_wrap                 | Botan::BlockCipher::create "AES-256"                | KeyLength=256 Mode=KW (used by nist_key_wrap)
//   AES | key_wrap                 | Botan::rfc3394_keywrap                              | Mode=KW (AES implied; key size picked from KEK length)
//   AES | key_wrap                 | Botan::rfc3394_keyunwrap                            | Mode=KW (AES implied)
//   AES | macs                     | Botan::MessageAuthenticationCode::create "CMAC(AES-128)" | KeyLength=128 CryptoFunction=MAC
//   AES | macs                     | Botan::MessageAuthenticationCode::create_or_throw "GMAC(AES-256)" | KeyLength=256 CryptoFunction=MAC
//   AES | kDefaultSpec             | Botan::Cipher_Mode::create kDefaultSpec="AES-256/GCM" | KeyLength=256 Mode=GCM (constexpr string constant)
//   AES | legacy_direction         | Botan::Cipher_Mode::create "AES-128/CBC/PKCS7"      | KeyLength=128 Mode=CBC (Cipher_Dir::ENCRYPTION deprecated alias)
// Expected NOT detected:
//   Botan::nist_key_wrap / nist_key_unwrap | cipher-agnostic (takes a BlockCipher); the AES signal is the BlockCipher::create call
//   Botan::Cipher_Mode::create(runtimeSpec, ...) in runtime_spec | spec is not a literal
//   Botan::Cipher_Dir::Encryption, Botan::SymmetricKey, Botan::InitializationVector | direction enum / key holders

#include <botan/aead.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/mac.h>
#include <botan/nist_keywrap.h>
#include <botan/rfc3394.h>
#include <botan/stream_cipher.h>
#include <botan/symkey.h>

#include <memory>
#include <string>
#include <vector>

constexpr const char* kDefaultSpec = "AES-256/GCM";

Botan::secure_vector<uint8_t> cbc_encrypt(const Botan::SymmetricKey& key, const Botan::InitializationVector& iv,
                                          Botan::secure_vector<uint8_t> data)
{
    auto enc = Botan::Cipher_Mode::create("AES-256/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv.bits_of());
    enc->finish(data);
    return data;
}

Botan::secure_vector<uint8_t> cbc_nopad(const Botan::SymmetricKey& key, std::vector<uint8_t> iv,
                                        Botan::secure_vector<uint8_t> data)
{
    std::unique_ptr<Botan::Cipher_Mode> dec =
        Botan::Cipher_Mode::create_or_throw("AES-128/CBC/NoPadding", Botan::Cipher_Dir::Decryption);
    dec->set_key(key);
    dec->start(iv);
    dec->finish(data);
    return data;
}

std::unique_ptr<Botan::Cipher_Mode> cbc_default_padding()
{
    return Botan::Cipher_Mode::create("AES-192/CBC", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> cbc_cts()
{
    return Botan::Cipher_Mode::create("AES-128/CBC/CTS", Botan::Cipher_Dir::Encryption);
}

Botan::secure_vector<uint8_t> gcm_seal(std::span<const uint8_t> key, std::span<const uint8_t> nonce,
                                       std::span<const uint8_t> ad, Botan::secure_vector<uint8_t> pt)
{
    auto aead = Botan::AEAD_Mode::create_or_throw("AES-256/GCM", Botan::Cipher_Dir::Encryption);
    aead->set_key(key);
    aead->set_associated_data(ad);
    aead->start(nonce);
    aead->finish(pt);
    return pt;
}

std::unique_ptr<Botan::AEAD_Mode> gcm_short_tag()
{
    return Botan::AEAD_Mode::create("AES-128/GCM(12)", Botan::Cipher_Dir::Encryption);
}

std::vector<std::unique_ptr<Botan::AEAD_Mode>> aead_family()
{
    std::vector<std::unique_ptr<Botan::AEAD_Mode>> modes;
    modes.push_back(Botan::AEAD_Mode::create("AES-128/CCM(8,3)", Botan::Cipher_Dir::Encryption));
    modes.push_back(Botan::AEAD_Mode::create("AES-256/OCB", Botan::Cipher_Dir::Encryption));
    modes.push_back(Botan::AEAD_Mode::create("AES-128/EAX", Botan::Cipher_Dir::Encryption));
    modes.push_back(Botan::AEAD_Mode::create("AES-256/SIV", Botan::Cipher_Dir::Encryption));
    modes.push_back(Botan::AEAD_Mode::create("AES-256/GCM-SIV", Botan::Cipher_Dir::Encryption));
    modes.push_back(Botan::AEAD_Mode::create("GCM(AES-192)", Botan::Cipher_Dir::Decryption));
    return modes;
}

void stream_modes(std::span<const uint8_t> key, std::span<const uint8_t> iv, std::span<uint8_t> buf)
{
    auto ctrMode = Botan::Cipher_Mode::create("AES-128/CTR-BE", Botan::Cipher_Dir::Encryption);

    auto ctr = Botan::StreamCipher::create("CTR(AES-256)");
    ctr->set_key(key);
    ctr->set_iv(iv);
    ctr->cipher1(buf);

    std::unique_ptr<Botan::StreamCipher> ofb = Botan::StreamCipher::create_or_throw("OFB(AES-128)");

    auto cfb8 = Botan::Cipher_Mode::create("AES-256/CFB(8)", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> xts_disk()
{
    return Botan::Cipher_Mode::create("AES-256/XTS", Botan::Cipher_Dir::Encryption);
}

void raw_block(std::span<const uint8_t> key, std::span<uint8_t> block)
{
    auto aes = Botan::BlockCipher::create_or_throw("AES-128");
    aes->set_key(key);
    aes->encrypt(block);
}

std::vector<uint8_t> key_wrap(std::span<const uint8_t> kek, std::span<const uint8_t> cek)
{
    auto aes = Botan::BlockCipher::create("AES-256");
    aes->set_key(kek);
    std::vector<uint8_t> wrapped = Botan::nist_key_wrap(cek, *aes);
    Botan::secure_vector<uint8_t> back = Botan::nist_key_unwrap(wrapped, *aes);

    const Botan::SymmetricKey kekObj(kek.data(), kek.size());
    Botan::secure_vector<uint8_t> cekVec(cek.begin(), cek.end());
    Botan::secure_vector<uint8_t> rfcWrapped = Botan::rfc3394_keywrap(cekVec, kekObj);
    Botan::secure_vector<uint8_t> rfcBack = Botan::rfc3394_keyunwrap(rfcWrapped, kekObj);
    return wrapped;
}

void macs(std::span<const uint8_t> key, std::span<const uint8_t> msg)
{
    auto cmac = Botan::MessageAuthenticationCode::create("CMAC(AES-128)");
    cmac->set_key(key);
    cmac->update(msg);
    auto tag = cmac->final();

    auto gmac = Botan::MessageAuthenticationCode::create_or_throw("GMAC(AES-256)");
}

std::unique_ptr<Botan::Cipher_Mode> default_mode()
{
    return Botan::Cipher_Mode::create(kDefaultSpec, Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> runtime_spec(const std::string& spec)
{
    return Botan::Cipher_Mode::create(spec, Botan::Cipher_Dir::Encryption);
}

#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
std::unique_ptr<Botan::Cipher_Mode> legacy_direction()
{
    return Botan::Cipher_Mode::create("AES-128/CBC/PKCS7", Botan::Cipher_Dir::ENCRYPTION);
}
#if defined(__clang__) || defined(__GNUC__)
#pragma GCC diagnostic pop
#endif
