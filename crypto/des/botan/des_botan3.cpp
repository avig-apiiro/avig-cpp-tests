// Botan 3.x: the DES class header is internal (botan/internal/des.h), so DES is reachable only by algorithm-name
// strings passed to factories. Names are case-sensitive: "DES" works, "des" returns nullptr / throws. Botan 3 has no
// DESX and no ECB mode.
//
// Expected EncryptionAlgorithm usages:
//   DES | block_cipher_factory         | Botan::BlockCipher::create("DES")                              | KeyLength=56
//   DES | block_cipher_factory         | Botan::BlockCipher::create_or_throw("DES")                     | KeyLength=56
//   DES | cbc_pkcs7                    | Botan::Cipher_Mode::create("DES/CBC/PKCS7", Encryption)       | KeyLength=56 Mode=CBC Padding=PKCS7
//   DES | cbc_no_padding_decrypt       | Botan::Cipher_Mode::create_or_throw("DES/CBC/NoPadding", ...)  | KeyLength=56 Mode=CBC Padding=NoPadding
//   DES | cbc_cts                      | Botan::Cipher_Mode::create("DES/CBC/CTS", ...)                | KeyLength=56 Mode=CBC Padding=CTS
//   DES | cfb_mode                     | Botan::Cipher_Mode::create_or_throw("DES/CFB", ...)           | KeyLength=56 Mode=CFB
//   DES | cfb_mode                     | Botan::Cipher_Mode::create_or_throw("DES/CFB(8)", ...)        | KeyLength=56 Mode=CFB8
//   DES | stream_modes                 | Botan::StreamCipher::create_or_throw("OFB(DES)")              | KeyLength=56 Mode=OFB
//   DES | stream_modes                 | Botan::StreamCipher::create_or_throw("CTR-BE(DES)")           | KeyLength=56 Mode=CTR
//   DES | des_cmac                     | Botan::MessageAuthenticationCode::create_or_throw("CMAC(DES)") | KeyLength=56 CryptoFunction=MAC
//   DES | pipe_filter                  | Botan::get_cipher("DES/CBC/PKCS7", key, iv, Encryption)       | KeyLength=56 Mode=CBC Padding=PKCS7
//   DES | spec_from_constant           | Botan::Cipher_Mode::create_or_throw(kLegacySpec, ...) with constexpr kLegacySpec = "DES/CBC/PKCS7" (stretch: constant propagation) | KeyLength=56 Mode=CBC
// Expected NOT detected:
//   Botan::Cipher_Dir::Encryption        | direction enum only
//   Botan::SymmetricKey / InitializationVector | generic

#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/filters.h>
#include <botan/mac.h>
#include <botan/pipe.h>
#include <botan/stream_cipher.h>
#include <botan/symkey.h>

#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace {

constexpr std::string_view kLegacySpec = "DES/CBC/PKCS7";

}

void block_cipher_factory(const std::vector<uint8_t> &key, uint8_t block[8])
{
    std::unique_ptr<Botan::BlockCipher> maybe = Botan::BlockCipher::create("DES");
    auto des = Botan::BlockCipher::create_or_throw("DES");
    des->set_key(key);
    des->encrypt(block);
}

Botan::secure_vector<uint8_t> cbc_pkcs7(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                                        const std::string &plain)
{
    auto enc = Botan::Cipher_Mode::create("DES/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv);
    Botan::secure_vector<uint8_t> buf(plain.begin(), plain.end());
    enc->finish(buf);
    return buf;
}

void cbc_no_padding_decrypt(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                            Botan::secure_vector<uint8_t> &buf)
{
    std::unique_ptr<Botan::Cipher_Mode> dec =
        Botan::Cipher_Mode::create_or_throw("DES/CBC/NoPadding", Botan::Cipher_Dir::Decryption);
    dec->set_key(key);
    dec->start(iv);
    dec->finish(buf);
}

void cbc_cts(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, Botan::secure_vector<uint8_t> &buf)
{
    auto enc = Botan::Cipher_Mode::create("DES/CBC/CTS", Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv);
    enc->finish(buf);
}

void cfb_mode(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, Botan::secure_vector<uint8_t> &buf)
{
    auto full = Botan::Cipher_Mode::create_or_throw("DES/CFB", Botan::Cipher_Dir::Encryption);
    full->set_key(key);
    full->start(iv);
    full->finish(buf);
    auto eight = Botan::Cipher_Mode::create_or_throw("DES/CFB(8)", Botan::Cipher_Dir::Encryption);
    eight->set_key(key);
    eight->start(iv);
    eight->finish(buf);
}

void stream_modes(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv, std::vector<uint8_t> &buf)
{
    auto ofb = Botan::StreamCipher::create_or_throw("OFB(DES)");
    ofb->set_key(key);
    ofb->set_iv(iv.data(), iv.size());
    ofb->cipher1(buf.data(), buf.size());
    auto ctr = Botan::StreamCipher::create_or_throw("CTR-BE(DES)");
    ctr->set_key(key);
    ctr->set_iv(iv.data(), iv.size());
    ctr->cipher1(buf.data(), buf.size());
}

std::vector<uint8_t> des_cmac(const std::vector<uint8_t> &key, const std::vector<uint8_t> &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("CMAC(DES)");
    mac->set_key(key);
    mac->update(msg);
    return mac->final_stdvec();
}

std::string pipe_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv, const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("DES/CBC/PKCS7", key, iv, Botan::Cipher_Dir::Encryption));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}

void spec_from_constant(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                        Botan::secure_vector<uint8_t> &buf)
{
    auto enc = Botan::Cipher_Mode::create_or_throw(kLegacySpec, Botan::Cipher_Dir::Encryption);
    enc->set_key(key);
    enc->start(iv);
    enc->finish(buf);
}
