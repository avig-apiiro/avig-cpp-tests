// Botan 2.x: botan/des.h and botan/desx.h are still installed (marked BOTAN_FUTURE_INTERNAL_HEADER), so the classes
// Botan::DES and Botan::DESX can be named directly. Factories take case-sensitive names ("DES", "DESX").
//
// Expected EncryptionAlgorithm usages:
//   DES | direct_class                 | Botan::DES                                                   | KeyLength=56
//   DES | direct_desx                  | Botan::DESX                                                  | Variant=DESX
//   DES | factory_names                | Botan::BlockCipher::create("DES")                            | KeyLength=56
//   DES | factory_names                | Botan::BlockCipher::create_or_throw("DESX")                  | Variant=DESX
//   DES | legacy_get_cipher_mode       | Botan::get_cipher_mode("DES/CBC/PKCS7", Botan::ENCRYPTION)   | KeyLength=56 Mode=CBC Padding=PKCS7
//   DES | legacy_get_cipher_mode       | Botan::Cipher_Mode::create("DESX/CBC/NoPadding", Botan::DECRYPTION) | Variant=DESX Mode=CBC
//   DES | des_cbc_mac                  | Botan::MessageAuthenticationCode::create("CBC-MAC(DES)")     | KeyLength=56 CryptoFunction=MAC
//   DES | LegacyCodec member           | std::unique_ptr<Botan::DES> (member type + std::make_unique<Botan::DES>) | KeyLength=56
// Expected NOT detected:
//   Botan::TripleDES / "TripleDES" / "3DES" / "DES-EDE" | 3DES (DESede label); string forms shown in not_des.cpp

#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/des.h>
#include <botan/desx.h>
#include <botan/mac.h>

#include <memory>
#include <string>
#include <vector>

void direct_class(const std::vector<uint8_t> &key, uint8_t block[8])
{
    Botan::DES des;
    des.set_key(key);
    des.encrypt(block);
}

void direct_desx(const std::vector<uint8_t> &key, uint8_t block[8])
{
    Botan::DESX desx;
    desx.set_key(key);
    desx.encrypt(block);
}

void factory_names(const std::vector<uint8_t> &key, uint8_t block[8])
{
    std::unique_ptr<Botan::BlockCipher> des = Botan::BlockCipher::create("DES");
    des->set_key(key);
    des->encrypt(block);
    auto desx = Botan::BlockCipher::create_or_throw("DESX");
    (void)desx;
}

void legacy_get_cipher_mode(const std::vector<uint8_t> &key, const std::vector<uint8_t> &iv,
                            Botan::secure_vector<uint8_t> &buf)
{
    std::unique_ptr<Botan::Cipher_Mode> enc(Botan::get_cipher_mode("DES/CBC/PKCS7", Botan::ENCRYPTION));
    enc->set_key(key);
    enc->start(iv);
    enc->finish(buf);
    auto dec = Botan::Cipher_Mode::create("DESX/CBC/NoPadding", Botan::DECRYPTION);
    (void)dec;
}

Botan::secure_vector<uint8_t> des_cbc_mac(const std::vector<uint8_t> &key, const std::vector<uint8_t> &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create("CBC-MAC(DES)");
    mac->set_key(key);
    mac->update(msg);
    return mac->final();
}

class LegacyCodec
{
public:
    explicit LegacyCodec(const std::vector<uint8_t> &key) : des_(std::make_unique<Botan::DES>())
    {
        des_->set_key(key);
    }

private:
    std::unique_ptr<Botan::DES> des_;
};
