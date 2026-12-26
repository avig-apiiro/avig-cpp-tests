// Expected EncryptionAlgorithm usages:
//   (none for DES)
// Expected NOT detected:
//   Botan::BlockCipher::create("TripleDES") / create("3DES") / create("DES-EDE") | 3DES (DESede label); "DES" is a prefix of "DES-EDE"
//   Botan::Cipher_Mode::create("TripleDES/CBC/PKCS7", ...) | 3DES; "DES/" is a substring, so the regex must anchor at ^
//   Botan::MessageAuthenticationCode::create("X9.19-MAC") | ANSI retail MAC: DES CBC-MAC plus 2-key 3DES final block (judgement, see RESEARCH.md)
//   Botan::BlockCipher::create("des")                   | lowercase is rejected by Botan (returns nullptr); not a DES use (judgement)
//   Botan::TripleDES (Botan 2 class)                    | 3DES

#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/mac.h>

#include <memory>
#include <vector>

void triple_des_names()
{
    auto a = Botan::BlockCipher::create("TripleDES");
    auto b = Botan::BlockCipher::create("3DES");
    auto c = Botan::BlockCipher::create("DES-EDE");
    auto d = Botan::Cipher_Mode::create("TripleDES/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    auto e = Botan::Cipher_Mode::create("DES-EDE/CBC/NoPadding", Botan::Cipher_Dir::Decryption);
}

std::vector<uint8_t> retail_mac(const std::vector<uint8_t> &key, const std::vector<uint8_t> &msg)
{
    auto mac = Botan::MessageAuthenticationCode::create_or_throw("X9.19-MAC");
    mac->set_key(key);
    mac->update(msg);
    return mac->final_stdvec();
}

bool lowercase_name_is_rejected()
{
    return Botan::BlockCipher::create("des") == nullptr;
}
