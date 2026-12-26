// Botan 2.x (end of life since 2025-01, still common in existing code): AES classes are public in <botan/aes.h>,
// so AES is named by the class itself (Botan::AES_128 / AES_192 / AES_256, key length in the class name).
// Botan 2 also has Botan::get_cipher_mode (deprecated in 2.x, removed in 3.0) and the Pipe/get_cipher filter API.
// Expected EncryptionAlgorithm usages:
//   AES | raw_aes_classes     | Botan::AES_128               | KeyLength=128 Mode=ECB (raw block)
//   AES | raw_aes_classes     | Botan::AES_192               | KeyLength=192 Mode=ECB
//   AES | raw_aes_classes     | Botan::AES_256               | KeyLength=256 Mode=ECB (std::make_unique<Botan::AES_256>)
//   AES | legacy_mode_lookup  | Botan::get_cipher_mode "AES-128/CBC/PKCS7" | KeyLength=128 Mode=CBC Padding=PKCS7 (Botan::ENCRYPTION)
//   AES | legacy_mode_lookup  | Botan::Cipher_Mode::create "AES-256/GCM"   | KeyLength=256 Mode=GCM (Botan 2.6+)
//   AES | pipe_filter         | Botan::get_cipher "AES-256/CBC"            | KeyLength=256 Mode=CBC (Pipe filter API, also in Botan 3 <botan/filters.h>)
// Expected NOT detected:
//   Botan::Pipe / Botan::Keyed_Filter | cipher-agnostic
//   Botan::ENCRYPTION | direction enum
// Compile with Botan 2.19.x headers (-std=c++17); Botan 2 and Botan 3 headers cannot coexist in one include path.

#include <botan/aes.h>
#include <botan/cipher_mode.h>
#include <botan/filters.h>
#include <botan/pipe.h>

#include <memory>
#include <vector>

void raw_aes_classes(const std::vector<uint8_t>& key16, const std::vector<uint8_t>& key24,
                     const std::vector<uint8_t>& key32, uint8_t block[16])
{
    Botan::AES_128 aes128;
    aes128.set_key(key16);
    aes128.encrypt(block);

    Botan::AES_192 aes192;
    aes192.set_key(key24);
    aes192.decrypt(block);

    auto aes256 = std::make_unique<Botan::AES_256>();
    aes256->set_key(key32);
    aes256->encrypt(block);
}

void legacy_mode_lookup()
{
    Botan::Cipher_Mode* raw = Botan::get_cipher_mode("AES-128/CBC/PKCS7", Botan::ENCRYPTION);
    delete raw;
    std::unique_ptr<Botan::Cipher_Mode> gcm = Botan::Cipher_Mode::create("AES-256/GCM", Botan::ENCRYPTION);
}

std::string pipe_filter(const Botan::SymmetricKey& key, const Botan::InitializationVector& iv, const std::string& pt)
{
    Botan::Pipe pipe(Botan::get_cipher("AES-256/CBC", key, iv, Botan::ENCRYPTION));
    pipe.process_msg(pt);
    return pipe.read_all_as_string();
}
