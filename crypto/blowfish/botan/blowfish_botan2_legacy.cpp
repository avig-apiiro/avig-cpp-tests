// Botan 2.x (EOL, still common) Blowfish. botan/blowfish.h is public in Botan 2 (marked BOTAN_FUTURE_INTERNAL_HEADER),
// so the class Botan::Blowfish can be named directly. Botan 2 also has Botan::get_cipher_mode (removed in 3.0).
// Compile with Botan 2.19.x headers (-std=c++17); Botan 2 and Botan 3 headers cannot coexist in one include path.
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | direct_class                 | Botan::Blowfish (constructor)                          | KeyLength=128 (key.size() 16, runtime)
//   Blowfish | heap_class                   | std::make_unique<Botan::Blowfish>()                    | (raw block)
//   Blowfish | eks_schedule                 | Botan::Blowfish::salted_set_key                        | (EksBlowfish key schedule; parity with Go NewSaltedCipher)
//   Blowfish | legacy_mode_lookup           | Botan::get_cipher_mode("Blowfish/CBC/PKCS7", Botan::ENCRYPTION) | Mode=CBC Padding=PKCS7
//   Blowfish | legacy_cfb                   | Botan::get_cipher_mode("Blowfish/CFB", Botan::DECRYPTION) | Mode=CFB
//   Blowfish | legacy_filter                | Botan::get_cipher("Blowfish/CBC", key, iv, Botan::ENCRYPTION) | Mode=CBC Padding=PKCS7 (default)
// Expected NOT detected:
//   Botan::Pipe / Botan::SymmetricKey | plumbing

#include <botan/blowfish.h>
#include <botan/cipher_mode.h>
#include <botan/filters.h>
#include <botan/pipe.h>

#include <memory>
#include <string>
#include <vector>

void direct_class(const std::vector<uint8_t> &key, uint8_t block[8])
{
    Botan::Blowfish bf;
    bf.set_key(key);
    bf.encrypt(block);
}

std::unique_ptr<Botan::BlockCipher> heap_class()
{
    return std::make_unique<Botan::Blowfish>();
}

void eks_schedule(const std::string &password, const uint8_t salt[16], size_t cost)
{
    Botan::Blowfish bf;
    bf.salted_set_key(reinterpret_cast<const uint8_t *>(password.data()), password.size(), salt, 16, cost);
}

std::unique_ptr<Botan::Cipher_Mode> legacy_mode_lookup()
{
    return std::unique_ptr<Botan::Cipher_Mode>(Botan::get_cipher_mode("Blowfish/CBC/PKCS7", Botan::ENCRYPTION));
}

std::unique_ptr<Botan::Cipher_Mode> legacy_cfb()
{
    return std::unique_ptr<Botan::Cipher_Mode>(Botan::get_cipher_mode("Blowfish/CFB", Botan::DECRYPTION));
}

std::string legacy_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv,
                          const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("Blowfish/CBC", key, iv, Botan::ENCRYPTION));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}
