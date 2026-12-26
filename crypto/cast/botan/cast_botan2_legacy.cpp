// Botan 2.x (EOL, still common) CAST-128 and CAST-256. botan/cast128.h and botan/cast256.h are public in Botan 2
// (marked BOTAN_FUTURE_INTERNAL_HEADER), so the classes Botan::CAST_128 / Botan::CAST_256 can be named directly.
// Botan 2 also has Botan::get_cipher_mode (removed in 3.0). Names: "CAST-128" / "CAST5" (alias), "CAST-256" (no alias).
// CAST-256 has a 16-byte block, so GCM/OCB/CCM/SIV work with it. Botan 2 CAST-256 keys: 4..32 bytes, step 4.
// Compile with Botan 2.19.x headers (-std=c++17); Botan 2 and Botan 3 headers cannot coexist in one include path.
//
// Expected EncryptionAlgorithm usages:
//   CAST | direct_class                 | Botan::CAST_128 (constructor)                          | KeyLength=128 (key.size() 16, runtime)
//   CAST | heap_class                   | std::make_unique<Botan::CAST_128>()                    | (raw block)
//   CAST | cast256_class                | Botan::CAST_256 (constructor)                          | ParameterSet=CAST-256 KeyLength=256 (runtime 32)
//   CAST | legacy_mode_lookup           | Botan::get_cipher_mode("CAST-128/CBC/PKCS7", Botan::ENCRYPTION) | Mode=CBC Padding=PKCS7
//   CAST | legacy_cfb                   | Botan::get_cipher_mode("CAST5/CFB", Botan::DECRYPTION) | Mode=CFB
//   CAST | cast256_gcm                  | Botan::AEAD_Mode::create("CAST-256/GCM", Botan::ENCRYPTION) | ParameterSet=CAST-256 Mode=GCM
//   CAST | cast256_block                | Botan::BlockCipher::create("CAST-256")                 | ParameterSet=CAST-256
//   CAST | legacy_filter                | Botan::get_cipher("CAST-128/CBC", key, iv, Botan::ENCRYPTION) | Mode=CBC Padding=PKCS7 (default)
// Expected NOT detected:
//   Botan::Pipe / Botan::SymmetricKey | plumbing

#include <botan/aead.h>
#include <botan/block_cipher.h>
#include <botan/cast128.h>
#include <botan/cast256.h>
#include <botan/cipher_mode.h>
#include <botan/filters.h>
#include <botan/pipe.h>

#include <memory>
#include <string>
#include <vector>

void direct_class(const std::vector<uint8_t> &key, uint8_t block[8])
{
    Botan::CAST_128 cast;
    cast.set_key(key);
    cast.encrypt(block);
}

std::unique_ptr<Botan::BlockCipher> heap_class()
{
    return std::make_unique<Botan::CAST_128>();
}

void cast256_class(const std::vector<uint8_t> &key32, uint8_t block[16])
{
    Botan::CAST_256 cast6;
    cast6.set_key(key32);
    cast6.encrypt(block);
}

std::unique_ptr<Botan::Cipher_Mode> legacy_mode_lookup()
{
    return std::unique_ptr<Botan::Cipher_Mode>(Botan::get_cipher_mode("CAST-128/CBC/PKCS7", Botan::ENCRYPTION));
}

std::unique_ptr<Botan::Cipher_Mode> legacy_cfb()
{
    return std::unique_ptr<Botan::Cipher_Mode>(Botan::get_cipher_mode("CAST5/CFB", Botan::DECRYPTION));
}

std::unique_ptr<Botan::AEAD_Mode> cast256_gcm()
{
    return Botan::AEAD_Mode::create("CAST-256/GCM", Botan::ENCRYPTION);
}

std::unique_ptr<Botan::BlockCipher> cast256_block()
{
    return Botan::BlockCipher::create("CAST-256");
}

std::string legacy_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv,
                          const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("CAST-128/CBC", key, iv, Botan::ENCRYPTION));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}
