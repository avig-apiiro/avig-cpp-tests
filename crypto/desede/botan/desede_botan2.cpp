// Botan 2.x (EOL since 2025-01-01, still common in distro packages). Unlike Botan 3, the TripleDES class is PUBLIC
// in Botan 2 (<botan/des.h>, BOTAN_PUBLIC_API(2,0)), so the class can be named directly. The string factories accept the
// same names as Botan 3 ("TripleDES", "3DES", "DES-EDE"), and Botan 2 adds the free functions get_cipher_mode() and
// get_cipher() (Pipe filters).
// Expected EncryptionAlgorithm usages:
//   DESede | direct_class           | Botan::TripleDES (class, constructed directly)                    | (no static KeyLength)
//   DESede | direct_class_unique    | std::make_unique<Botan::TripleDES>()                              |
//   DESede | factory_block          | Botan::BlockCipher::create("TripleDES")                           |
//   DESede | mode_create            | Botan::Cipher_Mode::create("TripleDES/CBC/PKCS7", Botan::ENCRYPTION) | Mode=CBC Padding=PKCS7
//   DESede | get_cipher_mode_legacy | Botan::get_cipher_mode("3DES/CBC/NoPadding", Botan::DECRYPTION)   | Mode=CBC Padding=NoPadding
//   DESede | pipe_filter            | Botan::get_cipher("TripleDES/CBC/PKCS7", key, iv, Botan::ENCRYPTION) | Mode=CBC Padding=PKCS7
// Expected NOT detected:
//   Botan::Pipe / Botan::SymmetricKey / Botan::InitializationVector | generic plumbing

#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/des.h>
#include <botan/filters.h>
#include <botan/pipe.h>

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

void direct_class(const std::vector<uint8_t> &key, uint8_t block[8])
{
    Botan::TripleDES tdes;
    tdes.set_key(key);
    tdes.encrypt(block);
}

std::unique_ptr<Botan::BlockCipher> direct_class_unique()
{
    return std::make_unique<Botan::TripleDES>();
}

std::unique_ptr<Botan::BlockCipher> factory_block()
{
    return Botan::BlockCipher::create("TripleDES");
}

std::unique_ptr<Botan::Cipher_Mode> mode_create()
{
    return Botan::Cipher_Mode::create("TripleDES/CBC/PKCS7", Botan::ENCRYPTION);
}

Botan::Cipher_Mode *get_cipher_mode_legacy()
{
    return Botan::get_cipher_mode("3DES/CBC/NoPadding", Botan::DECRYPTION);
}

std::string pipe_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv, const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("TripleDES/CBC/PKCS7", key, iv, Botan::ENCRYPTION));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}
