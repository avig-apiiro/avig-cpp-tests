// False-positive traps for DESede in Botan code (Botan 3 API). Botan name matching is exact and case-sensitive, so
// the spec regex must be anchored on the cipher-name component: "DES" must not match, and "DES-EDE" must not be
// treated as a prefix match of "DES" (or vice versa).
// Expected EncryptionAlgorithm usages:
//   DES (not DESede) | single_des | Botan::BlockCipher::create("DES"), Cipher_Mode::create("DES/CBC/PKCS7", ...) | single DES
// Expected NOT detected (as DESede):
//   Botan::Cipher_Mode::create("tripledes/CBC/PKCS7", ...) | wrong case: Botan returns nullptr, no cipher is used
//   bc->name() == "TripleDES"                               | name comparison, not a use
//   Botan::BlockCipher::providers("TripleDES")              | capability query, not a use
//   Botan::Cipher_Mode::create("AES-128/CBC/PKCS7", ...)    | different algorithm

#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>

#include <memory>
#include <string>
#include <vector>

void single_des(std::unique_ptr<Botan::BlockCipher> &bc, std::unique_ptr<Botan::Cipher_Mode> &mode)
{
    bc = Botan::BlockCipher::create("DES");
    mode = Botan::Cipher_Mode::create("DES/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
}

std::unique_ptr<Botan::Cipher_Mode> wrong_case()
{
    return Botan::Cipher_Mode::create("tripledes/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
}

bool is_triple_des(const Botan::BlockCipher &bc)
{
    return bc.name() == "TripleDES";
}

std::vector<std::string> available()
{
    return Botan::BlockCipher::providers("TripleDES");
}

std::unique_ptr<Botan::Cipher_Mode> unrelated()
{
    return Botan::Cipher_Mode::create("AES-128/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
}
