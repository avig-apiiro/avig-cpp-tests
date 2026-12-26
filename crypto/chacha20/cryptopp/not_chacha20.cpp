// Expected EncryptionAlgorithm usages:
//   (none with label ChaCha20)
// Expected NOT detected:
//   CryptoPP::ChaCha20Poly1305::Encryption / Decryption   | ChaCha20-Poly1305 AEAD - separate label; class name starts with "ChaCha20"
//   CryptoPP::XChaCha20Poly1305::Encryption              | XChaCha20-Poly1305 AEAD - separate label; starts with "XChaCha20"
//   CryptoPP::Salsa20::Encryption / CryptoPP::XSalsa20::Encryption | Salsa20 family, different algorithm
//   CryptoPP::ChaCha::StaticAlgorithmName()              | name query, not a use

#include <cryptopp/chacha.h>
#include <cryptopp/chachapoly.h>
#include <cryptopp/salsa.h>

#include <string>

using CryptoPP::byte;

void aead_traps(const byte key[32], const byte iv12[12], const byte iv24[24])
{
    CryptoPP::ChaCha20Poly1305::Encryption aead;
    aead.SetKeyWithIV(key, 32, iv12, 12);
    CryptoPP::ChaCha20Poly1305::Decryption aeadDec;
    aeadDec.SetKeyWithIV(key, 32, iv12, 12);
    CryptoPP::XChaCha20Poly1305::Encryption xaead;
    xaead.SetKeyWithIV(key, 32, iv24, 24);
}

void salsa_traps(const byte key[32], const byte iv8[8], const byte iv24[24], byte *buf, size_t len)
{
    CryptoPP::Salsa20::Encryption salsa;
    salsa.SetKeyWithIV(key, 32, iv8, 8);
    salsa.ProcessData(buf, buf, len);
    CryptoPP::XSalsa20::Encryption xsalsa;
    xsalsa.SetKeyWithIV(key, 32, iv24, 24);
    xsalsa.ProcessData(buf, buf, len);
}

std::string name_query()
{
    return CryptoPP::ChaCha::StaticAlgorithmName();
}
