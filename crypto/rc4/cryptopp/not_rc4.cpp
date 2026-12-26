// False-positive traps for Crypto++ RC4 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label RC4)
// Expected NOT detected:
//   CryptoPP::RC2::Encryption          | RC2 (block cipher, label RC2)
//   CryptoPP::RC5::Encryption          | RC5
//   CryptoPP::RC6::Encryption          | RC6
//   CryptoPP::Weak::MD5                | other algorithm in the same Weak namespace
//   CryptoPP::Salsa20::Encryption      | other stream cipher
//   CRYPTOPP_ENABLE_NAMESPACE_WEAK     | macro, not an algorithm

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/md5.h>
#include <cryptopp/rc2.h>
#include <cryptopp/rc5.h>
#include <cryptopp/rc6.h>
#include <cryptopp/salsa.h>
#include <cryptopp/secblock.h>

void rc2_block(const CryptoPP::SecByteBlock &key, CryptoPP::byte (&block)[8])
{
    CryptoPP::RC2::Encryption cipher(key, key.size());
    cipher.ProcessBlock(block);
}

void rc5_block(const CryptoPP::SecByteBlock &key, CryptoPP::byte (&block)[8])
{
    CryptoPP::RC5::Encryption cipher(key, key.size());
    cipher.ProcessBlock(block);
}

void rc6_block(const CryptoPP::SecByteBlock &key, CryptoPP::byte (&block)[16])
{
    CryptoPP::RC6::Encryption cipher(key, key.size());
    cipher.ProcessBlock(block);
}

void weak_digest(const CryptoPP::byte *data, size_t len, CryptoPP::byte (&digest)[16])
{
    CryptoPP::Weak::MD5 hash;
    hash.CalculateDigest(digest, data, len);
}

void salsa_stream(const CryptoPP::SecByteBlock &key, const CryptoPP::byte (&iv)[8], CryptoPP::byte *data, size_t len)
{
    CryptoPP::Salsa20::Encryption cipher(key, key.size(), iv);
    cipher.ProcessData(data, data, len);
}
