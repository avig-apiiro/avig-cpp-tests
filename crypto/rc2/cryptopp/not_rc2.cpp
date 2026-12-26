// Expected EncryptionAlgorithm usages:
//   (none for RC2)
// Expected NOT detected:
//   CryptoPP::RC5::Encryption / CBC_Mode<RC5>   | RC5, different label; header cryptopp/rc5.h
//   CryptoPP::RC6::Decryption / RC6Encryption   | RC6, different label; header cryptopp/rc6.h
//   CryptoPP::Weak::ARC4 / CryptoPP::Weak::MARC4 | RC4 (ARC4 label family); "ARC4" vs Python's "ARC2" naming
//   CryptoPP::RC5Encryption                      | typedef with the same "RCn" + "Encryption" shape as RC2Encryption
//   CBC_Mode<DES>::Encryption                    | same mode template, different block cipher

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1

#include <cryptopp/arc4.h>
#include <cryptopp/des.h>
#include <cryptopp/modes.h>
#include <cryptopp/rc5.h>
#include <cryptopp/rc6.h>

using namespace CryptoPP;

void rc5_and_rc6(const byte* key, const byte* iv, byte* block)
{
    RC5::Encryption rc5(key, 16);
    rc5.ProcessBlock(block);
    CBC_Mode<RC5>::Encryption rc5cbc(key, 16, iv);
    RC5Encryption rc5typedef(key, 16);
    RC6::Decryption rc6(key, 16);
    RC6Encryption rc6typedef(key, 16);
}

void arc4(const byte* key, byte* data, size_t len)
{
    Weak::ARC4 rc4(key, 16);
    rc4.ProcessData(data, data, len);
    Weak::MARC4 mrc4(key, 16);
    mrc4.ProcessData(data, data, len);
}

void same_mode_other_cipher(const byte* key, const byte* iv)
{
    CBC_Mode<DES>::Encryption des(key, DES::DEFAULT_KEYLENGTH, iv);
}
