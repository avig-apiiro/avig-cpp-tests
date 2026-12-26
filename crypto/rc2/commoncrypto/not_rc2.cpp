// Expected EncryptionAlgorithm usages:
//   (none for RC2)
// Expected NOT detected:
//   kCCAlgorithmRC4 + kCCModeRC4 | RC4 stream cipher; enumerator next to kCCAlgorithmRC2
//   kCCAlgorithmCAST             | CAST
//   kCCKeySizeMinRC4 / kCCKeySizeMaxRC4 | RC4 size constants

#include <CommonCrypto/CommonCryptor.h>

#include <cstddef>

CCCryptorRef rc4_cryptor(const unsigned char* key, size_t keyLen)
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreateWithMode(kCCEncrypt, kCCModeRC4, kCCAlgorithmRC4, ccNoPadding, nullptr, key, keyLen, nullptr, 0, 0, 0,
                            &ref);
    return ref;
}

CCCryptorStatus cast_one_shot(const unsigned char* key, const unsigned char* in, unsigned char* out, size_t len)
{
    size_t moved = 0;
    return CCCrypt(kCCEncrypt, kCCAlgorithmCAST, kCCOptionECBMode, key, 16, nullptr, in, len, out, len, &moved);
}

size_t rc4_sizes()
{
    return kCCKeySizeMinRC4 + kCCKeySizeMaxRC4;
}
