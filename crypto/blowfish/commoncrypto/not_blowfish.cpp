// False-positive traps for Blowfish detection in CommonCrypto code: the CCCrypt* functions are cipher-agnostic.
// Expected EncryptionAlgorithm usages:
//   (none for Blowfish in this file)
// Expected NOT detected:
//   CCCrypt(..., kCCAlgorithmCAST, ...) | CAST - the enum neighbour of kCCAlgorithmBlowfish
//   CCCryptorCreate(..., kCCAlgorithmAES, ...) | AES
//   CCCrypt(..., kCCAlgorithmRC2, ...) | RC2 - another 64-bit legacy cipher
//   static_cast<CCAlgorithm>(6) | Blowfish by raw enum value; nothing names it, so not expected to match (documented miss)

#include <CommonCrypto/CommonCryptor.h>

CCCryptorStatus cast_cbc(const unsigned char key[16], const unsigned char iv[8], const unsigned char *in, size_t len,
                         unsigned char *out, size_t outLen, size_t *moved)
{
    return CCCrypt(kCCEncrypt, kCCAlgorithmCAST, kCCOptionPKCS7Padding, key, 16, iv, in, len, out, outLen, moved);
}

CCCryptorRef aes_cryptor(const unsigned char key[32], const unsigned char iv[16])
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreate(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, kCCKeySizeAES256, iv, &ref);
    return ref;
}

CCCryptorStatus rc2_cbc(const unsigned char key[16], const unsigned char iv[8], const unsigned char *in, size_t len,
                        unsigned char *out, size_t outLen, size_t *moved)
{
    return CCCrypt(kCCEncrypt, kCCAlgorithmRC2, kCCOptionPKCS7Padding, key, 16, iv, in, len, out, outLen, moved);
}

CCCryptorStatus raw_numeric(const unsigned char key[16], const unsigned char iv[8], const unsigned char *in,
                            size_t len, unsigned char *out, size_t outLen, size_t *moved)
{
    return CCCrypt(kCCEncrypt, static_cast<CCAlgorithm>(6), kCCOptionPKCS7Padding, key, 16, iv, in, len, out, outLen,
                   moved);
}
