// Apple CommonCrypto (CommonCrypto/CommonCryptor.h) Blowfish, used from C++ / Objective-C++ on macOS and iOS.
// Blowfish is named only by the enum constant kCCAlgorithmBlowfish (value 6) passed to the cipher-agnostic
// CCCrypt / CCCryptorCreate* functions. Mode: CCCrypt/CCCryptorCreate default to CBC, kCCOptionECBMode selects ECB;
// CCCryptorCreateWithMode takes an explicit CCMode. Key length is the keyLength argument in BYTES (8..56).
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | one_shot_cbc                 | CCCrypt(kCCEncrypt, kCCAlgorithmBlowfish, kCCOptionPKCS7Padding, ...)  | Mode=CBC Padding=PKCS7 KeyLength=128 (keyLength 16)
//   Blowfish | one_shot_ecb                 | CCCrypt(kCCDecrypt, kCCAlgorithmBlowfish, kCCOptionECBMode, ...)       | Mode=ECB Padding=NONE
//   Blowfish | streaming_cryptor            | CCCryptorCreate(kCCEncrypt, kCCAlgorithmBlowfish, ...)                 | Mode=CBC KeyLength=448 (kCCKeySizeMaxBlowfish)
//   Blowfish | with_mode_cfb                | CCCryptorCreateWithMode(..., kCCModeCFB, kCCAlgorithmBlowfish, ...)    | Mode=CFB
//   Blowfish | with_mode_ctr                | CCCryptorCreateWithMode(..., kCCModeCTR, kCCAlgorithmBlowfish, ...)    | Mode=CTR
//   Blowfish | from_data                    | CCCryptorCreateFromData(..., kCCAlgorithmBlowfish, ...)                | Mode=CBC
//   Blowfish | algorithm_in_variable        | const CCAlgorithm alg = kCCAlgorithmBlowfish; then CCCrypt(..., alg, ...) | Mode=CBC (stretch: needs data flow; the constant reference alone should still match)
//   Blowfish | BlowfishCryptor ctor         | CCCryptorCreateWithMode(kCCModeOFB, kCCAlgorithmBlowfish) into std::unique_ptr | Mode=OFB
// Expected NOT detected:
//   kCCBlockSizeBlowfish / kCCKeySizeMinBlowfish / kCCKeySizeMaxBlowfish alone | size constants (they appear next to a real use here)
//   CCCryptorUpdate / CCCryptorFinal / CCCryptorRelease | algorithm-agnostic

#include <CommonCrypto/CommonCryptor.h>

#include <memory>
#include <vector>

std::vector<unsigned char> one_shot_cbc(const unsigned char key[16], const unsigned char iv[kCCBlockSizeBlowfish],
                                        const std::vector<unsigned char> &plain)
{
    std::vector<unsigned char> out(plain.size() + kCCBlockSizeBlowfish);
    size_t moved = 0;
    CCCrypt(kCCEncrypt, kCCAlgorithmBlowfish, kCCOptionPKCS7Padding, key, 16, iv, plain.data(), plain.size(),
            out.data(), out.size(), &moved);
    out.resize(moved);
    return out;
}

CCCryptorStatus one_shot_ecb(const unsigned char *key, size_t keyLen, const unsigned char *in, size_t len,
                             unsigned char *out, size_t *moved)
{
    return CCCrypt(kCCDecrypt, kCCAlgorithmBlowfish, kCCOptionECBMode, key, keyLen, nullptr, in, len, out, len, moved);
}

CCCryptorRef streaming_cryptor(const unsigned char key[kCCKeySizeMaxBlowfish], const unsigned char iv[8])
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreate(kCCEncrypt, kCCAlgorithmBlowfish, kCCOptionPKCS7Padding, key, kCCKeySizeMaxBlowfish, iv, &ref);
    return ref;
}

CCCryptorRef with_mode_cfb(const unsigned char key[16], const unsigned char iv[8])
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreateWithMode(kCCEncrypt, kCCModeCFB, kCCAlgorithmBlowfish, ccNoPadding, iv, key, 16, nullptr, 0, 0, 0,
                            &ref);
    return ref;
}

CCCryptorRef with_mode_ctr(const unsigned char key[16], const unsigned char iv[8])
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreateWithMode(kCCEncrypt, kCCModeCTR, kCCAlgorithmBlowfish, ccNoPadding, iv, key, 16, nullptr, 0, 0,
                            kCCModeOptionCTR_BE, &ref);
    return ref;
}

CCCryptorRef from_data(void *memory, size_t memLen, const unsigned char key[16], const unsigned char iv[8])
{
    CCCryptorRef ref = nullptr;
    size_t needed = 0;
    CCCryptorCreateFromData(kCCEncrypt, kCCAlgorithmBlowfish, 0, key, 16, iv, memory, memLen, &ref, &needed);
    return ref;
}

CCCryptorStatus algorithm_in_variable(const unsigned char key[16], const unsigned char iv[8], const unsigned char *in,
                                      size_t len, unsigned char *out, size_t outLen, size_t *moved)
{
    const CCAlgorithm alg = kCCAlgorithmBlowfish;
    return CCCrypt(kCCEncrypt, alg, kCCOptionPKCS7Padding, key, 16, iv, in, len, out, outLen, moved);
}

struct CryptorRelease {
    void operator()(_CCCryptor *ref) const
    {
        CCCryptorRelease(ref);
    }
};

class BlowfishCryptor {
public:
    BlowfishCryptor(const unsigned char key[16], const unsigned char iv[8])
    {
        CCCryptorRef ref = nullptr;
        CCCryptorCreateWithMode(kCCEncrypt, kCCModeOFB, kCCAlgorithmBlowfish, ccNoPadding, iv, key, 16, nullptr, 0, 0,
                                0, &ref);
        ref_.reset(ref);
    }

    size_t update(const unsigned char *in, size_t len, unsigned char *out)
    {
        size_t moved = 0;
        CCCryptorUpdate(ref_.get(), in, len, out, len, &moved);
        return moved;
    }

private:
    std::unique_ptr<_CCCryptor, CryptorRelease> ref_;
};
