// Expected EncryptionAlgorithm usages:
//   RC2 | one_shot_cbc               | kCCAlgorithmRC2 (CCCrypt, no kCCOptionECBMode)              | KeyLength=128 (keyLength argument 16 bytes) Mode=CBC Padding=PKCS7
//   RC2 | one_shot_ecb               | kCCAlgorithmRC2 (CCCrypt, kCCOptionECBMode)                 | Mode=ECB
//   RC2 | streaming_cryptor          | kCCAlgorithmRC2 (CCCryptorCreate)                           | Mode=CBC
//   RC2 | with_mode_cfb              | kCCAlgorithmRC2 (CCCryptorCreateWithMode, kCCModeCFB)        | Mode=CFB
//   RC2 | with_mode_ofb_member       | kCCAlgorithmRC2 (class member initializer, kCCModeOFB)      | Mode=OFB
//   RC2 | constexpr_alg              | kCCAlgorithmRC2 (constexpr CCAlgorithm)                     | -
//   RC2 | block_and_key_sizes        | kCCBlockSizeRC2 / kCCKeySizeMinRC2 / kCCKeySizeMaxRC2       | (size constants; stretch)
// Expected NOT detected:
//   kCCAlgorithmRC4 / kCCModeRC4  | RC4 stream cipher
//   kCCAlgorithmCAST              | CAST
//   CCCryptorUpdate / CCCryptorRelease | algorithm-agnostic plumbing
//
// RC2 effective key bits are not settable in CommonCrypto; the key length (1..128 bytes) is the only size knob.

#include <CommonCrypto/CommonCryptor.h>

#include <cstddef>
#include <vector>

std::vector<unsigned char> one_shot_cbc(const unsigned char key[16], const unsigned char iv[8],
                                        const std::vector<unsigned char>& plain)
{
    std::vector<unsigned char> out(plain.size() + kCCBlockSizeRC2);
    size_t moved = 0;
    CCCrypt(kCCEncrypt, kCCAlgorithmRC2, kCCOptionPKCS7Padding, key, 16, iv, plain.data(), plain.size(), out.data(),
            out.size(), &moved);
    out.resize(moved);
    return out;
}

std::vector<unsigned char> one_shot_ecb(const unsigned char* key, size_t keyLen, const std::vector<unsigned char>& in)
{
    std::vector<unsigned char> out(in.size());
    size_t moved = 0;
    CCCrypt(kCCDecrypt, kCCAlgorithmRC2, kCCOptionECBMode, key, keyLen, nullptr, in.data(), in.size(), out.data(),
            out.size(), &moved);
    return out;
}

CCCryptorRef streaming_cryptor(const unsigned char key[16], const unsigned char iv[8])
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreate(kCCEncrypt, kCCAlgorithmRC2, 0, key, 16, iv, &ref);
    return ref;
}

CCCryptorRef with_mode_cfb(const unsigned char key[16], const unsigned char iv[8])
{
    CCCryptorRef ref = nullptr;
    CCCryptorCreateWithMode(kCCEncrypt, kCCModeCFB, kCCAlgorithmRC2, ccNoPadding, iv, key, 16, nullptr, 0, 0, 0, &ref);
    return ref;
}

class Rc2Ofb {
public:
    Rc2Ofb() : algorithm_(kCCAlgorithmRC2) {}

    CCCryptorRef open(const unsigned char key[16], const unsigned char iv[8]) const
    {
        CCCryptorRef ref = nullptr;
        CCCryptorCreateWithMode(kCCEncrypt, kCCModeOFB, algorithm_, ccNoPadding, iv, key, 16, nullptr, 0, 0, 0, &ref);
        return ref;
    }

private:
    CCAlgorithm algorithm_;
};

CCCryptorRef with_mode_ofb_member(const unsigned char key[16], const unsigned char iv[8])
{
    return Rc2Ofb().open(key, iv);
}

constexpr CCAlgorithm kLegacyAlgorithm = kCCAlgorithmRC2;

CCAlgorithm constexpr_alg()
{
    return kLegacyAlgorithm;
}

size_t block_and_key_sizes()
{
    return static_cast<size_t>(kCCBlockSizeRC2) + static_cast<size_t>(kCCKeySizeMinRC2) + static_cast<size_t>(kCCKeySizeMaxRC2);
}
