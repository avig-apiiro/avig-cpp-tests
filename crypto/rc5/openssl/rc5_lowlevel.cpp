// OpenSSL low-level RC5 API (openssl/rc5.h), deprecated since 3.0 (OSSL_DEPRECATEDIN_3_0) and compiled only with
// enable-rc5. Only RC5-32 exists. Rounds are an explicit argument of RC5_32_set_key (RC5_8_ROUNDS, RC5_12_ROUNDS or
// RC5_16_ROUNDS - any other value is rejected); key length is the `len` argument in BYTES (0..255).
// LibreSSL and BoringSSL have no RC5 at all (LibreSSL hard-codes OPENSSL_NO_RC5, BoringSSL has no rc5.h).
//
// Expected EncryptionAlgorithm usages:
//   RC5 | Rc5Cbc::Rc5Cbc        | RC5_32_set_key(&key_, 16, data, RC5_12_ROUNDS)         | KeyLength=128 Rounds=12 WordSize=32
//   RC5 | Rc5Cbc::encrypt       | RC5_32_cbc_encrypt(..., RC5_ENCRYPT)                    | Mode=CBC
//   RC5 | ecb_block_16_rounds   | RC5_32_set_key(&ks, 32, key, RC5_16_ROUNDS)             | KeyLength=256 Rounds=16
//   RC5 | ecb_block_16_rounds   | RC5_32_ecb_encrypt                                      | Mode=ECB
//   RC5 | raw_block_8_rounds    | RC5_32_set_key(..., RC5_8_ROUNDS) + RC5_32_encrypt + RC5_32_decrypt | Rounds=8
//   RC5 | cfb_stream            | RC5_32_set_key(..., 12) (literal rounds) + RC5_32_cfb64_encrypt | Mode=CFB Rounds=12
//   RC5 | ofb_stream            | RC5_32_set_key(..., RC5_32_KEY_LENGTH, ...) + RC5_32_ofb64_encrypt | Mode=OFB KeyLength=128
//   RC5 | heap_schedule         | std::make_unique<RC5_32_KEY> + RC5_32_set_key           | (type RC5_32_KEY, set_key call)
//   RC5 | function_pointer_mode | RC5_32_cbc_encrypt (address taken, no call)             | Mode=CBC
// Expected NOT detected:
//   (none in this file; see not_rc5.cpp)

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/rc5.h>

#include <cstring>
#include <memory>
#include <vector>

#ifndef OPENSSL_NO_RC5

using Rc5Schedule = RC5_32_KEY;

class Rc5Cbc {
public:
    explicit Rc5Cbc(const unsigned char *data)
    {
        RC5_32_set_key(&key_, 16, data, RC5_12_ROUNDS);
    }

    std::vector<unsigned char> encrypt(const std::vector<unsigned char> &padded, unsigned char iv[RC5_32_BLOCK])
    {
        std::vector<unsigned char> out(padded.size());
        RC5_32_cbc_encrypt(padded.data(), out.data(), static_cast<long>(padded.size()), &key_, iv, RC5_ENCRYPT);
        return out;
    }

private:
    Rc5Schedule key_{};
};

void ecb_block_16_rounds(const unsigned char *key, const unsigned char in[8], unsigned char out[8])
{
    RC5_32_KEY ks;
    RC5_32_set_key(&ks, 32, key, RC5_16_ROUNDS);
    RC5_32_ecb_encrypt(in, out, &ks, RC5_ENCRYPT);
}

void raw_block_8_rounds(const unsigned char *key, unsigned long block[2])
{
    RC5_32_KEY ks;
    RC5_32_set_key(&ks, 16, key, RC5_8_ROUNDS);
    RC5_32_encrypt(block, &ks);
    RC5_32_decrypt(block, &ks);
}

void cfb_stream(const unsigned char *key, unsigned char *iv, const unsigned char *in, unsigned char *out, long len)
{
    RC5_32_KEY ks;
    int num = 0;
    RC5_32_set_key(&ks, 16, key, 12);
    RC5_32_cfb64_encrypt(in, out, len, &ks, iv, &num, RC5_DECRYPT);
}

void ofb_stream(const unsigned char *key, unsigned char *iv, const unsigned char *in, unsigned char *out, long len)
{
    RC5_32_KEY ks;
    int num = 0;
    RC5_32_set_key(&ks, RC5_32_KEY_LENGTH, key, RC5_12_ROUNDS);
    RC5_32_ofb64_encrypt(in, out, len, &ks, iv, &num);
}

std::unique_ptr<RC5_32_KEY> heap_schedule(const unsigned char *key)
{
    auto ks = std::make_unique<RC5_32_KEY>();
    RC5_32_set_key(ks.get(), 16, key, RC5_12_ROUNDS);
    return ks;
}

using CbcFn = void (*)(const unsigned char *, unsigned char *, long, RC5_32_KEY *, unsigned char *, int);

CbcFn function_pointer_mode()
{
    CbcFn fn = RC5_32_cbc_encrypt;
    return fn;
}

#endif // OPENSSL_NO_RC5
