// Low-level OpenSSL / LibreSSL CAST5 API (openssl/cast.h). Deprecated since OpenSSL 3.0 (OSSL_DEPRECATEDIN_3_0),
// not deprecated in LibreSSL, still common in legacy C++ code. BoringSSL keeps CAST_set_key / CAST_ecb_encrypt /
// CAST_encrypt / CAST_decrypt / CAST_cbc_encrypt / CAST_cfb64_encrypt (no CAST_ofb64_encrypt), see cast_boringssl.cpp.
// The CAST_ prefix is OpenSSL's, but user code often defines CAST_* macros (see not_cast.cpp): match exact names.
//
// Expected EncryptionAlgorithm usages:
//   CAST | set_key_128                  | CAST_set_key                          | KeyLength=128 (len arg 16, bytes)
//   CAST | set_key_40                   | CAST_set_key                          | KeyLength=40 (len arg 5; <= 80-bit keys use 12 rounds)
//   CAST | ecb_block                    | CAST_ecb_encrypt                      | Mode=ECB
//   CAST | cbc_buffer                   | CAST_cbc_encrypt                      | Mode=CBC
//   CAST | cfb64                        | CAST_cfb64_encrypt                    | Mode=CFB
//   CAST | ofb64                        | CAST_ofb64_encrypt                    | Mode=OFB
//   CAST | raw_block                    | CAST_encrypt / CAST_decrypt           | (raw 64-bit block, no mode)
//   CAST | CastBox::CastBox             | CAST_set_key (via std::unique_ptr<CAST_KEY>, KeyLength from key.size()) | KeyLength=runtime
//   CAST | CastBox::seal                | CAST_cbc_encrypt                      | Mode=CBC
// Expected NOT detected:
//   CAST_KEY / CAST_LONG (types) / CAST_BLOCK / CAST_KEY_LENGTH / CAST_ENCRYPT | types and constants alone; the CAST_* call in the same function is the signal
//   static_cast<int> / static_cast<long> / reinterpret_cast<const unsigned char *> | C++ cast operators

#include <openssl/cast.h>

#include <memory>
#include <string>
#include <vector>

void set_key_128(CAST_KEY *ks, const unsigned char key[CAST_KEY_LENGTH])
{
    CAST_set_key(ks, 16, key);
}

void set_key_40(CAST_KEY *ks, const unsigned char key[5])
{
    CAST_set_key(ks, 5, key);
}

void ecb_block(const CAST_KEY *ks, const unsigned char in[CAST_BLOCK], unsigned char out[CAST_BLOCK])
{
    CAST_ecb_encrypt(in, out, ks, CAST_ENCRYPT);
}

void cbc_buffer(const CAST_KEY *ks, const unsigned char *in, unsigned char *out, long len, unsigned char iv[8],
                bool encrypt)
{
    CAST_cbc_encrypt(in, out, len, ks, iv, encrypt ? CAST_ENCRYPT : CAST_DECRYPT);
}

void cfb64(const CAST_KEY *ks, const unsigned char *in, unsigned char *out, long len, unsigned char iv[8])
{
    int num = 0;
    CAST_cfb64_encrypt(in, out, len, ks, iv, &num, CAST_ENCRYPT);
}

void ofb64(const CAST_KEY *ks, const unsigned char *in, unsigned char *out, long len, unsigned char iv[8])
{
    int num = 0;
    CAST_ofb64_encrypt(in, out, len, ks, iv, &num);
}

void raw_block(const CAST_KEY *ks, CAST_LONG data[2])
{
    CAST_encrypt(data, ks);
    CAST_decrypt(data, ks);
}

class CastBox {
public:
    explicit CastBox(const std::string &key)
        : ks_(std::make_unique<CAST_KEY>())
    {
        CAST_set_key(ks_.get(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(key.data()));
    }

    std::vector<unsigned char> seal(const std::vector<unsigned char> &padded, unsigned char iv[8]) const
    {
        std::vector<unsigned char> out(padded.size());
        CAST_cbc_encrypt(padded.data(), out.data(), static_cast<long>(padded.size()), ks_.get(), iv, CAST_ENCRYPT);
        return out;
    }

private:
    std::unique_ptr<CAST_KEY> ks_;
};
