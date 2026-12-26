// Low-level OpenSSL / LibreSSL Blowfish API (openssl/blowfish.h). Deprecated since OpenSSL 3.0 (OSSL_DEPRECATEDIN_3_0),
// still shipped and still common in legacy C++ code. BoringSSL keeps BF_set_key / BF_encrypt / BF_decrypt /
// BF_ecb_encrypt / BF_cbc_encrypt only (no cfb64/ofb64/options).
//
// Expected EncryptionAlgorithm usages:
//   Blowfish | set_key_128                  | BF_set_key                            | KeyLength=128 (len arg 16, bytes)
//   Blowfish | ecb_block                    | BF_ecb_encrypt                        | Mode=ECB
//   Blowfish | cbc_buffer                   | BF_cbc_encrypt                        | Mode=CBC
//   Blowfish | cfb64                        | BF_cfb64_encrypt                      | Mode=CFB
//   Blowfish | ofb64                        | BF_ofb64_encrypt                      | Mode=OFB
//   Blowfish | raw_block                    | BF_encrypt / BF_decrypt               | (raw 64-bit block, no mode)
//   Blowfish | build_info                   | BF_options                            | (returns e.g. "blowfish(ptr)"; judgement call, see RESEARCH.md)
//   Blowfish | BlowfishBox::BlowfishBox     | BF_set_key (via std::unique_ptr<BF_KEY>, KeyLength from key.size()) | KeyLength=runtime
//   Blowfish | BlowfishBox::seal            | BF_cbc_encrypt                        | Mode=CBC
// Expected NOT detected:
//   BF_KEY / BF_LONG (types) / BF_BLOCK / BF_ROUNDS / BF_ENCRYPT | types and constants alone; the BF_* call in the same function is the signal

#include <openssl/blowfish.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

void set_key_128(BF_KEY *ks, const unsigned char key[16])
{
    BF_set_key(ks, 16, key);
}

void ecb_block(const BF_KEY *ks, const unsigned char in[BF_BLOCK], unsigned char out[BF_BLOCK])
{
    BF_ecb_encrypt(in, out, ks, BF_ENCRYPT);
}

void cbc_buffer(const BF_KEY *ks, const unsigned char *in, unsigned char *out, long len, unsigned char iv[8],
                bool encrypt)
{
    BF_cbc_encrypt(in, out, len, ks, iv, encrypt ? BF_ENCRYPT : BF_DECRYPT);
}

void cfb64(const BF_KEY *ks, const unsigned char *in, unsigned char *out, long len, unsigned char iv[8])
{
    int num = 0;
    BF_cfb64_encrypt(in, out, len, ks, iv, &num, BF_ENCRYPT);
}

void ofb64(const BF_KEY *ks, const unsigned char *in, unsigned char *out, long len, unsigned char iv[8])
{
    int num = 0;
    BF_ofb64_encrypt(in, out, len, ks, iv, &num);
}

void raw_block(const BF_KEY *ks, BF_LONG data[2])
{
    BF_encrypt(data, ks);
    BF_decrypt(data, ks);
}

std::string build_info()
{
    return BF_options();
}

class BlowfishBox {
public:
    explicit BlowfishBox(const std::string &key)
        : ks_(std::make_unique<BF_KEY>())
    {
        BF_set_key(ks_.get(), static_cast<int>(key.size()), reinterpret_cast<const unsigned char *>(key.data()));
    }

    std::vector<unsigned char> seal(const std::vector<unsigned char> &padded, unsigned char iv[8]) const
    {
        std::vector<unsigned char> out(padded.size());
        BF_cbc_encrypt(padded.data(), out.data(), static_cast<long>(padded.size()), ks_.get(), iv, BF_ENCRYPT);
        return out;
    }

private:
    std::unique_ptr<BF_KEY> ks_;
};
