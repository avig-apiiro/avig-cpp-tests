// Low-level OpenSSL / LibreSSL DES API (openssl/des.h). Deprecated since OpenSSL 3.0 (OSSL_DEPRECATEDIN_3_0), still
// shipped and still widely used in legacy C++ code. BoringSSL keeps only DES_ecb_encrypt and DES_ncbc_encrypt.
//
// Expected EncryptionAlgorithm usages:
//   DES | ecb_block                    | DES_ecb_encrypt                       | KeyLength=56 Mode=ECB
//   DES | cbc_no_iv_update             | DES_cbc_encrypt                       | KeyLength=56 Mode=CBC
//   DES | ncbc                         | DES_ncbc_encrypt                      | KeyLength=56 Mode=CBC
//   DES | pcbc                         | DES_pcbc_encrypt                      | KeyLength=56 Mode=PCBC
//   DES | cfb_bits                     | DES_cfb_encrypt                       | KeyLength=56 Mode=CFB
//   DES | cfb64                        | DES_cfb64_encrypt                     | KeyLength=56 Mode=CFB
//   DES | ofb_bits                     | DES_ofb_encrypt                       | KeyLength=56 Mode=OFB
//   DES | ofb64                        | DES_ofb64_encrypt                     | KeyLength=56 Mode=OFB
//   DES | desx_xcbc                    | DES_xcbc_encrypt                      | Variant=DESX Mode=CBC
//   DES | raw_block                    | DES_encrypt1                          | KeyLength=56
//   DES | cbc_mac                      | DES_cbc_cksum                         | KeyLength=56 CryptoFunction=MAC (DES CBC-MAC)
//   DES | unix_crypt                   | DES_crypt                             | KeyLength=56 (traditional crypt(3); judgement call, see RESEARCH.md)
//   DES | unix_crypt                   | DES_fcrypt                            | KeyLength=56 (same as DES_crypt)
//   DES | SingleDes::encrypt_block     | DES_ecb_encrypt (via std::unique_ptr<DES_key_schedule>) | KeyLength=56 Mode=ECB
// Expected NOT detected:
//   DES_set_key / DES_set_key_checked / DES_set_key_unchecked / DES_key_sched | key setup is shared with 3DES (called once per 3DES key)
//   DES_random_key / DES_set_odd_parity / DES_is_weak_key / DES_check_key_parity | key utilities shared with 3DES
//   DES_cblock / DES_key_schedule (types)  | shared with 3DES
//   DES_string_to_key                      | key derivation helper, shared with 3DES

#include <openssl/des.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

void ecb_block(const_DES_cblock *key, const_DES_cblock *in, DES_cblock *out)
{
    DES_key_schedule ks;
    DES_set_key_checked(key, &ks);
    DES_ecb_encrypt(in, out, &ks, DES_ENCRYPT);
}

void cbc_no_iv_update(DES_cblock *key, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv)
{
    DES_key_schedule ks;
    DES_set_odd_parity(key);
    DES_set_key_unchecked(key, &ks);
    DES_cbc_encrypt(in, out, len, &ks, iv, DES_ENCRYPT);
}

void ncbc(const_DES_cblock *key, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv, bool encrypt)
{
    DES_key_schedule ks;
    DES_key_sched(key, &ks);
    DES_ncbc_encrypt(in, out, len, &ks, iv, encrypt ? DES_ENCRYPT : DES_DECRYPT);
}

void pcbc(const_DES_cblock *key, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv)
{
    DES_key_schedule ks;
    DES_set_key(key, &ks);
    DES_pcbc_encrypt(in, out, len, &ks, iv, DES_ENCRYPT);
}

void cfb_bits(DES_key_schedule *ks, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv)
{
    DES_cfb_encrypt(in, out, 8, len, ks, iv, DES_ENCRYPT);
}

void cfb64(DES_key_schedule *ks, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv)
{
    int num = 0;
    DES_cfb64_encrypt(in, out, len, ks, iv, &num, DES_ENCRYPT);
}

void ofb_bits(DES_key_schedule *ks, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv)
{
    DES_ofb_encrypt(in, out, 64, len, ks, iv);
}

void ofb64(DES_key_schedule *ks, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv)
{
    int num = 0;
    DES_ofb64_encrypt(in, out, len, ks, iv, &num);
}

void desx_xcbc(DES_key_schedule *ks, const unsigned char *in, unsigned char *out, long len, DES_cblock *iv,
               const_DES_cblock *pre_whitening, const_DES_cblock *post_whitening)
{
    DES_xcbc_encrypt(in, out, len, ks, iv, pre_whitening, post_whitening, DES_ENCRYPT);
}

void raw_block(DES_key_schedule *ks, DES_LONG data[2])
{
    DES_encrypt1(data, ks, DES_ENCRYPT);
}

DES_LONG cbc_mac(DES_key_schedule *ks, const unsigned char *in, long len, const_DES_cblock *iv)
{
    DES_cblock mac;
    return DES_cbc_cksum(in, &mac, len, ks, iv);
}

std::string unix_crypt(const char *password, const char *salt)
{
    char buf[14];
    DES_fcrypt(password, salt, buf);
    return std::string(DES_crypt(password, salt));
}

class SingleDes
{
public:
    explicit SingleDes(const_DES_cblock *key) : schedule_(std::make_unique<DES_key_schedule>())
    {
        DES_set_key_checked(key, schedule_.get());
    }

    void encrypt_block(const_DES_cblock *in, DES_cblock *out) const
    {
        DES_ecb_encrypt(in, out, schedule_.get(), DES_ENCRYPT);
    }

private:
    std::unique_ptr<DES_key_schedule> schedule_;
};
