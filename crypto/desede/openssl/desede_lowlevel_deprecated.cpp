// OpenSSL low-level <openssl/des.h>: deprecated since 3.0 (OSSL_DEPRECATEDIN_3_0), still widely used in legacy code
// (payment/HSM/smart-card code in particular). The DES_ede2_* and DES_ecb2_encrypt names are MACROS in OpenSSL and
// LibreSSL that expand to the DES_ede3_* / DES_ecb3_encrypt call with k3 = k1; in BoringSSL DES_ede2_cbc_encrypt is a
// real function. Key schedules are built with the single-DES helpers (DES_set_key_checked etc.), which are NOT
// 3DES-specific on their own.
// Expected EncryptionAlgorithm usages:
//   DESede | ede3_cbc            | DES_ede3_cbc_encrypt                        | KeyLength=168 Mode=CBC
//   DESede | ede2_cbc            | DES_ede2_cbc_encrypt (macro)                | KeyLength=112 Mode=CBC
//   DESede | ecb3_block          | DES_ecb3_encrypt                            | KeyLength=168 Mode=ECB
//   DESede | ecb2_block          | DES_ecb2_encrypt (macro)                    | KeyLength=112 Mode=ECB
//   DESede | ede3_cfb64          | DES_ede3_cfb64_encrypt                      | KeyLength=168 Mode=CFB
//   DESede | ede3_cfb_bits       | DES_ede3_cfb_encrypt                        | KeyLength=168 Mode=CFB
//   DESede | ede2_cfb64          | DES_ede2_cfb64_encrypt (macro)              | KeyLength=112 Mode=CFB
//   DESede | ede3_ofb64          | DES_ede3_ofb64_encrypt                      | KeyLength=168 Mode=OFB
//   DESede | ede2_ofb64          | DES_ede2_ofb64_encrypt (macro)              | KeyLength=112 Mode=OFB
//   DESede | TripleDes::encrypt  | DES_ede3_cbc_encrypt (inside a class)       | KeyLength=168 Mode=CBC
// Expected NOT detected:
//   DES_set_key_checked / DES_set_key_unchecked / DES_set_odd_parity / DES_random_key | single-DES key helpers shared by DES and 3DES
//   DES_key_schedule / DES_cblock                                                    | types shared by DES and 3DES

#include <openssl/des.h>

#include <cstring>
#include <vector>

namespace {

struct Schedules
{
    DES_key_schedule k1;
    DES_key_schedule k2;
    DES_key_schedule k3;
};

Schedules make_schedules(const unsigned char key[24])
{
    Schedules s{};
    DES_cblock part;
    std::memcpy(part, key, 8);
    DES_set_key_checked(&part, &s.k1);
    std::memcpy(part, key + 8, 8);
    DES_set_key_checked(&part, &s.k2);
    std::memcpy(part, key + 16, 8);
    DES_set_key_checked(&part, &s.k3);
    return s;
}

} // namespace

void ede3_cbc(const unsigned char key[24], DES_cblock *iv, const std::vector<unsigned char> &in,
              std::vector<unsigned char> &out)
{
    Schedules s = make_schedules(key);
    out.resize(in.size());
    DES_ede3_cbc_encrypt(in.data(), out.data(), static_cast<long>(in.size()), &s.k1, &s.k2, &s.k3, iv, DES_ENCRYPT);
}

void ede2_cbc(const unsigned char key[16], DES_cblock *iv, const std::vector<unsigned char> &in,
              std::vector<unsigned char> &out)
{
    Schedules s = make_schedules(key);
    out.resize(in.size());
    DES_ede2_cbc_encrypt(in.data(), out.data(), static_cast<long>(in.size()), &s.k1, &s.k2, iv, DES_DECRYPT);
}

void ecb3_block(const unsigned char key[24], const_DES_cblock *in, DES_cblock *out)
{
    Schedules s = make_schedules(key);
    DES_ecb3_encrypt(in, out, &s.k1, &s.k2, &s.k3, DES_ENCRYPT);
}

void ecb2_block(const unsigned char key[16], const_DES_cblock *in, DES_cblock *out)
{
    Schedules s = make_schedules(key);
    DES_ecb2_encrypt(in, out, &s.k1, &s.k2, DES_ENCRYPT);
}

void ede3_cfb64(const unsigned char key[24], DES_cblock *iv, const unsigned char *in, unsigned char *out, long len)
{
    Schedules s = make_schedules(key);
    int num = 0;
    DES_ede3_cfb64_encrypt(in, out, len, &s.k1, &s.k2, &s.k3, iv, &num, DES_ENCRYPT);
}

void ede3_cfb_bits(const unsigned char key[24], DES_cblock *iv, const unsigned char *in, unsigned char *out, long len)
{
    Schedules s = make_schedules(key);
    DES_ede3_cfb_encrypt(in, out, 8, len, &s.k1, &s.k2, &s.k3, iv, DES_ENCRYPT);
}

void ede2_cfb64(const unsigned char key[16], DES_cblock *iv, const unsigned char *in, unsigned char *out, long len)
{
    Schedules s = make_schedules(key);
    int num = 0;
    DES_ede2_cfb64_encrypt(in, out, len, &s.k1, &s.k2, iv, &num, DES_ENCRYPT);
}

void ede3_ofb64(const unsigned char key[24], DES_cblock *iv, const unsigned char *in, unsigned char *out, long len)
{
    Schedules s = make_schedules(key);
    int num = 0;
    DES_ede3_ofb64_encrypt(in, out, len, &s.k1, &s.k2, &s.k3, iv, &num);
}

void ede2_ofb64(const unsigned char key[16], DES_cblock *iv, const unsigned char *in, unsigned char *out, long len)
{
    Schedules s = make_schedules(key);
    int num = 0;
    DES_ede2_ofb64_encrypt(in, out, len, &s.k1, &s.k2, iv, &num);
}

class TripleDes
{
public:
    explicit TripleDes(const unsigned char key[24])
        : schedules_(make_schedules(key))
    {
    }

    void encrypt(DES_cblock *iv, const unsigned char *in, unsigned char *out, long len)
    {
        DES_ede3_cbc_encrypt(in, out, len, &schedules_.k1, &schedules_.k2, &schedules_.k3, iv, DES_ENCRYPT);
    }

private:
    Schedules schedules_;
};
