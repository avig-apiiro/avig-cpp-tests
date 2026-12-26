// Expected EncryptionAlgorithm usages:
//   RC2 | Rc2Schedule ctor          | RC2_set_key (bits argument 128)                 | KeyLength=128
//   RC2 | export_key                | RC2_set_key (bits argument 40)                  | KeyLength=40
//   RC2 | ecb_block                 | RC2_ecb_encrypt                                 | Mode=ECB
//   RC2 | cbc_buffer                | RC2_cbc_encrypt                                 | Mode=CBC
//   RC2 | cfb_buffer                | RC2_cfb64_encrypt                               | Mode=CFB
//   RC2 | ofb_buffer                | RC2_ofb64_encrypt                               | Mode=OFB
//   RC2 | raw_block                 | RC2_encrypt / RC2_decrypt                       | Mode=ECB (raw block)
//   RC2 | Rc2Schedule member        | RC2_KEY (type; stretch: types are not calls)    | -
// Expected NOT detected:
//   RC2_BLOCK / RC2_KEY_LENGTH / RC2_ENCRYPT / RC2_DECRYPT | constants only; usage is caught at the function call
//
// All RC2_* functions are OSSL_DEPRECATEDIN_3_0 (openssl/rc2.h); LibreSSL keeps them undeprecated; BoringSSL has no rc2.h.

#include <openssl/rc2.h>

#include <array>
#include <vector>

class Rc2Schedule {
public:
    explicit Rc2Schedule(const std::array<unsigned char, 16>& key)
    {
        RC2_set_key(&schedule_, static_cast<int>(key.size()), key.data(), 128);
    }

    RC2_KEY* get()
    {
        return &schedule_;
    }

private:
    RC2_KEY schedule_{};
};

void export_key(RC2_KEY* schedule, const unsigned char* key5)
{
    RC2_set_key(schedule, 5, key5, 40);
}

void ecb_block(Rc2Schedule& schedule, const unsigned char in[RC2_BLOCK], unsigned char out[RC2_BLOCK])
{
    RC2_ecb_encrypt(in, out, schedule.get(), RC2_ENCRYPT);
}

std::vector<unsigned char> cbc_buffer(Rc2Schedule& schedule, unsigned char iv[8], const std::vector<unsigned char>& in)
{
    std::vector<unsigned char> out(in.size());
    RC2_cbc_encrypt(in.data(), out.data(), static_cast<long>(in.size()), schedule.get(), iv, RC2_ENCRYPT);
    return out;
}

std::vector<unsigned char> cfb_buffer(Rc2Schedule& schedule, unsigned char iv[8], const std::vector<unsigned char>& in)
{
    std::vector<unsigned char> out(in.size());
    int num = 0;
    RC2_cfb64_encrypt(in.data(), out.data(), static_cast<long>(in.size()), schedule.get(), iv, &num, RC2_DECRYPT);
    return out;
}

std::vector<unsigned char> ofb_buffer(Rc2Schedule& schedule, unsigned char iv[8], const std::vector<unsigned char>& in)
{
    std::vector<unsigned char> out(in.size());
    int num = 0;
    RC2_ofb64_encrypt(in.data(), out.data(), static_cast<long>(in.size()), schedule.get(), iv, &num);
    return out;
}

void raw_block(RC2_KEY* schedule, unsigned long data[2])
{
    RC2_encrypt(data, schedule);
    RC2_decrypt(data, schedule);
}
