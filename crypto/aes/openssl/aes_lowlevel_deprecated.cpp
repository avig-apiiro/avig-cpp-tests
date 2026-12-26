// OpenSSL low-level AES API (<openssl/aes.h>), deprecated since 3.0 (OSSL_DEPRECATEDIN_3_0) but still shipped in 3.x and 4.x.
// The functions name AES; key length is the runtime `bits` argument of AES_set_{en,de}crypt_key (128/192/256).
// Expected EncryptionAlgorithm usages:
//   AES | LegacyAes::LegacyAes    | AES_set_encrypt_key | KeyLength=256 (literal bits argument)
//   AES | LegacyAes::LegacyAes    | AES_set_decrypt_key | KeyLength=256
//   AES | LegacyAes::block        | AES_encrypt         | Mode=ECB (single block)
//   AES | LegacyAes::unblock      | AES_decrypt         | Mode=ECB (single block)
//   AES | legacy_ecb              | AES_ecb_encrypt     | Mode=ECB
//   AES | legacy_cbc              | AES_set_encrypt_key | KeyLength=128
//   AES | legacy_cbc              | AES_cbc_encrypt     | Mode=CBC Padding=None
//   AES | legacy_cfb              | AES_cfb128_encrypt  | Mode=CFB
//   AES | legacy_cfb              | AES_cfb8_encrypt    | Mode=CFB8
//   AES | legacy_cfb              | AES_cfb1_encrypt    | Mode=CFB1
//   AES | legacy_ofb              | AES_ofb128_encrypt  | Mode=OFB
//   AES | legacy_ige              | AES_ige_encrypt     | Mode=IGE
//   AES | legacy_ctr              | AES_encrypt         | Mode=CTR (passed as block128_f to CRYPTO_ctr128_encrypt; function reference, no call)
//   AES | legacy_wrap             | AES_set_encrypt_key | KeyLength=128
//   AES | legacy_wrap             | AES_wrap_key        | Mode=KW
//   AES | legacy_wrap             | AES_set_decrypt_key | KeyLength=128
//   AES | legacy_wrap             | AES_unwrap_key      | Mode=KW
//   AES | legacy_cbc (2nd key)    | AES_set_encrypt_key | KeyLength not literal (bits = key.size() * 8) - detect AES, no KeyLength
// Expected NOT detected:
//   AES_KEY | type name alone; declares storage, the AES_* call next to it is the signal (acceptable if matched, but not required)
//   AES_BLOCK_SIZE | size constant
//   CRYPTO_ctr128_encrypt | generic counter-mode helper (<openssl/modes.h>), AES only via the block128_f argument

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/aes.h>
#include <openssl/modes.h>

#include <array>
#include <cstring>
#include <span>
#include <vector>

class LegacyAes {
public:
    explicit LegacyAes(const unsigned char key[32])
    {
        AES_set_encrypt_key(key, 256, &enc_);
        AES_set_decrypt_key(key, 256, &dec_);
    }

    void block(const unsigned char in[AES_BLOCK_SIZE], unsigned char out[AES_BLOCK_SIZE]) const
    {
        AES_encrypt(in, out, &enc_);
    }

    void unblock(const unsigned char in[AES_BLOCK_SIZE], unsigned char out[AES_BLOCK_SIZE]) const
    {
        AES_decrypt(in, out, &dec_);
    }

private:
    AES_KEY enc_{};
    AES_KEY dec_{};
};

void legacy_ecb(const AES_KEY& key, const unsigned char in[16], unsigned char out[16])
{
    AES_ecb_encrypt(in, out, &key, AES_ENCRYPT);
}

std::vector<unsigned char> legacy_cbc(std::span<const unsigned char> key, std::array<unsigned char, 16> iv,
                                      std::span<const unsigned char> padded)
{
    AES_KEY k;
    AES_set_encrypt_key(key.data(), 128, &k);
    std::vector<unsigned char> out(padded.size());
    AES_cbc_encrypt(padded.data(), out.data(), padded.size(), &k, iv.data(), AES_ENCRYPT);
    AES_KEY k2;
    AES_set_encrypt_key(key.data(), static_cast<int>(key.size() * 8), &k2);
    return out;
}

void legacy_cfb(const AES_KEY& key, unsigned char iv[16], std::span<const unsigned char> in, std::span<unsigned char> out)
{
    int num = 0;
    AES_cfb128_encrypt(in.data(), out.data(), in.size(), &key, iv, &num, AES_ENCRYPT);
    AES_cfb8_encrypt(in.data(), out.data(), in.size(), &key, iv, &num, AES_ENCRYPT);
    AES_cfb1_encrypt(in.data(), out.data(), in.size() * 8, &key, iv, &num, AES_ENCRYPT);
}

void legacy_ofb(const AES_KEY& key, unsigned char iv[16], std::span<const unsigned char> in, std::span<unsigned char> out)
{
    int num = 0;
    AES_ofb128_encrypt(in.data(), out.data(), in.size(), &key, iv, &num);
}

void legacy_ige(const AES_KEY& key, unsigned char iv[32], std::span<const unsigned char> in, std::span<unsigned char> out)
{
    AES_ige_encrypt(in.data(), out.data(), in.size(), &key, iv, AES_ENCRYPT);
}

void legacy_ctr(const AES_KEY& key, unsigned char ivec[16], std::span<const unsigned char> in, std::span<unsigned char> out)
{
    unsigned char ecount[16] = {};
    unsigned int num = 0;
    CRYPTO_ctr128_encrypt(in.data(), out.data(), in.size(), &key, ivec, ecount, &num,
                          reinterpret_cast<block128_f>(AES_encrypt));
}

std::vector<unsigned char> legacy_wrap(const unsigned char kek[16], std::span<const unsigned char> cek)
{
    AES_KEY wrapKey;
    AES_set_encrypt_key(kek, 128, &wrapKey);
    std::vector<unsigned char> wrapped(cek.size() + 8);
    AES_wrap_key(&wrapKey, nullptr, wrapped.data(), cek.data(), static_cast<unsigned int>(cek.size()));

    AES_KEY unwrapKey;
    AES_set_decrypt_key(kek, 128, &unwrapKey);
    std::vector<unsigned char> back(cek.size());
    AES_unwrap_key(&unwrapKey, nullptr, back.data(), wrapped.data(), static_cast<unsigned int>(wrapped.size()));
    return wrapped;
}
