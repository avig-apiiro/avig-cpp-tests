// Nettle names RC2 "arctwo" (header nettle/arctwo.h); every function is a macro for nettle_<name>.
// Expected EncryptionAlgorithm usages:
//   RC2 | variable_key            | arctwo_set_key (nettle_arctwo_set_key)                    | KeyLength=8*length (16 bytes here = 128)
//   RC2 | effective_bits          | arctwo_set_key_ekb (4th arg = effective bits 40)          | KeyLength=40 (effective bits)
//   RC2 | fixed_size_keys         | arctwo40_set_key / arctwo64_set_key / arctwo128_set_key   | KeyLength=40 / 64 / 128
//   RC2 | gutmann_keys            | arctwo_set_key_gutmann / arctwo128_set_key_gutmann        | KeyLength=1024 effective (Gutmann variant)
//   RC2 | encrypt_cbc             | arctwo_encrypt (function pointer passed to cbc_encrypt)  | Mode=CBC
//   RC2 | ecb_blocks              | arctwo_encrypt / arctwo_decrypt                           | Mode=ECB
//   RC2 | meta_ciphers            | nettle_arctwo40 / nettle_arctwo64 / nettle_arctwo128 / nettle_arctwo_gutmann128 | KeyLength=40 / 64 / 128 / 128
//   RC2 | ecb_blocks              | struct arctwo_ctx (type; stretch)                         | -
// Expected NOT detected:
//   arcfour_set_key / arcfour_crypt / struct arcfour_ctx | RC4 (Nettle "arcfour"); differs from "arctwo" by 3 letters
//   nettle_arcfour128                                     | RC4 meta cipher

#include <nettle/arcfour.h>
#include <nettle/arctwo.h>
#include <nettle/cbc.h>
#include <nettle/nettle-meta.h>

#include <cstdint>
#include <vector>

void variable_key(arctwo_ctx* ctx, const uint8_t key[16])
{
    arctwo_set_key(ctx, 16, key);
}

void effective_bits(arctwo_ctx* ctx, const uint8_t key[16])
{
    arctwo_set_key_ekb(ctx, 16, key, 40);
}

void fixed_size_keys(arctwo_ctx* ctx, const uint8_t* key)
{
    arctwo40_set_key(ctx, key);
    arctwo64_set_key(ctx, key);
    arctwo128_set_key(ctx, key);
}

void gutmann_keys(arctwo_ctx* ctx, const uint8_t key[16])
{
    arctwo_set_key_gutmann(ctx, 16, key);
    arctwo128_set_key_gutmann(ctx, key);
}

std::vector<uint8_t> encrypt_cbc(const uint8_t key[16], uint8_t iv[ARCTWO_BLOCK_SIZE], const std::vector<uint8_t>& plain)
{
    arctwo_ctx ctx;
    arctwo128_set_key(&ctx, key);
    std::vector<uint8_t> out(plain.size());
    cbc_encrypt(&ctx, reinterpret_cast<nettle_cipher_func*>(arctwo_encrypt), ARCTWO_BLOCK_SIZE, iv, plain.size(),
                out.data(), plain.data());
    return out;
}

void ecb_blocks(const uint8_t key[16], uint8_t* data, size_t len)
{
    struct arctwo_ctx ctx;
    arctwo_set_key(&ctx, 16, key);
    arctwo_encrypt(&ctx, len, data, data);
    arctwo_decrypt(&ctx, len, data, data);
}

const nettle_cipher* meta_ciphers(int which)
{
    if (which == 0) {
        return &nettle_arctwo40;
    }
    if (which == 1) {
        return &nettle_arctwo64;
    }
    if (which == 2) {
        return &nettle_arctwo128;
    }
    return &nettle_arctwo_gutmann128;
}

void not_rc2_arcfour(const uint8_t key[16], uint8_t* data, size_t len)
{
    arcfour_ctx rc4;
    arcfour_set_key(&rc4, 16, key);
    arcfour_crypt(&rc4, len, data, data);
    const nettle_cipher* meta = &nettle_arcfour128;
    (void)meta;
}
