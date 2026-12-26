// False-positive traps for libgcrypt SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   GCRY_MD_SHA512 / GCRY_MAC_HMAC_SHA512                 | plain SHA-512
//   GCRY_MD_SHA512_224 / GCRY_MAC_HMAC_SHA512_224         | SHA-512/224
//   GCRY_MD_SHA256 / GCRY_MD_SHA3_256 / GCRY_MD_BLAKE2B_256 / GCRY_MD_STRIBOG256 | other 256-bit digests
//   gcry_md_map_name("SHA512-256")                        | rejected by libgcrypt (returns 0): no algorithm is used
//   gcry_md_get_algo_dlen(GCRY_MD_SHA512_256)             | size query, no hashing
//   gcry_md_algo_name(algo) compared with "SHA512_256"    | inspection

#include <gcrypt.h>

#include <cstring>
#include <string>
#include <vector>

std::vector<unsigned char> sha512_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(64);
    gcry_md_hash_buffer(GCRY_MD_SHA512, out.data(), data.data(), data.size());
    return out;
}

std::vector<unsigned char> sha512_224_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(28);
    gcry_md_hash_buffer(GCRY_MD_SHA512_224, out.data(), data.data(), data.size());
    return out;
}

gcry_error_t hmac_sha512_224(gcry_mac_hd_t *hd)
{
    return gcry_mac_open(hd, GCRY_MAC_HMAC_SHA512_224, 0, nullptr);
}

std::vector<unsigned char> other_256_bit_digests(const std::string &data, int which)
{
    int algo = which == 0 ? GCRY_MD_SHA256 : which == 1 ? GCRY_MD_SHA3_256 : which == 2 ? GCRY_MD_BLAKE2B_256
                                                                                         : GCRY_MD_STRIBOG256;
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(algo, out.data(), data.data(), data.size());
    return out;
}

int rejected_name()
{
    return gcry_md_map_name("SHA512-256");
}

unsigned int sha512_256_length()
{
    return gcry_md_get_algo_dlen(GCRY_MD_SHA512_256);
}

bool is_sha512_256(int algo)
{
    return std::strcmp(gcry_md_algo_name(algo), "SHA512_256") == 0;
}
