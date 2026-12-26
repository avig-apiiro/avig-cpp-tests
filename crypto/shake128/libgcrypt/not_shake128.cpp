// libgcrypt false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | gcrypt_shake256     | GCRY_MD_SHAKE256                      | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | gcrypt_sha3_256     | GCRY_MD_SHA3_256                      | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   gcry_md_get_algo_dlen(GCRY_MD_SHAKE128)  | size query, not a use
//   gcry_md_algo_name(GCRY_MD_SHAKE128)      | name query, not a use
//   gcry_md_map_name("SHAKE-128")            | returns 0 in libgcrypt (rejected spelling)

#include <gcrypt.h>

#include <string>
#include <vector>

std::vector<unsigned char> gcrypt_shake256(const std::string &data)
{
    std::vector<unsigned char> out(64);
    gcry_md_hd_t h = nullptr;
    gcry_md_open(&h, GCRY_MD_SHAKE256, 0);
    gcry_md_write(h, data.data(), data.size());
    gcry_md_extract(h, GCRY_MD_SHAKE256, out.data(), out.size());
    gcry_md_close(h);
    return out;
}

std::vector<unsigned char> gcrypt_sha3_256(const std::string &data)
{
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(GCRY_MD_SHA3_256, out.data(), data.data(), data.size());
    return out;
}

unsigned int shake128_queries()
{
    const char *name = gcry_md_algo_name(GCRY_MD_SHAKE128);
    (void)name;
    return gcry_md_get_algo_dlen(GCRY_MD_SHAKE128);
}

int rejected_spelling()
{
    return gcry_md_map_name("SHAKE-128");
}
