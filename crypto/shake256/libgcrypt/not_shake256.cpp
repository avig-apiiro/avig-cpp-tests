// libgcrypt false-positive traps for SHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | gcrypt_shake128_not_256   | GCRY_MD_SHAKE128 / GCRY_MD_CSHAKE128     | (SHAKE128 label, not SHAKE256)
//   SHA3-256 | gcrypt_sha3_256_not_shake | GCRY_MD_SHA3_256                         | (SHA3-256 label, not SHAKE256)
// Expected NOT detected:
//   gcry_md_get_algo_dlen(GCRY_MD_SHAKE256) (gcrypt_shake256_size) | size query, not a use (returns 64)
//   gcry_md_algo_name(GCRY_MD_SHAKE256) (gcrypt_shake256_name)     | name query, not a use
//   gcry_md_map_name("SHAKE-256") (gcrypt_rejected_spelling)       | libgcrypt returns 0 for the dashed form; not matched

#include <gcrypt.h>

#include <string>
#include <vector>

std::vector<unsigned char> gcrypt_shake128_not_256(const std::string &data)
{
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(GCRY_MD_SHAKE128, out.data(), data.data(), data.size());
    gcry_md_hd_t hd = nullptr;
    gcry_md_open(&hd, GCRY_MD_CSHAKE128, 0);
    gcry_md_close(hd);
    return out;
}

std::vector<unsigned char> gcrypt_sha3_256_not_shake(const std::string &data)
{
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(GCRY_MD_SHA3_256, out.data(), data.data(), data.size());
    return out;
}

unsigned int gcrypt_shake256_size()
{
    return gcry_md_get_algo_dlen(GCRY_MD_SHAKE256);
}

const char *gcrypt_shake256_name()
{
    return gcry_md_algo_name(GCRY_MD_SHAKE256);
}

int gcrypt_rejected_spelling()
{
    return gcry_md_map_name("SHAKE-256");
}
