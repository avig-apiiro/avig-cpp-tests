// libgcrypt (SHAKE256 since 1.7.0; checked against local 1.12.2 headers and runtime). SHAKE256 is the enum constant
// GCRY_MD_SHAKE256 (317) in the generic MD API, and the name "SHAKE256" / "shake256" / OID "2.16.840.1.101.3.4.2.12"
// (also "OID.2.16.840.1.101.3.4.2.12") for gcry_md_map_name ("SHAKE-256" and "shake_256" map to 0 - verified).
// gcry_md_extract repeats the algorithm. gcry_md_get_algo_dlen(GCRY_MD_SHAKE256) = 64, but in 1.12.2
// gcry_md_hash_buffer(GCRY_MD_SHAKE256, ...) writes 32 bytes (verified: equals SHAKE256("abc", 32)).
// cSHAKE256 (1.11.0+): GCRY_MD_CSHAKE256 (330) + gcry_md_ctl(h, GCRYCTL_MD_CUSTOMIZE, &custom, sizeof custom);
// gcry_md_map_name("CSHAKE256") = 330. Labeled SHAKE256 (Go precedent: NewCSHAKE256).
// gcry_md_open(.., GCRY_MD_SHAKE256, GCRY_MD_FLAG_HMAC) + gcry_md_setkey succeeds in 1.12.2 - still a SHAKE256 use.
// libgcrypt has no KMAC.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | gcrypt_shake256_handle    | GCRY_MD_SHAKE256 (arg 1 of gcry_md_open, arg 1 of gcry_md_extract) |
//   SHAKE256 | gcrypt_shake256_oneshot   | GCRY_MD_SHAKE256 (arg 0 of gcry_md_hash_buffer)                     |
//   SHAKE256 | gcrypt_shake256_iov       | GCRY_MD_SHAKE256 (arg 0 of gcry_md_hash_buffers_ext, outlen arg 3)  | output 64 bytes
//   SHAKE256 | gcrypt_shake256_by_name   | gcry_md_map_name("SHAKE256")                                       |
//   SHAKE256 | gcrypt_cshake256          | GCRY_MD_CSHAKE256 (arg 1 of gcry_md_open)                          | cSHAKE256
// Expected NOT detected:
//   gcry_md_write / gcry_md_close / GCRYCTL_MD_CUSTOMIZE / struct gcry_cshake_customization | generic plumbing

#include <gcrypt.h>

#include <string>
#include <vector>

std::vector<unsigned char> gcrypt_shake256_handle(const std::string &data, size_t outLen)
{
    gcry_md_hd_t hd = nullptr;
    gcry_md_open(&hd, GCRY_MD_SHAKE256, 0);
    gcry_md_write(hd, data.data(), data.size());
    std::vector<unsigned char> out(outLen);
    gcry_md_extract(hd, GCRY_MD_SHAKE256, out.data(), out.size());
    gcry_md_close(hd);
    return out;
}

std::vector<unsigned char> gcrypt_shake256_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(GCRY_MD_SHAKE256, out.data(), data.data(), data.size());
    return out;
}

std::vector<unsigned char> gcrypt_shake256_iov(const std::string &data)
{
    gcry_buffer_t iov{};
    iov.len = data.size();
    iov.data = const_cast<char *>(data.data());
    std::vector<unsigned char> out(64);
    gcry_md_hash_buffers_ext(GCRY_MD_SHAKE256, 0, out.data(), static_cast<int>(out.size()), &iov, 1);
    return out;
}

int gcrypt_shake256_by_name()
{
    return gcry_md_map_name("SHAKE256");
}

std::vector<unsigned char> gcrypt_cshake256(const std::string &data, const std::string &customization)
{
    gcry_md_hd_t hd = nullptr;
    gcry_md_open(&hd, GCRY_MD_CSHAKE256, 0);
    gcry_cshake_customization custom{};
    custom.s = customization.data();
    custom.s_len = static_cast<unsigned int>(customization.size());
    gcry_md_ctl(hd, GCRYCTL_MD_CUSTOMIZE, &custom, sizeof custom);
    gcry_md_write(hd, data.data(), data.size());
    std::vector<unsigned char> out(64);
    gcry_md_extract(hd, GCRY_MD_CSHAKE256, out.data(), out.size());
    gcry_md_close(hd);
    return out;
}
