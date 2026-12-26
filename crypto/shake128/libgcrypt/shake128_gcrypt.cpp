// libgcrypt (SHAKE128 since 1.7.0; checked against local 1.12.2 headers and runtime). SHAKE128 is the enum constant
// GCRY_MD_SHAKE128 (316) in the generic MD API, and the name "SHAKE128" / "shake128" / OID "2.16.840.1.101.3.4.2.11"
// for gcry_md_map_name ("SHAKE-128" and "shake_128" map to 0 - verified). gcry_md_extract repeats the algorithm.
// cSHAKE128 (1.11.0+): GCRY_MD_CSHAKE128 (329) + gcry_md_ctl(h, GCRYCTL_MD_CUSTOMIZE, &custom, sizeof custom);
// labeled SHAKE128 (Go precedent). In 1.12.2 gcry_md_hash_buffer(GCRY_MD_SHAKE128, ...) writes 32 bytes (verified).
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | gcrypt_shake128_handle    | GCRY_MD_SHAKE128 (arg 1 of gcry_md_open, arg 1 of gcry_md_extract) |
//   SHAKE128 | gcrypt_shake128_oneshot   | GCRY_MD_SHAKE128 (arg 0 of gcry_md_hash_buffer)                     |
//   SHAKE128 | gcrypt_shake128_iov       | GCRY_MD_SHAKE128 (arg 0 of gcry_md_hash_buffers_ext, outlen arg 3)  |
//   SHAKE128 | gcrypt_shake128_by_name   | gcry_md_map_name("SHAKE128")                                       |
//   SHAKE128 | gcrypt_cshake128          | GCRY_MD_CSHAKE128 (arg 1 of gcry_md_open)                          | cSHAKE128
// Expected NOT detected:
//   gcry_md_write / gcry_md_close / GCRYCTL_MD_CUSTOMIZE / struct gcry_cshake_customization | generic plumbing

#include <gcrypt.h>

#include <string>
#include <vector>

std::vector<unsigned char> gcrypt_shake128_handle(const std::string &data, size_t outLen)
{
    gcry_md_hd_t h = nullptr;
    gcry_md_open(&h, GCRY_MD_SHAKE128, 0);
    gcry_md_write(h, data.data(), data.size());
    std::vector<unsigned char> out(outLen);
    gcry_md_extract(h, GCRY_MD_SHAKE128, out.data(), out.size());
    gcry_md_close(h);
    return out;
}

std::vector<unsigned char> gcrypt_shake128_oneshot(const std::string &data)
{
    std::vector<unsigned char> out(32);
    gcry_md_hash_buffer(GCRY_MD_SHAKE128, out.data(), data.data(), data.size());
    return out;
}

std::vector<unsigned char> gcrypt_shake128_iov(const std::string &data, size_t outLen)
{
    gcry_buffer_t iov = {0, 0, data.size(), const_cast<char *>(data.data())};
    std::vector<unsigned char> out(outLen);
    gcry_md_hash_buffers_ext(GCRY_MD_SHAKE128, 0, out.data(), static_cast<int>(out.size()), &iov, 1);
    return out;
}

int gcrypt_shake128_by_name()
{
    return gcry_md_map_name("SHAKE128");
}

std::vector<unsigned char> gcrypt_cshake128(const std::string &data, const std::string &customization)
{
    gcry_md_hd_t h = nullptr;
    gcry_md_open(&h, GCRY_MD_CSHAKE128, 0);
    struct gcry_cshake_customization custom = {nullptr, 0, customization.data(),
                                               static_cast<unsigned int>(customization.size())};
    gcry_md_ctl(h, GCRYCTL_MD_CUSTOMIZE, &custom, sizeof custom);
    gcry_md_write(h, data.data(), data.size());
    std::vector<unsigned char> out(32);
    gcry_md_extract(h, GCRY_MD_CSHAKE128, out.data(), out.size());
    gcry_md_close(h);
    return out;
}
