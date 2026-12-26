// Botan FFI (C API, botan/ffi.h). botan_hash_init takes the HashFunction spec ("SHAKE-128(<bits>)" in Botan 3);
// botan_xof_init (FFI 3.11+) takes the XOF spec "SHAKE-128". The name is argument 1 in both.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_ffi_hash | botan_hash_init(&hash, "SHAKE-128(256)", 0) | output 256 bits
//   SHAKE128 | shake128_ffi_xof  | botan_xof_init(&xof, "SHAKE-128", 0)        |
// Expected NOT detected:
//   botan_hash_update / botan_hash_final / botan_xof_update / botan_xof_output | generic plumbing

#include <botan/ffi.h>

#include <vector>

std::vector<uint8_t> shake128_ffi_hash(const std::vector<uint8_t> &data)
{
    botan_hash_t hash = nullptr;
    botan_hash_init(&hash, "SHAKE-128(256)", 0);
    botan_hash_update(hash, data.data(), data.size());
    std::vector<uint8_t> out(32);
    botan_hash_final(hash, out.data());
    botan_hash_destroy(hash);
    return out;
}

std::vector<uint8_t> shake128_ffi_xof(const std::vector<uint8_t> &seed, size_t outLen)
{
    botan_xof_t xof = nullptr;
    botan_xof_init(&xof, "SHAKE-128", 0);
    botan_xof_update(xof, seed.data(), seed.size());
    std::vector<uint8_t> out(outLen);
    botan_xof_output(xof, out.data(), out.size());
    botan_xof_destroy(xof);
    return out;
}
