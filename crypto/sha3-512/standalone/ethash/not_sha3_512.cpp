// chfast/ethash (Apache-2.0; used by Ethereum C++ clients and miners - evmone, aleth, silkworm, ethminer). ethash is
// the main C++ user of Keccak-512: the Ethash cache and DAG item generation call keccak512 (the epoch seed uses
// keccak256). Every "keccak512" here is Keccak-512 with the pre-FIPS padding 0x01 - NOT SHA3-512, even where older
// Ethereum code calls it "sha3_512". No LIM label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   ethash::keccak512 / ethash_keccak512 / ethash_keccak512_64 / ethash::keccak512_64 | Keccak-512
//   ethash::keccak256 / ethash_keccak256                                            | Keccak-256
//   user function named sha3_512(...) wrapping keccak512 (old Ethereum naming)       | Keccak-512

#include <ethash/keccak.hpp>

#include <cstdint>
#include <string>

ethash::hash512 cache_item(const std::string &seed)
{
    return ethash::keccak512(reinterpret_cast<const uint8_t *>(seed.data()), seed.size());
}

ethash_hash512 c_api_keccak512(const uint8_t *data, size_t size)
{
    return ethash_keccak512(data, size);
}

ethash::hash512 rehash(const ethash::hash512 &h)
{
    return ethash::keccak512(h);
}

ethash_hash512 rehash_fixed(const ethash::hash512 &h)
{
    return ethash::keccak512_64(h.bytes);
}

ethash::hash256 header_hash(const uint8_t *data, size_t size)
{
    return ethash::keccak256(data, size);
}

// Old Ethereum code calls Keccak-512 "sha3_512".
ethash::hash512 sha3_512(const std::string &data)
{
    return ethash::keccak512(reinterpret_cast<const uint8_t *>(data.data()), data.size());
}
