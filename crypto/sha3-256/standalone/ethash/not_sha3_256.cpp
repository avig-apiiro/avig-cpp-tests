// chfast/ethash (Apache-2.0; used by Ethereum C++ clients - evmone, aleth, silkworm, ethminer). Every "keccak256" here is
// Ethereum Keccak-256 with the pre-FIPS padding 0x01 - NOT SHA3-256, even where Ethereum code calls it "sha3"
// (the EVM opcode SHA3 / KECCAK256, web3 `sha3`). No LIM label.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   ethash::keccak256 / ethash_keccak256 / ethash_keccak256_32 / ethash::keccak256_32 | Keccak-256
//   ethash::keccak512 / ethash_keccak512                                            | Keccak-512
//   user function named sha3(...) wrapping keccak256 (Ethereum naming)               | Keccak-256

#include <ethash/keccak.hpp>

#include <cstdint>
#include <string>

ethash::hash256 transaction_hash(const std::string &rlp)
{
    return ethash::keccak256(reinterpret_cast<const uint8_t *>(rlp.data()), rlp.size());
}

ethash_hash256 c_api_keccak(const uint8_t *data, size_t size)
{
    return ethash_keccak256(data, size);
}

ethash::hash256 rehash(const ethash::hash256 &h)
{
    return ethash::keccak256(h);
}

ethash::hash512 keccak512(const uint8_t *data, size_t size)
{
    return ethash::keccak512(data, size);
}

// Ethereum code often calls Keccak-256 "sha3".
ethash::hash256 sha3(const std::string &data)
{
    return ethash::keccak256(reinterpret_cast<const uint8_t *>(data.data()), data.size());
}
