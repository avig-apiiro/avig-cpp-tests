// False-positive traps for Boost.Hash2 SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   boost::hash2::sha2_512 / hmac_sha2_512           | plain SHA-512
//   boost::hash2::sha2_512_224 / hmac_sha2_512_224   | SHA-512/224
//   boost::hash2::sha2_256 / sha3_256 / blake2b_512  | other hashes ("256" / "512" substrings)
//   boost::hash2::sha2_512_256::block_size / digest<32> size | constants

#include <boost/hash2/blake2.hpp>
#include <boost/hash2/hmac.hpp>
#include <boost/hash2/sha2.hpp>
#include <boost/hash2/sha3.hpp>

#include <cstddef>
#include <string>

std::string sha512_plain(const std::string &data)
{
    boost::hash2::sha2_512 hash;
    hash.update(data.data(), data.size());
    return boost::hash2::to_string(hash.result());
}

std::string hmac_sha512(const std::string &key, const std::string &msg)
{
    boost::hash2::hmac_sha2_512 mac(key.data(), key.size());
    mac.update(msg.data(), msg.size());
    return boost::hash2::to_string(mac.result());
}

std::string sha512_224(const std::string &data)
{
    boost::hash2::sha2_512_224 hash;
    hash.update(data.data(), data.size());
    return boost::hash2::to_string(hash.result());
}

std::string other_hashes(const std::string &data)
{
    boost::hash2::sha2_256 sha256;
    boost::hash2::sha3_256 sha3;
    boost::hash2::blake2b_512 blake;
    sha256.update(data.data(), data.size());
    sha3.update(data.data(), data.size());
    blake.update(data.data(), data.size());
    return boost::hash2::to_string(sha256.result()) + boost::hash2::to_string(sha3.result()) +
           boost::hash2::to_string(blake.result());
}

constexpr std::size_t kBlockSize = boost::hash2::sha2_512_256::block_size;
