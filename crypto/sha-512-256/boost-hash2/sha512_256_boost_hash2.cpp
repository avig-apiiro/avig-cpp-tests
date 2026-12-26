// Boost.Hash2 (Boost 1.88+, header-only; checked against boostorg/hash2 develop aabb570) SHA-512/256.
// boost/hash2/sha2.hpp declares class boost::hash2::sha2_512_256 (result_type = digest<32>; ctors (), (uint64_t seed),
// (unsigned char const*, size_t) / (void const*, size_t) = keyed seeding) and
// `using hmac_sha2_512_256 = hmac<sha2_512_256>;`. Named by the type only - as a local, a member, a template argument
// (hmac<sha2_512_256>, user templates such as a hash_append-driven hasher), or a `using` alias.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_bytes           | boost::hash2::sha2_512_256 (local object)            | CryptoFunction=digest
//   SHA-512/256 | sha512_256_hash_append     | boost::hash2::sha2_512_256 (with hash_append)        | CryptoFunction=digest
//   SHA-512/256 | Hasher alias               | using Hasher = boost::hash2::sha2_512_256            | CryptoFunction=digest
//   SHA-512/256 | hmac_sha512_256            | boost::hash2::hmac_sha2_512_256                      | CryptoFunction=mac
//   SHA-512/256 | hmac_template_form         | boost::hash2::hmac<boost::hash2::sha2_512_256>       | CryptoFunction=mac
//   SHA-512/256 | content_id<boost::hash2::sha2_512_256> | template argument of a user hashing template | CryptoFunction=digest
// Expected NOT detected:
//   boost::hash2::to_string / boost::hash2::digest<32>  | generic result handling

#include <boost/hash2/hash_append.hpp>
#include <boost/hash2/hmac.hpp>
#include <boost/hash2/sha2.hpp>

#include <string>
#include <vector>

using Hasher = boost::hash2::sha2_512_256;

std::string sha512_256_bytes(const std::string &data)
{
    boost::hash2::sha2_512_256 hash;
    hash.update(data.data(), data.size());
    return boost::hash2::to_string(hash.result());
}

std::string sha512_256_hash_append(const std::vector<int> &values)
{
    boost::hash2::sha2_512_256 hash;
    boost::hash2::hash_append(hash, {}, values);
    return boost::hash2::to_string(hash.result());
}

std::string sha512_256_alias(const std::string &data)
{
    Hasher hash;
    hash.update(data.data(), data.size());
    return boost::hash2::to_string(hash.result());
}

std::string hmac_sha512_256(const std::string &key, const std::string &msg)
{
    boost::hash2::hmac_sha2_512_256 mac(key.data(), key.size());
    mac.update(msg.data(), msg.size());
    return boost::hash2::to_string(mac.result());
}

std::string hmac_template_form(const std::string &key, const std::string &msg)
{
    boost::hash2::hmac<boost::hash2::sha2_512_256> mac(key.data(), key.size());
    mac.update(msg.data(), msg.size());
    return boost::hash2::to_string(mac.result());
}

template <class Hash> std::string content_id(const std::string &data)
{
    Hash hash;
    hash.update(data.data(), data.size());
    return boost::hash2::to_string(hash.result());
}

std::string content_id_sha512_256(const std::string &data)
{
    return content_id<boost::hash2::sha2_512_256>(data);
}
