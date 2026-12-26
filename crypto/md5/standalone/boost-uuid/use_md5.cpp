// Boost.Uuid's internal MD5 (boost/uuid/detail/md5.hpp), widely used as a free header-only MD5 although it is in a
// `detail` namespace. Class boost::uuids::detail::md5 with process_byte / process_bytes / get_digest. digest_type is
// `unsigned char[16]` since Boost 1.86 and `unsigned int[4]` before (the samples go through the digest_type
// typedef, so they compile against both). Internally it is the Openwall MD5 (private MD5_Init/MD5_Update/MD5_Final members).
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_digest                    | boost::uuids::detail::md5 (local object)              | CryptoFunction=digest
//   MD5 | md5_alias                     | Md5 via `using Md5 = boost::uuids::detail::md5`       | CryptoFunction=digest
//   MD5 | md5_namespace_alias           | bud::md5 via `namespace bud = boost::uuids::detail`   | CryptoFunction=digest
// Expected NOT detected:
//   boost::uuids::name_generator_md5    | UUID v3 generation (MD5 internally) - see not_md5.cpp; parity with Java/Python
//                                       | UUID-v3 helpers, which no LIM language counts

#include <boost/uuid/detail/md5.hpp>

#include <string>

using Md5 = boost::uuids::detail::md5;
namespace bud = boost::uuids::detail;

std::string md5_digest(const std::string &data)
{
    boost::uuids::detail::md5 hash;
    hash.process_bytes(data.data(), data.size());
    boost::uuids::detail::md5::digest_type digest;
    hash.get_digest(digest);
    return std::string(reinterpret_cast<const char *>(&digest[0]), sizeof(digest));
}

void md5_alias(const std::string &data, Md5::digest_type &digest)
{
    Md5 hash;
    for (char c : data) {
        hash.process_byte(static_cast<unsigned char>(c));
    }
    hash.get_digest(digest);
}

void md5_namespace_alias(const void *buffer, std::size_t size, bud::md5::digest_type &digest)
{
    bud::md5 hash;
    hash.process_bytes(buffer, size);
    hash.get_digest(digest);
}
