// Boost.Uuid's internal SHA-1 (boost/uuid/detail/sha1.hpp), widely used as a free header-only SHA-1 although it is in
// a `detail` namespace. Class boost::uuids::detail::sha1 with process_byte / process_block / process_bytes / get_digest.
// digest_type is `unsigned char[20]` since Boost 1.86 and `unsigned int[5]` before (the samples go through the
// digest_type typedef, so they compile against both). Boost.Compute's boost/compute/detail/sha1.hpp wraps this class.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_digest                   | boost::uuids::detail::sha1 (local object)             | CryptoFunction=digest
//   SHA-1 | sha1_alias                    | Sha1 via `using Sha1 = boost::uuids::detail::sha1`    | CryptoFunction=digest
//   SHA-1 | sha1_namespace_alias          | bud::sha1 via `namespace bud = boost::uuids::detail`  | CryptoFunction=digest
//   SHA-1 | websocket_accept_digest       | boost::uuids::detail::sha1 for the RFC 6455 handshake | CryptoFunction=digest
// Expected NOT detected:
//   boost::uuids::name_generator_sha1   | UUID v5 generation (SHA-1 internally) - see ../not_sha1.cpp; parity with Java/Python
//                                       | UUID-v5 helpers, which no LIM language counts

#include <boost/uuid/detail/sha1.hpp>

#include <cstddef>
#include <string>

using Sha1 = boost::uuids::detail::sha1;
namespace bud = boost::uuids::detail;

std::string sha1_digest(const std::string &data)
{
    boost::uuids::detail::sha1 hash;
    hash.process_bytes(data.data(), data.size());
    boost::uuids::detail::sha1::digest_type digest;
    hash.get_digest(digest);
    return std::string(reinterpret_cast<const char *>(&digest[0]), sizeof(digest));
}

void sha1_alias(const std::string &data, Sha1::digest_type &digest)
{
    Sha1 hash;
    for (char c : data) {
        hash.process_byte(static_cast<unsigned char>(c));
    }
    hash.get_digest(digest);
}

std::size_t sha1_namespace_alias(const std::string &data)
{
    bud::sha1 hash;
    hash.process_block(data.data(), data.data() + data.size());
    bud::sha1::digest_type digest;
    hash.get_digest(digest);
    return sizeof(digest);
}

std::string websocket_accept_digest(const std::string &client_key)
{
    const std::string joined = client_key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    boost::uuids::detail::sha1 hash;
    hash.process_bytes(joined.data(), joined.size());
    boost::uuids::detail::sha1::digest_type digest;
    hash.get_digest(digest);
    return std::string(reinterpret_cast<const char *>(&digest[0]), sizeof(digest));
}
