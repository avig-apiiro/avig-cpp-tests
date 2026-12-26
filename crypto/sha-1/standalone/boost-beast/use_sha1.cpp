// Boost.Beast's internal SHA-1 (boost/beast/core/detail/sha1.hpp, derived from vog/sha1), used by Beast's WebSocket
// handshake and reused by application code that already depends on Beast. C-style API in namespace
// boost::beast::detail: struct sha1_context + free functions init / update / finish. The function names are generic
// (init/update/finish), so the signal is the sha1_context type (or the include).
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_digest                   | boost::beast::detail::sha1_context + init/update/finish | CryptoFunction=digest
//   SHA-1 | sha1_using_declaration        | sha1_context via `using boost::beast::detail::sha1_context` | CryptoFunction=digest
// Expected NOT detected:
//   boost::beast::detail::sha1::BLOCK_BYTES / DIGEST_BYTES | constants
//   boost::beast::websocket::stream     | performs the SHA-1 handshake internally; nothing in user code names SHA-1

#define BOOST_BEAST_HEADER_ONLY 1
#include <boost/beast/core/detail/sha1.hpp>

#include <string>

std::string sha1_digest(const std::string &data)
{
    boost::beast::detail::sha1_context ctx;
    boost::beast::detail::init(ctx);
    boost::beast::detail::update(ctx, data.data(), data.size());
    unsigned char digest[boost::beast::detail::sha1::DIGEST_BYTES];
    boost::beast::detail::finish(ctx, digest);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}

using boost::beast::detail::sha1_context;

std::string sha1_using_declaration(const std::string &data)
{
    sha1_context ctx;
    boost::beast::detail::init(ctx);
    boost::beast::detail::update(ctx, data.data(), data.size());
    unsigned char digest[sha1_context::digest_size];
    boost::beast::detail::finish(ctx, digest);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}
