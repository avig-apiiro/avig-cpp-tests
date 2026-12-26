// zedwood C++ SHA256 class and sha256() free function. Both names are generic: user code often has its own `sha256()`
// helper or `SHA256` struct, and Crypto++ code with `using namespace CryptoPP;` also writes a bare `SHA256`. A rule
// should require the vendored include ("sha256.h" -> Import `sha256`) and no Crypto++/OpenSSL include, or the
// init()/update()/final() member shape.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_hex_free_function      | sha256(str) (free function from sha256.h)    | CryptoFunction=digest
//   SHA-256 | sha256_incremental            | SHA256 local + init / update / final          | CryptoFunction=digest
//   SHA-256 | sha256_auto_heap              | auto ctx = std::make_unique<SHA256>()         | CryptoFunction=digest
// Expected NOT detected:
//   SHA256::DIGEST_SIZE                   | size constant

#include "sha256.h"

#include <memory>
#include <string>
#include <vector>

std::string sha256_hex_free_function(const std::string &input)
{
    return sha256(input);
}

std::vector<unsigned char> sha256_incremental(const std::vector<std::string> &chunks)
{
    SHA256 ctx;
    ctx.init();
    for (const auto &chunk : chunks) {
        ctx.update(reinterpret_cast<const unsigned char *>(chunk.data()), static_cast<unsigned int>(chunk.size()));
    }
    std::vector<unsigned char> digest(SHA256::DIGEST_SIZE);
    ctx.final(digest.data());
    return digest;
}

std::vector<unsigned char> sha256_auto_heap(const std::string &input)
{
    auto ctx = std::make_unique<SHA256>();
    ctx->init();
    ctx->update(reinterpret_cast<const unsigned char *>(input.data()), static_cast<unsigned int>(input.size()));
    std::vector<unsigned char> digest(SHA256::DIGEST_SIZE);
    ctx->final(digest.data());
    return digest;
}
