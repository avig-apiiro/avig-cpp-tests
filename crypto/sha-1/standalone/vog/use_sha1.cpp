// Uses of the vendored vog/sha1 class (sha1.hpp in this directory). The class name SHA1 is generic (it is also
// CryptoPP::SHA1 and many project types), so match it only together with the "sha1" include (last path segment
// `sha1`, extension .hpp/.h) or through its distinctive members final() / from_file().
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_hex                      | SHA1 checksum; checksum.update(...); checksum.final()  | CryptoFunction=digest
//   SHA-1 | sha1_of_file                  | SHA1::from_file(path)                                  | CryptoFunction=digest
//   SHA-1 | sha1_of_stream                | SHA1 via `auto hasher = std::make_unique<SHA1>()`      | CryptoFunction=digest
// Expected NOT detected:
//   (nothing else in this file)

#include "sha1.hpp"

#include <istream>
#include <memory>
#include <string>

std::string sha1_hex(const std::string &data)
{
    SHA1 checksum;
    checksum.update(data);
    return checksum.final();
}

std::string sha1_of_file(const std::string &path)
{
    return SHA1::from_file(path);
}

std::string sha1_of_stream(std::istream &in)
{
    auto hasher = std::make_unique<SHA1>();
    hasher->update(in);
    return hasher->final();
}
