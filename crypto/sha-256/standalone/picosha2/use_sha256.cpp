// PicoSHA2 uses. The algorithm is named by the namespace + function/class names: picosha2::hash256,
// picosha2::hash256_hex_string, picosha2::hash256_one_by_one. Include is "picosha2.h" (Import `picosha2`), sometimes
// under a vendor directory (`third_party/picosha2`). `using namespace picosha2;` makes the bare names hash256 /
// hash256_hex_string appear; those are specific enough together with the include.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_hex_string             | picosha2::hash256_hex_string(str)             | CryptoFunction=digest
//   SHA-256 | sha256_bytes                  | picosha2::hash256(src, dst)                   | CryptoFunction=digest
//   SHA-256 | sha256_iterators              | picosha2::hash256(first, last, out_first, out_last) | CryptoFunction=digest
//   SHA-256 | sha256_file                   | picosha2::hash256(istreambuf_iterator first, last, out_first, out_last) | CryptoFunction=digest
//   SHA-256 | sha256_incremental            | picosha2::hash256_one_by_one                  | CryptoFunction=digest
//   SHA-256 | sha256_using_namespace        | hash256_hex_string (after using namespace picosha2) | CryptoFunction=digest
// Expected NOT detected:
//   picosha2::bytes_to_hex_string / get_hash_hex_string | hex encoding of an existing hash
//   picosha2::k_digest_size                           | size constant

#include "picosha2.h"

#include <fstream>
#include <iterator>
#include <string>
#include <vector>

std::string sha256_hex_string(const std::string &input)
{
    return picosha2::hash256_hex_string(input);
}

std::vector<unsigned char> sha256_bytes(const std::vector<unsigned char> &input)
{
    std::vector<unsigned char> hash(picosha2::k_digest_size);
    picosha2::hash256(input, hash);
    return hash;
}

void sha256_iterators(const std::string &input, unsigned char (&out)[32])
{
    picosha2::hash256(input.begin(), input.end(), out, out + 32);
}

std::string sha256_file(const std::string &path)
{
    std::ifstream file(path, std::ios::binary);
    std::vector<unsigned char> hash(picosha2::k_digest_size);
    picosha2::hash256(std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>(), hash.begin(), hash.end());
    return picosha2::bytes_to_hex_string(hash.begin(), hash.end());
}

std::string sha256_incremental(const std::vector<std::string> &chunks)
{
    picosha2::hash256_one_by_one hasher;
    for (const auto &chunk : chunks) {
        hasher.process(chunk.begin(), chunk.end());
    }
    hasher.finish();
    return picosha2::get_hash_hex_string(hasher);
}

using namespace picosha2;

std::string sha256_using_namespace(const std::string &input)
{
    return hash256_hex_string(input);
}
