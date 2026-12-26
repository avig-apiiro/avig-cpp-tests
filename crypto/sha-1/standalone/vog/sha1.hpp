// Vendored vog/sha1 (Volker Grabsch's C++ translation of Steve Reid's code; public domain), the most copied
// header-only C++ SHA-1: a global-namespace `class SHA1` with update()/final()/from_file(). Boost.Beast's
// detail::sha1 is derived from it. Declarations copied from https://github.com/vog/sha1/blob/master/sha1.hpp
// (the upstream header is header-only; bodies omitted here).
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_sha1.cpp)
// Expected NOT detected:
//   class SHA1 declaration              | declaration, not a use

#ifndef VENDORED_VOG_SHA1_HPP
#define VENDORED_VOG_SHA1_HPP

#include <cstdint>
#include <iostream>
#include <string>

class SHA1
{
public:
    SHA1();
    void update(const std::string &s);
    void update(std::istream &is);
    std::string final();
    static std::string from_file(const std::string &filename);

private:
    uint32_t digest[5];
    std::string buffer;
    uint64_t transforms;
};

#endif
