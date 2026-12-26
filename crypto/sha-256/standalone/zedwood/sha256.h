// zedwood.com "C++ sha256 function" (Olivier Gay's SHA-2 code wrapped in a C++ class; BSD-style license). Global
// namespace class `SHA256` plus free function `std::string sha256(std::string)`. Declarations copied from
// http://www.zedwood.com/article/cpp-sha256-function (2026-12-26); private helpers trimmed.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_sha256.cpp)
// Expected NOT detected:
//   class SHA256 / sha256() declarations | declarations, not uses

#ifndef SHA256_H
#define SHA256_H

#include <string>

class SHA256
{
protected:
    typedef unsigned char uint8;
    typedef unsigned int uint32;
    typedef unsigned long long uint64;

    const static uint32 sha256_k[];
    static const unsigned int SHA224_256_BLOCK_SIZE = (512 / 8);

public:
    void init();
    void update(const unsigned char *message, unsigned int len);
    void final(unsigned char *digest);
    static const unsigned int DIGEST_SIZE = (256 / 8);

protected:
    void transform(const unsigned char *message, unsigned int block_nb);
    unsigned int m_tot_len;
    unsigned int m_len;
    unsigned char m_block[2 * SHA224_256_BLOCK_SIZE];
    uint32 m_h[8];
};

std::string sha256(std::string input);

#endif
