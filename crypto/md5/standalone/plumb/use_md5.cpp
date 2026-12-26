// Colin Plumb public-domain MD5: same function names as RFC 1321 (MD5Init/MD5Update/MD5Final) but the context is
// `struct MD5Context` (MD5_CTX is a typedef). A rule keyed on the function names covers both.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_struct_context            | struct MD5Context + MD5Init / MD5Update / MD5Final | CryptoFunction=digest
//   MD5 | md5_typedef_context           | MD5_CTX + MD5Init / MD5Update / MD5Final           | CryptoFunction=digest
//   MD5 | md5_raw_block                 | MD5Transform                                       | CryptoFunction=digest
// Expected NOT detected:
//   (nothing else in this file)

#include "md5.h"

#include <string>

std::string md5_struct_context(const std::string &data)
{
    struct MD5Context ctx;
    MD5Init(&ctx);
    MD5Update(&ctx, reinterpret_cast<unsigned char const *>(data.data()), static_cast<unsigned>(data.size()));
    unsigned char digest[16];
    MD5Final(digest, &ctx);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}

std::string md5_typedef_context(const std::string &data)
{
    MD5_CTX ctx;
    MD5Init(&ctx);
    MD5Update(&ctx, reinterpret_cast<unsigned char const *>(data.data()), static_cast<unsigned>(data.size()));
    unsigned char digest[16];
    MD5Final(digest, &ctx);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}

void md5_raw_block(uint32 state[4], uint32 const block[16])
{
    MD5Transform(state, block);
}
