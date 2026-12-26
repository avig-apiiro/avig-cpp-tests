// Solar Designer (Openwall) MD5: MD5_CTX + MD5_Init / MD5_Update / MD5_Final, same names as OpenSSL but included as a
// local "md5.h" (no openssl/ prefix). If LIM keys the OpenSSL low-level rule on Import "openssl/md5", this shape is
// missed; a name-only rule (or an extra Import "md5") catches it.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_digest                    | MD5_Init / MD5_Update / MD5_Final             | CryptoFunction=digest
// Expected NOT detected:
//   (nothing else in this file)

#include "md5.h"

#include <string>

std::string md5_digest(const std::string &data)
{
    MD5_CTX ctx;
    MD5_Init(&ctx);
    MD5_Update(&ctx, data.data(), data.size());
    unsigned char digest[16];
    MD5_Final(digest, &ctx);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}
