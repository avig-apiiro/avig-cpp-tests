// Brad Conte crypto-algorithms MD5: MD5_CTX + md5_init / md5_update / md5_final (all lower-case functions).
// MD5_BLOCK_SIZE is (confusingly) the 16-byte digest size.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_digest                    | md5_init / md5_update / md5_final             | CryptoFunction=digest
// Expected NOT detected:
//   MD5_BLOCK_SIZE                      | constant

#include "md5.h"

#include <string>

std::string md5_digest(const std::string &data)
{
    MD5_CTX ctx;
    md5_init(&ctx);
    md5_update(&ctx, reinterpret_cast<const BYTE *>(data.data()), data.size());
    BYTE digest[MD5_BLOCK_SIZE];
    md5_final(&ctx, digest);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}
