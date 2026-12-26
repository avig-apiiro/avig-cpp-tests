// L. Peter Deutsch (Aladdin) MD5: md5_state_t + md5_init / md5_append / md5_finish (lower-case, "append" not
// "update"). Note md5_init is ALSO the Brad Conte name (with MD5_CTX) - both are MD5, so a name rule needs no
// disambiguation.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_digest                    | md5_init / md5_append / md5_finish            | CryptoFunction=digest
//   MD5 | PasswordCache::fingerprint    | md5_state_t local + md5_init / md5_append / md5_finish | CryptoFunction=digest
// Expected NOT detected:
//   (nothing else in this file)

#include "md5.h"

#include <string>

std::string md5_digest(const std::string &data)
{
    md5_state_t state;
    md5_init(&state);
    md5_append(&state, reinterpret_cast<const md5_byte_t *>(data.data()), static_cast<int>(data.size()));
    md5_byte_t digest[16];
    md5_finish(&state, digest);
    return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
}

class PasswordCache {
public:
    std::string fingerprint(const std::string &user, const std::string &password) const
    {
        md5_state_t state;
        md5_init(&state);
        md5_append(&state, reinterpret_cast<const md5_byte_t *>(user.data()), static_cast<int>(user.size()));
        md5_append(&state, reinterpret_cast<const md5_byte_t *>(password.data()), static_cast<int>(password.size()));
        md5_byte_t digest[16];
        md5_finish(&state, digest);
        return std::string(reinterpret_cast<char *>(digest), sizeof(digest));
    }
};
