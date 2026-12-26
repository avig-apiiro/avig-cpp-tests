// Bitcoin Core src/crypto/hmac_sha256.h (MIT), declarations only.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_sha256.cpp)
// Expected NOT detected:
//   CHMAC_SHA256 declarations | declarations, not uses

#ifndef BITCOIN_CRYPTO_HMAC_SHA256_H
#define BITCOIN_CRYPTO_HMAC_SHA256_H

#include "sha256.h"

#include <cstddef>

/** A hasher class for HMAC-SHA-256. */
class CHMAC_SHA256
{
private:
    CSHA256 outer;
    CSHA256 inner;

public:
    static constexpr size_t OUTPUT_SIZE{32};

    CHMAC_SHA256(const unsigned char* key, size_t keylen);
    CHMAC_SHA256& Write(const unsigned char* data, size_t len)
    {
        inner.Write(data, len);
        return *this;
    }
    void Finalize(unsigned char hash[OUTPUT_SIZE]);
};

#endif // BITCOIN_CRYPTO_HMAC_SHA256_H
