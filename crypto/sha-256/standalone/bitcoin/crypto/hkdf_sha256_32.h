// Bitcoin Core src/crypto/hkdf_sha256_32.h (MIT), declarations only.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_sha256.cpp)
// Expected NOT detected:
//   CHKDF_HMAC_SHA256_L32 declaration | declaration, not a use

#ifndef BITCOIN_CRYPTO_HKDF_SHA256_32_H
#define BITCOIN_CRYPTO_HKDF_SHA256_32_H

#include <cstddef>
#include <string>

/** A rfc5869 HKDF implementation with HMAC_SHA256 and fixed key output length of 32 bytes (L=32) */
class CHKDF_HMAC_SHA256_L32
{
private:
    unsigned char m_prk[32];
    static constexpr size_t OUTPUT_SIZE{32};

public:
    CHKDF_HMAC_SHA256_L32(const unsigned char* ikm, size_t ikmlen, const std::string& salt);
    void Expand32(const std::string& info, unsigned char hash[OUTPUT_SIZE]);
};

#endif // BITCOIN_CRYPTO_HKDF_SHA256_32_H
