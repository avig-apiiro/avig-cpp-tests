// Bitcoin Core-style SHA-256 uses (crypto/sha256.h, crypto/hmac_sha256.h, crypto/hkdf_sha256_32.h). The class names
// carry the algorithm: CSHA256, CHMAC_SHA256, CHKDF_HMAC_SHA256_L32. Includes are <crypto/sha256.h> (Import
// `crypto/sha256`), <crypto/hmac_sha256.h>, <crypto/hkdf_sha256_32.h>. The fluent chain CSHA256().Write(..).Finalize(..)
// is the dominant shape.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_fluent                 | CSHA256() temporary + Write/Finalize          | CryptoFunction=digest
//   SHA-256 | sha256_double                 | CSHA256 local, Reset() reused                 | CryptoFunction=digest
//   SHA-256 | TxHasher (member)             | CSHA256 member m_hasher                       | CryptoFunction=digest
//   SHA-256 | sha256d_batch                 | SHA256D64(out, in, blocks)                    | CryptoFunction=digest
//   SHA-256 | hmac_sha256                   | CHMAC_SHA256(key, keylen)                     | CryptoFunction=mac
//   SHA-256 | hkdf_sha256_l32               | CHKDF_HMAC_SHA256_L32(ikm, len, salt)         | CryptoFunction unset (KDF)
// Expected NOT detected:
//   CSHA256::OUTPUT_SIZE                  | size constant
//   Write / Finalize / Reset              | generic method names

#include "crypto/hkdf_sha256_32.h"
#include "crypto/hmac_sha256.h"
#include "crypto/sha256.h"

#include <array>
#include <string>
#include <vector>

using Hash32 = std::array<unsigned char, CSHA256::OUTPUT_SIZE>;

Hash32 sha256_fluent(const std::vector<unsigned char> &data)
{
    Hash32 out{};
    CSHA256().Write(data.data(), data.size()).Finalize(out.data());
    return out;
}

Hash32 sha256_double(const std::vector<unsigned char> &data)
{
    Hash32 first{};
    Hash32 second{};
    CSHA256 sha;
    sha.Write(data.data(), data.size()).Finalize(first.data());
    sha.Reset().Write(first.data(), first.size()).Finalize(second.data());
    return second;
}

class TxHasher
{
public:
    void add(const std::vector<unsigned char> &bytes) { m_hasher.Write(bytes.data(), bytes.size()); }
    Hash32 finish()
    {
        Hash32 out{};
        m_hasher.Finalize(out.data());
        return out;
    }

private:
    CSHA256 m_hasher;
};

void sha256d_batch(unsigned char *out, const unsigned char *in, size_t blocks)
{
    SHA256D64(out, in, blocks);
}

Hash32 hmac_sha256(const std::vector<unsigned char> &key, const std::vector<unsigned char> &msg)
{
    Hash32 out{};
    CHMAC_SHA256(key.data(), key.size()).Write(msg.data(), msg.size()).Finalize(out.data());
    return out;
}

Hash32 hkdf_sha256_l32(const std::vector<unsigned char> &ikm, const std::string &salt, const std::string &info)
{
    Hash32 out{};
    CHKDF_HMAC_SHA256_L32 hkdf(ikm.data(), ikm.size(), salt);
    hkdf.Expand32(info, out.data());
    return out;
}
