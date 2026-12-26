// False-positive traps for Crypto++ MD5 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label MD5)
// Expected NOT detected:
//   CryptoPP::Weak::MD4 / CryptoPP::Weak::MD2      | MD4 / MD2: same Weak namespace, adjacent headers md4.h / md2.h
//   CryptoPP::HMAC<CryptoPP::SHA1>                 | HMAC with SHA-1
//   CryptoPP::SHA256                               | other hash
//   legacy::MD5                                    | a user type named MD5 outside namespace CryptoPP
//   Weak::MD5::StaticAlgorithmName                 | not present here; a name query would not be a use

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/hmac.h>
#include <cryptopp/md2.h>
#include <cryptopp/md4.h>
#include <cryptopp/sha.h>

#include <string>

namespace legacy {
struct MD5 {
    std::string hex;
};
} // namespace legacy

unsigned int md4_size()
{
    CryptoPP::Weak::MD4 hash;
    return hash.DigestSize();
}

unsigned int md2_size()
{
    CryptoPP::Weak::MD2 hash;
    return hash.DigestSize();
}

unsigned int hmac_sha1_size(const std::string &key)
{
    CryptoPP::HMAC<CryptoPP::SHA1> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    return mac.DigestSize();
}

unsigned int sha256_size()
{
    CryptoPP::SHA256 hash;
    return hash.DigestSize();
}

std::string stored_checksum(const legacy::MD5 &record)
{
    return record.hex;
}
