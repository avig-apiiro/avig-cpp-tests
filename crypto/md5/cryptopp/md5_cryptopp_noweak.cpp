// Crypto++ without CRYPTOPP_ENABLE_NAMESPACE_WEAK: md5.h does `using namespace Weak1;` inside CryptoPP and emits a
// #warning, so MD5 is spelled CryptoPP::MD5 (or plain MD5 after `using namespace CryptoPP;`). Common in older code.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_legacy_spelling           | CryptoPP::MD5                                | CryptoFunction=digest
//   MD5 | md5_using_namespace           | MD5 (after `using namespace CryptoPP`)       | CryptoFunction=digest
//   MD5 | hmac_md5_legacy_spelling      | CryptoPP::HMAC<CryptoPP::MD5>                | CryptoFunction=mac
// Expected NOT detected:
//   (nothing else in this file)

#include <cryptopp/hmac.h>
#include <cryptopp/md5.h>

#include <string>

std::string md5_legacy_spelling(const std::string &data)
{
    CryptoPP::MD5 hash;
    std::string digest(CryptoPP::MD5::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

using namespace CryptoPP;

unsigned int md5_using_namespace()
{
    MD5 hash;
    return hash.DigestSize();
}

unsigned int hmac_md5_legacy_spelling(const std::string &key)
{
    CryptoPP::HMAC<CryptoPP::MD5> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    return mac.DigestSize();
}
