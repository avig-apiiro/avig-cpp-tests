// Crypto++ 5.6.5 and earlier declared `typedef SHA1 SHA; // for backwards compatibility` in sha.h, so old code
// spells SHA-1 as CryptoPP::SHA (and HMAC<SHA>, RSASS<PKCS1v15, SHA>). The typedef was removed in Crypto++ 6.0
// (verified: present in the CRYPTOPP_5_6_5 tag, absent in CRYPTOPP_6_0_0 / 7.0.0 / 8.9.0). The code is version-guarded
// so this file still builds with 8.x; the detector sees both branches. Here, unlike OpenSSL ("SHA" = SHA-0), a bare
// SHA type inside CryptoPP IS SHA-1.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_legacy_typedef (5.x branch) | CryptoPP::SHA                       | CryptoFunction=digest
//   SHA-1 | hmac_sha1_legacy_typedef (5.x branch) | CryptoPP::HMAC<CryptoPP::SHA>  | CryptoFunction=mac
//   SHA-1 | sha1_legacy_typedef (8.x branch) | CryptoPP::SHA1                      | CryptoFunction=digest
//   SHA-1 | hmac_sha1_legacy_typedef (8.x branch) | CryptoPP::HMAC<CryptoPP::SHA1> | CryptoFunction=mac
// Expected NOT detected:
//   CRYPTOPP_VERSION                   | version macro

#include <cryptopp/config.h>
#include <cryptopp/hmac.h>
#include <cryptopp/sha.h>

#include <string>

#if CRYPTOPP_VERSION < 600
using LegacySha = CryptoPP::SHA;
using LegacyHmac = CryptoPP::HMAC<CryptoPP::SHA>;
#else
using LegacySha = CryptoPP::SHA1;
using LegacyHmac = CryptoPP::HMAC<CryptoPP::SHA1>;
#endif

std::string sha1_legacy_typedef(const std::string &data)
{
    LegacySha hash;
    std::string digest(LegacySha::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string hmac_sha1_legacy_typedef(const std::string &key, const std::string &message)
{
    LegacyHmac mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&tag[0]),
                        reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size());
    return tag;
}
