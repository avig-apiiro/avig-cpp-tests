// Crypto++ 8.x. MD5 is the class CryptoPP::Weak1::MD5 in <cryptopp/md5.h> (Debian/Ubuntu also ship it as
// <crypto++/md5.h>). With `#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1` before the include it is reachable as
// CryptoPP::Weak::MD5 (the documented spelling); without the define it is imported straight into CryptoPP as
// CryptoPP::MD5 with a #warning (see md5_cryptopp_noweak.cpp). The algorithm is named by the type, very often as a
// TEMPLATE ARGUMENT: HMAC<Weak::MD5>, HKDF<Weak::MD5>, PKCS5_PBKDF1/PBKDF2_HMAC<Weak::MD5>, PKCS12_PBKDF<Weak::MD5>.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_digest                    | CryptoPP::Weak::MD5 (local object, CalculateDigest)       | CryptoFunction=digest
//   MD5 | md5_hex_pipeline              | CryptoPP::Weak::MD5 (argument of HashFilter)              | CryptoFunction=digest
//   MD5 | md5_incremental_alias         | Md5 via `using Md5 = CryptoPP::Weak::MD5`                 | CryptoFunction=digest
//   MD5 | md5_weak1_spelling            | CryptoPP::Weak1::MD5                                      | CryptoFunction=digest
//   MD5 | md5_polymorphic               | std::unique_ptr<HashTransformation>(new Weak::MD5)        | CryptoFunction=digest
//   MD5 | Md5Checksum member            | Weak::MD5 data member                                     | CryptoFunction=digest
//   MD5 | hmac_md5                      | CryptoPP::HMAC<CryptoPP::Weak::MD5>                       | CryptoFunction=mac
//   MD5 | hmac_md5_pipeline             | HMAC<Weak::MD5> (argument of HashFilter)                  | CryptoFunction=mac
//   MD5 | hkdf_md5                      | CryptoPP::HKDF<CryptoPP::Weak::MD5>                       | CryptoFunction unset (KDF)
//   MD5 | pbkdf1_md5                    | CryptoPP::PKCS5_PBKDF1<CryptoPP::Weak::MD5>               | CryptoFunction unset (KDF)
//   MD5 | pbkdf2_hmac_md5               | CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::Weak::MD5>          | CryptoFunction unset (KDF)
//   MD5 | pkcs12_pbkdf_md5              | CryptoPP::PKCS12_PBKDF<CryptoPP::Weak::MD5>               | CryptoFunction unset (KDF)
// Expected NOT detected:
//   CryptoPP::HexEncoder / StringSource / StringSink | encoding/pipeline plumbing
//   CryptoPP::HashTransformation                     | abstract base
//   Weak::MD5::DIGESTSIZE                            | constant (appears alongside a real use)

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/hkdf.h>
#include <cryptopp/hmac.h>
#include <cryptopp/md5.h>
#include <cryptopp/pwdbased.h>

#include <memory>
#include <string>

using Md5 = CryptoPP::Weak::MD5;

std::string md5_digest(const std::string &data)
{
    CryptoPP::Weak::MD5 hash;
    std::string digest(CryptoPP::Weak::MD5::DIGESTSIZE, '\0');
    hash.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                         reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string md5_hex_pipeline(const std::string &data)
{
    CryptoPP::Weak::MD5 hash;
    std::string hex;
    CryptoPP::StringSource source(data, true,
                                  new CryptoPP::HashFilter(hash, new CryptoPP::HexEncoder(new CryptoPP::StringSink(hex))));
    return hex;
}

std::string md5_incremental_alias(const std::string &a, const std::string &b)
{
    Md5 hash;
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(a.data()), a.size());
    hash.Update(reinterpret_cast<const CryptoPP::byte *>(b.data()), b.size());
    std::string digest(Md5::DIGESTSIZE, '\0');
    hash.Final(reinterpret_cast<CryptoPP::byte *>(&digest[0]));
    return digest;
}

unsigned int md5_weak1_spelling()
{
    CryptoPP::Weak1::MD5 hash;
    return hash.DigestSize();
}

std::unique_ptr<CryptoPP::HashTransformation> md5_polymorphic()
{
    return std::unique_ptr<CryptoPP::HashTransformation>(new CryptoPP::Weak::MD5);
}

class Md5Checksum {
public:
    void add(const std::string &chunk)
    {
        hash_.Update(reinterpret_cast<const CryptoPP::byte *>(chunk.data()), chunk.size());
    }

private:
    CryptoPP::Weak::MD5 hash_;
};

std::string hmac_md5(const std::string &key, const std::string &message)
{
    CryptoPP::HMAC<CryptoPP::Weak::MD5> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&tag[0]),
                        reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size());
    return tag;
}

std::string hmac_md5_pipeline(const std::string &key, const std::string &message)
{
    CryptoPP::HMAC<CryptoPP::Weak::MD5> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag;
    CryptoPP::StringSource source(message, true, new CryptoPP::HashFilter(mac, new CryptoPP::StringSink(tag)));
    return tag;
}

std::string hkdf_md5(const std::string &secret, const std::string &salt, const std::string &info)
{
    CryptoPP::HKDF<CryptoPP::Weak::MD5> kdf;
    std::string key(32, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(),
                  reinterpret_cast<const CryptoPP::byte *>(secret.data()), secret.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(),
                  reinterpret_cast<const CryptoPP::byte *>(info.data()), info.size());
    return key;
}

std::string pbkdf1_md5(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS5_PBKDF1<CryptoPP::Weak::MD5> kdf;
    std::string key(16, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 0,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 1000);
    return key;
}

std::string pbkdf2_hmac_md5(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::Weak::MD5> kdf;
    std::string key(16, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 0,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 10000);
    return key;
}

std::string pkcs12_pbkdf_md5(const std::string &password, const std::string &salt)
{
    CryptoPP::PKCS12_PBKDF<CryptoPP::Weak::MD5> kdf;
    std::string key(16, '\0');
    kdf.DeriveKey(reinterpret_cast<CryptoPP::byte *>(&key[0]), key.size(), 1,
                  reinterpret_cast<const CryptoPP::byte *>(password.data()), password.size(),
                  reinterpret_cast<const CryptoPP::byte *>(salt.data()), salt.size(), 2048, 0.0);
    return key;
}
