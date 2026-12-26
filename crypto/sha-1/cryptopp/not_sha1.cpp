// False-positive traps for Crypto++ SHA-1 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-1)
// Expected NOT detected:
//   CryptoPP::SHA224 / SHA256 / SHA384 / SHA512  | SHA-2, same header (cryptopp/sha.h): an Imports-only rule over-matches
//   CryptoPP::SHA3_256 / CryptoPP::SHAKE128      | SHA-3 / SHAKE
//   CryptoPP::SHACAL2                            | block cipher whose name starts with "SHA"
//   CryptoPP::RIPEMD160                          | other 160-bit hash
//   CryptoPP::HMAC<CryptoPP::SHA256>             | HMAC with SHA-256
//   CryptoPP::DefaultEncryptorWithMAC            | Crypto++ 6+ default uses SHA-256; the Legacy* variants use SHA-1 implicitly (not named)
//   git::Sha1 / ObjectId::sha1                   | user types/fields named Sha1 outside namespace CryptoPP

#include <cryptopp/hmac.h>
#include <cryptopp/ripemd.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/shacal2.h>
#include <cryptopp/shake.h>

#include <string>

namespace git {
struct Sha1 {
    unsigned char bytes[20];
};
} // namespace git

struct ObjectId {
    git::Sha1 sha1;
};

unsigned int sha2_sizes()
{
    CryptoPP::SHA224 a;
    CryptoPP::SHA256 b;
    CryptoPP::SHA384 c;
    CryptoPP::SHA512 d;
    return a.DigestSize() + b.DigestSize() + c.DigestSize() + d.DigestSize();
}

unsigned int sha3_and_shake()
{
    CryptoPP::SHA3_256 sha3;
    CryptoPP::SHAKE128 shake;
    return sha3.DigestSize() + shake.DigestSize();
}

unsigned int shacal2_block_size()
{
    return CryptoPP::SHACAL2::BLOCKSIZE;
}

unsigned int ripemd160_size()
{
    CryptoPP::RIPEMD160 hash;
    return hash.DigestSize();
}

std::string hmac_sha256(const std::string &key, const std::string &message)
{
    CryptoPP::HMAC<CryptoPP::SHA256> mac(reinterpret_cast<const CryptoPP::byte *>(key.data()), key.size());
    std::string tag(mac.DigestSize(), '\0');
    mac.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&tag[0]),
                        reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size());
    return tag;
}

bool same_object(const ObjectId &a, const ObjectId &b)
{
    for (int i = 0; i < 20; ++i) {
        if (a.sha1.bytes[i] != b.sha1.bytes[i]) {
            return false;
        }
    }
    return true;
}
