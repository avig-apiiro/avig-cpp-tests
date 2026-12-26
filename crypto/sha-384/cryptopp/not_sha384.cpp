// False-positive traps for Crypto++ SHA-384 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-384)
// Expected NOT detected:
//   CryptoPP::SHA512                               | SHA-512, same header sha.h, same Transform
//   CryptoPP::SHA3_384                             | SHA3-384 (sha3.h): a regex like `SHA.?384` would match it
//   CryptoPP::Keccak_384                           | Keccak-384 (keccak.h)
//   CryptoPP::BLAKE2b (digest size 48)             | BLAKE2b with a 384-bit output; runtime digest size, not SHA-384
//   CryptoPP::HMAC<CryptoPP::SHA256>               | HMAC with SHA-256
//   CryptoPP::ASN1::secp384r1()                    | P-384 curve OID (EC label)
//   legacy::SHA384                                 | a user type named SHA384 outside namespace CryptoPP

#include <cryptopp/blake2.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/hmac.h>
#include <cryptopp/keccak.h>
#include <cryptopp/oids.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>

#include <string>

namespace legacy {
struct SHA384 {
    std::string hex;
};
} // namespace legacy

unsigned int sha512_size()
{
    CryptoPP::SHA512 hash;
    return hash.DigestSize();
}

unsigned int sha3_384_size()
{
    CryptoPP::SHA3_384 hash;
    return hash.DigestSize();
}

unsigned int keccak_384_size()
{
    CryptoPP::Keccak_384 hash;
    return hash.DigestSize();
}

unsigned int blake2b_384_size()
{
    CryptoPP::BLAKE2b hash(false, 48);
    return hash.DigestSize();
}

unsigned int hmac_sha256_size()
{
    CryptoPP::HMAC<CryptoPP::SHA256> mac;
    return mac.DigestSize();
}

CryptoPP::OID p384_curve()
{
    return CryptoPP::ASN1::secp384r1();
}

std::string legacy_hex(const legacy::SHA384 &value)
{
    return value.hex;
}
