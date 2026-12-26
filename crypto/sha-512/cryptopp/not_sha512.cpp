// False-positive traps for Crypto++ SHA-512 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512)
// Expected NOT detected:
//   CryptoPP::SHA384                               | SHA-384, same header sha.h, reuses SHA512::Transform
//   CryptoPP::SHA3_512                             | SHA3-512 (sha3.h): a regex like `SHA.?512` would match it
//   CryptoPP::Keccak_512                           | Keccak-512 (keccak.h)
//   CryptoPP::BLAKE2b (default 64-byte digest)     | BLAKE2b-512, different algorithm with a 512-bit output
//   CryptoPP::Whirlpool                            | another 512-bit hash
//   CryptoPP::ed25519::Signer / ed25519PrivateKey  | Ed25519 hashes with SHA-512 internally (donna); EdDSA label, SHA-512 not named
//   CryptoPP::HMAC<CryptoPP::SHA256>               | HMAC with SHA-256
//   CryptoPP::ASN1::secp521r1()                    | P-521 curve OID (EC label)
//   legacy::SHA512                                 | a user type named SHA512 outside namespace CryptoPP

#include <cryptopp/blake2.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/hmac.h>
#include <cryptopp/keccak.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>
#include <cryptopp/whrlpool.h>
#include <cryptopp/xed25519.h>

#include <string>

namespace legacy {
struct SHA512 {
    std::string hex;
};
} // namespace legacy

unsigned int sha384_size()
{
    CryptoPP::SHA384 hash;
    return hash.DigestSize();
}

unsigned int sha3_512_size()
{
    CryptoPP::SHA3_512 hash;
    return hash.DigestSize();
}

unsigned int keccak_512_size()
{
    CryptoPP::Keccak_512 hash;
    return hash.DigestSize();
}

unsigned int blake2b_512_size()
{
    CryptoPP::BLAKE2b hash;
    return hash.DigestSize();
}

unsigned int whirlpool_size()
{
    CryptoPP::Whirlpool hash;
    return hash.DigestSize();
}

std::string ed25519_sign(const std::string &message)
{
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::ed25519::Signer signer;
    signer.AccessPrivateKey().GenerateRandom(rng);
    std::string signature(signer.MaxSignatureLength(), '\0');
    size_t len = signer.SignMessage(rng, reinterpret_cast<const CryptoPP::byte *>(message.data()), message.size(),
                                    reinterpret_cast<CryptoPP::byte *>(&signature[0]));
    signature.resize(len);
    return signature;
}

unsigned int hmac_sha256_size()
{
    CryptoPP::HMAC<CryptoPP::SHA256> mac;
    return mac.DigestSize();
}

CryptoPP::OID p521_curve()
{
    return CryptoPP::ASN1::secp521r1();
}

std::string legacy_hex(const legacy::SHA512 &value)
{
    return value.hex;
}
