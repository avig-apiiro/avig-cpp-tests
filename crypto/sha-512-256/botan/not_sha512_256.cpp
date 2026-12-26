// False-positive traps for Botan SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   HashFunction::create("SHA-512") / "HMAC(SHA-512)"     | plain SHA-512
//   HashFunction::create("Truncated(SHA-512,256)")        | SHA-512 with SHA-512's IV, cut to 256 bits: NOT SHA-512/256 (label SHA-512)
//   HashFunction::create("SHA-512/256") / ("SHA512-256")  | Botan rejects these spellings (nullptr): nothing is hashed
//   HashFunction::create("SHA-256") / "SHA-3(256)" / "SHAKE-256(256)" | other 256-bit hashes
//   HashFunction::create("Skein-512(256)")                | Skein-512 with 256-bit output (contains "512" and "256")
//   HashFunction::create("BLAKE2b(256)")                  | BLAKE2b-256
//   HashFunction::create("Streebog-256")                  | Streebog-256 (GOST)
//   Botan::OID::from_string("SHA-512-256")                | OID lookup, no hashing
//   hash->name() == "SHA-512-256"                         | comparison
//   "SHA-512-256" as an HTTP Digest algorithm token (RFC 7616) in a std::map / header string | protocol text, not a Botan call

#include <botan/asn1_obj.h>
#include <botan/hash.h>
#include <botan/mac.h>

#include <map>
#include <memory>
#include <string>

std::unique_ptr<Botan::HashFunction> sha512_plain()
{
    return Botan::HashFunction::create("SHA-512");
}

std::unique_ptr<Botan::MessageAuthenticationCode> hmac_sha512()
{
    return Botan::MessageAuthenticationCode::create("HMAC(SHA-512)");
}

std::unique_ptr<Botan::HashFunction> sha512_truncated()
{
    return Botan::HashFunction::create("Truncated(SHA-512,256)");
}

std::unique_ptr<Botan::HashFunction> rejected_spellings(bool slash)
{
    return Botan::HashFunction::create(slash ? "SHA-512/256" : "SHA512-256");
}

std::unique_ptr<Botan::HashFunction> other_256_bit(int which)
{
    switch (which) {
    case 0:
        return Botan::HashFunction::create("SHA-256");
    case 1:
        return Botan::HashFunction::create("SHA-3(256)");
    case 2:
        return Botan::HashFunction::create("SHAKE-256(256)");
    case 3:
        return Botan::HashFunction::create("Skein-512(256)");
    case 4:
        return Botan::HashFunction::create("BLAKE2b(256)");
    default:
        return Botan::HashFunction::create("Streebog-256");
    }
}

Botan::OID sha512_256_oid()
{
    return Botan::OID::from_string("SHA-512-256");
}

bool is_sha512_256(const Botan::HashFunction &hash)
{
    return hash.name() == "SHA-512-256";
}

const std::map<std::string, int> &http_digest_algorithms()
{
    static const std::map<std::string, int> algorithms{{"MD5", 0}, {"SHA-256", 1}, {"SHA-512-256", 2}};
    return algorithms;
}
