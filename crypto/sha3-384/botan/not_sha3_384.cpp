// False-positive traps for SHA3-384 in Botan 3. Nothing here should produce an EncryptionAlgorithm usage with
// algorithm "SHA3-384".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   "SHA-384"            | SHA-2 SHA-384 (label SHA-384) - one character from "SHA-3(384)"
//   "HMAC(SHA-384)"      | HMAC-SHA-384 (label SHA-384)
//   "Keccak-1600(384)"   | pre-standard Keccak-384 (module "Keccak", lifecycle Deprecated), not SHA3-384 (no LIM label)
//   "SHA-3"              | SHA-3 with the default size, which is 512 bits (label SHA3-512)
//   "SHA-3(256)"         | SHA3-256 (label SHA3-256)
//   "SHAKE-256(384)"     | SHAKE256 with 384-bit output (label SHAKE256)
//   "SHA3-384"           | NOT accepted by Botan (create returns nullptr); not a use
//   "BLAKE2b(384)"       | BLAKE2b (own label)
//   "ECDSA/SHA-3(384)" / "RSA/PKCS1v15(SHA-3(384))" | OID names of signature algorithms (signature labels); the
//                          `^\w+\(` anchor of the nested-spec regex does not match the "/" form

#include <botan/asn1_obj.h>
#include <botan/hash.h>
#include <botan/mac.h>

#include <memory>
#include <string>

std::unique_ptr<Botan::HashFunction> make_hash(int which)
{
    switch (which) {
    case 0:
        return Botan::HashFunction::create("SHA-384");
    case 1:
        return Botan::HashFunction::create("Keccak-1600(384)");
    case 2:
        return Botan::HashFunction::create("SHA-3");
    case 3:
        return Botan::HashFunction::create("SHA-3(256)");
    case 4:
        return Botan::HashFunction::create("SHAKE-256(384)");
    case 5:
        return Botan::HashFunction::create("SHA3-384");
    default:
        return Botan::HashFunction::create("BLAKE2b(384)");
    }
}

std::unique_ptr<Botan::MessageAuthenticationCode> make_hmac_sha2_384()
{
    return Botan::MessageAuthenticationCode::create("HMAC(SHA-384)");
}

Botan::OID signature_oid(bool rsa)
{
    return Botan::OID::from_string(rsa ? "RSA/PKCS1v15(SHA-3(384))" : "ECDSA/SHA-3(384)");
}
