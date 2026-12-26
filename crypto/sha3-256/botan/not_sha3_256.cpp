// False-positive traps for SHA3-256 in Botan 3. Nothing here should produce an EncryptionAlgorithm usage with
// algorithm "SHA3-256".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   "Keccak-1600(256)"   | pre-standard Keccak-256 (module "Keccak", lifecycle Deprecated), not SHA3-256 (no LIM label)
//   "SHA-3"              | SHA-3 with the default size, which is 512 bits (label SHA3-512)
//   "SHA-3(384)"         | SHA3-384 (label SHA3-384)
//   "SHAKE-256(256)"     | SHAKE256 with 256-bit output (label SHAKE256)
//   "SHA-256" / "SHA-512-256" | SHA-2 family (labels SHA-256 / SHA-512/256)
//   "SHA3-256"           | NOT accepted by Botan (create returns nullptr); not a use
//   "KMAC-256(256)"      | KMAC256 (own algorithm)
//   "BLAKE2b(256)"       | BLAKE2b (own label)

#include <botan/hash.h>
#include <botan/mac.h>

#include <memory>
#include <string>

std::unique_ptr<Botan::HashFunction> make_hash(int which)
{
    switch (which) {
    case 0:
        return Botan::HashFunction::create("Keccak-1600(256)");
    case 1:
        return Botan::HashFunction::create("SHA-3");
    case 2:
        return Botan::HashFunction::create("SHA-3(384)");
    case 3:
        return Botan::HashFunction::create("SHAKE-256(256)");
    case 4:
        return Botan::HashFunction::create("SHA-256");
    case 5:
        return Botan::HashFunction::create("SHA-512-256");
    case 6:
        return Botan::HashFunction::create("SHA3-256");
    default:
        return Botan::HashFunction::create("BLAKE2b(256)");
    }
}

std::unique_ptr<Botan::MessageAuthenticationCode> make_kmac()
{
    return Botan::MessageAuthenticationCode::create("KMAC-256(256)");
}
