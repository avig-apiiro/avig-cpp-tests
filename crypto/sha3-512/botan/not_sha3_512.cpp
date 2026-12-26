// False-positive traps for SHA3-512 in Botan 3. Nothing here should produce an EncryptionAlgorithm usage with
// algorithm "SHA3-512".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-512)
// Expected NOT detected:
//   "Keccak-1600(512)"   | pre-standard Keccak-512 (module "Keccak", lifecycle Deprecated), not SHA3-512 (no LIM label)
//   "Keccak-1600"        | ALSO Keccak-512: hash.cpp matches "Keccak-1600({bits:int=512})" - the Keccak twin of bare "SHA-3"
//   "SHA-3(256)"         | SHA3-256 (label SHA3-256). Note bare "SHA-3" is NOT here: it is SHA3-512 (see sha3_512_botan3.cpp)
//   "SHA-3(384)"         | SHA3-384 (label SHA3-384)
//   "SHAKE-256(512)"     | SHAKE256 with 512-bit output (label SHAKE256)
//   "SHA-512" / "SHA-512-256" | SHA-2 family (labels SHA-512 / SHA-512/256)
//   "SHA3-512"           | NOT accepted by Botan (create returns nullptr); not a use
//   "KMAC-256(512)"      | KMAC256 (own algorithm)
//   "BLAKE2b(512)" / "BLAKE2b" | BLAKE2b-512 (bare "BLAKE2b" also defaults to 512 bits); no LIM label today

#include <botan/hash.h>
#include <botan/mac.h>

#include <memory>
#include <string>

std::unique_ptr<Botan::HashFunction> make_hash(int which)
{
    switch (which) {
    case 0:
        return Botan::HashFunction::create("Keccak-1600(512)");
    case 1:
        return Botan::HashFunction::create("SHA-3(256)");
    case 2:
        return Botan::HashFunction::create("SHA-3(384)");
    case 3:
        return Botan::HashFunction::create("SHAKE-256(512)");
    case 4:
        return Botan::HashFunction::create("SHA-512");
    case 5:
        return Botan::HashFunction::create("SHA-512-256");
    case 6:
        return Botan::HashFunction::create("SHA3-512");
    case 7:
        return Botan::HashFunction::create("Keccak-1600");
    case 8:
        return Botan::HashFunction::create("BLAKE2b");
    default:
        return Botan::HashFunction::create("BLAKE2b(512)");
    }
}

std::unique_ptr<Botan::MessageAuthenticationCode> make_kmac()
{
    return Botan::MessageAuthenticationCode::create("KMAC-256(512)");
}
