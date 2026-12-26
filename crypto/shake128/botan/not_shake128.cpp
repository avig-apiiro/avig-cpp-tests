// Botan 3 false-positive traps for SHAKE128.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_xof          | Botan::XOF::create("SHAKE-256")                 | (SHAKE256 label, not SHAKE128)
//   SHAKE256 | shake256_hash         | Botan::HashFunction::create("SHAKE-256(512)")   | (SHAKE256 label, not SHAKE128)
//   SHA3-256 | sha3_256_hash         | Botan::HashFunction::create("SHA-3(256)")       | (SHA3-256 label, not SHAKE128)
// Expected NOT detected:
//   Botan::HashFunction::create("SHAKE-128")      | Botan 3 rejects the bare spec for hashes (nullptr); in Botan 2 it IS SHAKE128 -
//                                                 | report it if the implementer cannot tell the versions apart (see RESEARCH.md)
//   Botan::MessageAuthenticationCode::create("KMAC-128(256)") | KMAC128 (MAC on cSHAKE128), no LIM label
//   Botan::XOF::create("Ascon-XOF128")            | Ascon-XOF128, different XOF
//   Botan::HashFunction::create("SHAKE128(256)")  | wrong spelling (no dash): Botan returns nullptr
//   Botan::HashFunction::create("Keccak-1600(256)") | pre-FIPS Keccak, no LIM label
//   "SLH-DSA-SHAKE-128s" / "SphincsPlus-shake-128s-r3.1" / "FrodoKEM-640-SHAKE" | PQC parameter sets (own labels) that
//                                                 | use SHAKE internally
//   Botan::XOF (type), xof->name() == "SHAKE-128" | interface / comparison, not a use

#include <botan/hash.h>
#include <botan/mac.h>
#include <botan/pk_keys.h>
#include <botan/xof.h>

#include <memory>
#include <string>

std::unique_ptr<Botan::XOF> shake256_xof()
{
    return Botan::XOF::create("SHAKE-256");
}

std::unique_ptr<Botan::HashFunction> shake256_hash()
{
    return Botan::HashFunction::create("SHAKE-256(512)");
}

std::unique_ptr<Botan::HashFunction> sha3_256_hash()
{
    return Botan::HashFunction::create("SHA-3(256)");
}

std::unique_ptr<Botan::HashFunction> bare_shake_hash_is_null_in_botan3()
{
    return Botan::HashFunction::create("SHAKE-128");
}

std::unique_ptr<Botan::MessageAuthenticationCode> kmac128()
{
    return Botan::MessageAuthenticationCode::create("KMAC-128(256)");
}

std::unique_ptr<Botan::XOF> ascon_xof128()
{
    return Botan::XOF::create("Ascon-XOF128");
}

std::unique_ptr<Botan::HashFunction> wrong_spelling()
{
    return Botan::HashFunction::create("SHAKE128(256)");
}

std::unique_ptr<Botan::HashFunction> keccak()
{
    return Botan::HashFunction::create("Keccak-1600(256)");
}

const char *pqc_parameter_sets(int which)
{
    switch (which)
    {
    case 0:
        return "SLH-DSA-SHAKE-128s";
    case 1:
        return "SphincsPlus-shake-128s-r3.1";
    default:
        return "FrodoKEM-640-SHAKE";
    }
}

bool is_shake128(const Botan::XOF &xof)
{
    return xof.name() == "SHAKE-128";
}
