// Botan 3 false-positive traps for SHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_xof          | Botan::XOF::create("SHAKE-128")                 | (SHAKE128 label, not SHAKE256)
//   SHAKE128 | shake128_hash         | Botan::HashFunction::create("SHAKE-128(256)")   | (SHAKE128 label, not SHAKE256)
//   SHA3-256 | sha3_256_hash         | Botan::HashFunction::create("SHA-3(256)")       | (SHA3-256 label, not SHAKE256)
// Expected NOT detected:
//   Botan::HashFunction::create("SHAKE-256")      | Botan 3 rejects the bare spec for hashes (nullptr); in Botan 2 it IS SHAKE256
//                                                 | (256 output bits) - report it if the implementer cannot tell the versions apart
//   Botan::MessageAuthenticationCode::create("KMAC-256(512)") | KMAC256 (MAC on cSHAKE256), no LIM label
//   Botan::HashFunction::create("SHAKE256(512)")  | wrong spelling (no dash): Botan returns nullptr
//   Botan::HashFunction::create("Keccak-1600(512)") | pre-FIPS Keccak, no LIM label
//   "SLH-DSA-SHAKE-256s" / "SphincsPlus-shake-256s-r3.1" / "XMSS-SHAKE_10_256" / "HSS-LMS(SHAKE-256(192),HW(5,8))" /
//   "FrodoKEM-1344-SHAKE" / "ML-DSA-8x7"           | PQC / hash-based parameter sets (own labels) that use SHAKE256
//                                                 | internally; "SHAKE-256(192)" nested in "HSS-LMS(...)" is a parameter
//   Botan::XOF (type), xof->name() == "SHAKE-256" | interface / comparison, not a use

#include <botan/hash.h>
#include <botan/mac.h>
#include <botan/pk_keys.h>
#include <botan/xof.h>

#include <memory>
#include <string>

std::unique_ptr<Botan::XOF> shake128_xof()
{
    return Botan::XOF::create("SHAKE-128");
}

std::unique_ptr<Botan::HashFunction> shake128_hash()
{
    return Botan::HashFunction::create("SHAKE-128(256)");
}

std::unique_ptr<Botan::HashFunction> sha3_256_hash()
{
    return Botan::HashFunction::create("SHA-3(256)");
}

std::unique_ptr<Botan::HashFunction> bare_spec_botan3_nullptr()
{
    return Botan::HashFunction::create("SHAKE-256");
}

std::unique_ptr<Botan::MessageAuthenticationCode> kmac256()
{
    return Botan::MessageAuthenticationCode::create("KMAC-256(512)");
}

std::unique_ptr<Botan::HashFunction> wrong_spelling()
{
    return Botan::HashFunction::create("SHAKE256(512)");
}

std::unique_ptr<Botan::HashFunction> keccak()
{
    return Botan::HashFunction::create("Keccak-1600(512)");
}

std::vector<std::string> pqc_parameter_sets()
{
    return {"SLH-DSA-SHAKE-256s",   "SphincsPlus-shake-256s-r3.1",    "XMSS-SHAKE_10_256",
            "HSS-LMS(SHAKE-256(192),HW(5,8))", "FrodoKEM-1344-SHAKE", "ML-DSA-8x7"};
}

bool is_shake256(const Botan::XOF &xof)
{
    return xof.name() == "SHAKE-256";
}
