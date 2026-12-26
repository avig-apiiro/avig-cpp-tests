// Crypto++ false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   ECNR<ECP> / ECGDSA<ECP, SHA256>                    | EC signatures that are not ECDSA: no LIM label in any language; out of the Go/.NET scope (decide with SM2)
//   ed25519::Signer / ed25519Signer / ed25519Verifier  | Ed25519 -> DigitalSignature "Edwards-curve"
//   CryptoPP::DH (finite-field)                        | DH label - "DH" is a substring of "ECDH"; match the whole template name
//   DLIES<>                                            | discrete-log IES over a prime field, not EC
//   DL_GroupParameters_EC<ECP> + ECP::Multiply (raw)   | curve parameters + point arithmetic; no key is created (DL_PrivateKey_EC is EC, see ecdsa_cryptopp.cpp)
//   CryptoPP::ASN1::secp256r1() alone                  | curve OID used for something else (cert parsing)

#include <cryptopp/dh.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/gfpcrypt.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <cryptopp/xed25519.h>

#include <string>

using namespace CryptoPP;

void other_ec_signatures() {
    ECNR<ECP>::Signer nyberg_rueppel;
    ECGDSA<ECP, SHA256>::Signer german;
    (void)nyberg_rueppel;
    (void)german;
}

void eddsa() {
    AutoSeededRandomPool rng;
    ed25519::Signer signer;
    signer.AccessPrivateKey().GenerateRandom(rng);
    ed25519Verifier verifier(signer);
    (void)verifier;
}

unsigned int finite_field_dh() {
    AutoSeededRandomPool rng;
    DH dh;
    dh.AccessGroupParameters().GenerateRandomWithKeySize(rng, 2048);
    return dh.AgreedValueLength();
}

void discrete_log_ies() {
    DLIES<>::Decryptor decryptor;
    (void)decryptor;
}

ECP::Point raw_curve_math(const Integer& k) {
    DL_GroupParameters_EC<ECP> group(ASN1::secp256r1());
    return group.GetCurve().Multiply(k, group.GetSubgroupGenerator());
}

bool is_p256(const OID& oid) {
    return oid == ASN1::secp256r1();
}
