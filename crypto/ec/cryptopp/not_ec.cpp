// Crypto++ false-positive traps for the EC (EncryptionAlgorithm) label.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   ECDSA<ECP, SHA256>::Signer / ::Verifier (ecdsa)   | ECDSA -> DigitalSignature "Elliptic Curve"; ECDSA's PrivateKey::Initialize(rng, ASN1::secp256r1()) is a curve choice but not EC encryption
//   ECDSA_RFC6979<ECP, SHA256> / ECNR<ECP> / ECGDSA<ECP, SHA256> | other EC signature schemes -> DigitalSignature
//   ed25519::Signer / ed25519Signer / ed25519Verifier  | Ed25519 -> DigitalSignature "Edwards-curve"
//   CryptoPP::DH (finite-field)                        | DH label - "DH" is a substring of "ECDH"; match the whole template name
//   DLIES<>                                            | discrete-log IES over a prime field, not EC
//   DL_GroupParameters_EC<ECP> + ECP::Multiply (raw)   | generic curve arithmetic with no named scheme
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

size_t ecdsa(const std::string& msg) {
    AutoSeededRandomPool rng;
    ECDSA<ECP, SHA256>::PrivateKey priv;
    priv.Initialize(rng, ASN1::secp256r1());
    ECDSA<ECP, SHA256>::Signer signer(priv);
    SecByteBlock sig(signer.MaxSignatureLength());
    const size_t len = signer.SignMessage(rng, reinterpret_cast<const byte*>(msg.data()), msg.size(), sig);
    ECDSA<ECP, SHA256>::PublicKey pub;
    priv.MakePublicKey(pub);
    ECDSA<ECP, SHA256>::Verifier verifier(pub);
    verifier.VerifyMessage(reinterpret_cast<const byte*>(msg.data()), msg.size(), sig, len);
    return len;
}

void other_ec_signatures() {
    ECDSA_RFC6979<ECP, SHA256>::Signer deterministic;
    ECNR<ECP>::Signer nyberg_rueppel;
    ECGDSA<ECP, SHA256>::Signer german;
    (void)deterministic;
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
