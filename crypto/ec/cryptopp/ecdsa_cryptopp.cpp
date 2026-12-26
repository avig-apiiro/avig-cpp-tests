// Crypto++ (8.x) ECDSA and bare EC key generation. Under the Go/.NET scope both are EC. The signal is a type:
// the class template CryptoPP::ECDSA<EC, HASH> or CryptoPP::ECDSA_RFC6979<EC, HASH> (deterministic ECDSA) with nested
// ::Signer / ::Verifier / ::PrivateKey / ::PublicKey, and for bare keys CryptoPP::DL_PrivateKey_EC<EC> /
// CryptoPP::DL_PublicKey_EC<EC> (ECDSA<...>::PrivateKey is a typedef of DL_PrivateKey_EC<EC>). EC is ECP (prime field)
// or EC2N (binary field). The curve is a CryptoPP::ASN1::<curve>() OID passed to PrivateKey::Initialize(rng, oid).
// The hash template argument (SHA256, SHA512) belongs to the hash labels, not to EC.
// Headers: cryptopp/eccrypto, cryptopp/oids, cryptopp/osrng, cryptopp/sha, cryptopp/filters.
// Expected EncryptionAlgorithm usages:
//   EC | ecdsa                     | ECDSA<ECP, SHA256>::PrivateKey / ::Signer / ::Verifier | Curve=secp256r1 CryptoFunction=keygen,sign,verify
//   EC | ecdsa_deterministic       | ECDSA_RFC6979<ECP, SHA256>::Signer                    | Curve=secp384r1 CryptoFunction=sign
//   EC | ecdsa_binary_curve        | ECDSA<EC2N, SHA256>::PrivateKey                       | Curve=sect283k1 CryptoFunction=keygen
//   EC | ecdsa_verify_caller_key   | ECDSA<ECP, SHA256>::Verifier                          | Curve not visible (key from caller) CryptoFunction=verify
//   EC | sign_with_alias           | EcdsaSha512::Signer (using EcdsaSha512 = ECDSA<ECP, SHA512>) | Curve=brainpoolP512r1 CryptoFunction=sign
//   EC | bare_ec_keygen            | DL_PrivateKey_EC<ECP> / DL_PublicKey_EC<ECP>          | Curve=secp521r1 CryptoFunction=keygen
// Expected NOT detected:
//   SignerFilter / StringSource / SignatureVerificationFilter | algorithm-agnostic pipeline classes
//   SHA256 / SHA512 template arguments                         | hash labels

#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>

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

size_t ecdsa_deterministic(const std::string& msg) {
    AutoSeededRandomPool rng;
    ECDSA_RFC6979<ECP, SHA256>::PrivateKey priv;
    priv.Initialize(rng, ASN1::secp384r1());
    ECDSA_RFC6979<ECP, SHA256>::Signer signer(priv);
    SecByteBlock sig(signer.MaxSignatureLength());
    return signer.SignMessage(rng, reinterpret_cast<const byte*>(msg.data()), msg.size(), sig);
}

void ecdsa_binary_curve() {
    AutoSeededRandomPool rng;
    ECDSA<EC2N, SHA256>::PrivateKey priv;
    priv.Initialize(rng, ASN1::sect283k1());
}

bool ecdsa_verify_caller_key(const ECDSA<ECP, SHA256>::PublicKey& pub, const std::string& msg, const std::string& sig) {
    ECDSA<ECP, SHA256>::Verifier verifier(pub);
    return verifier.VerifyMessage(reinterpret_cast<const byte*>(msg.data()), msg.size(),
                                  reinterpret_cast<const byte*>(sig.data()), sig.size());
}

using EcdsaSha512 = ECDSA<ECP, SHA512>;

std::string sign_with_alias(const std::string& msg) {
    AutoSeededRandomPool rng;
    EcdsaSha512::PrivateKey priv;
    priv.Initialize(rng, ASN1::brainpoolP512r1());
    EcdsaSha512::Signer signer(priv);
    std::string signature;
    StringSource source(msg, true, new SignerFilter(rng, signer, new StringSink(signature)));
    return signature;
}

void bare_ec_keygen() {
    AutoSeededRandomPool rng;
    DL_PrivateKey_EC<ECP> priv;
    priv.Initialize(rng, ASN1::secp521r1());
    DL_PublicKey_EC<ECP> pub;
    priv.MakePublicKey(pub);
}
