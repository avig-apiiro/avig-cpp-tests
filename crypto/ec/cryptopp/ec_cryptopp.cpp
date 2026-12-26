// Crypto++ (8.x) EC key agreement and ECIES. The scheme is named by a class template (ECDH, ECMQV, ECHMQV, ECFHMQV,
// ECIES, ECIES_P1363) or by the class CryptoPP::x25519. The field (ECP = prime curve, EC2N = binary curve) is the first
// template argument; the CURVE is a runtime OID from a CryptoPP::ASN1::<curve>() function passed to the Domain /
// Decryptor constructor or to DL_GroupParameters_EC<ECP>::Initialize. Users often write `using namespace CryptoPP;`.
// Headers: cryptopp/eccrypto (ECDH/ECMQV/ECHMQV/ECFHMQV/ECIES), cryptopp/xed25519 (x25519), cryptopp/oids (ASN1::*),
// cryptopp/osrng. Debian/vcpkg also install the same headers as crypto++/*.
// Expected EncryptionAlgorithm usages:
//   EC | ecdh_p256                 | CryptoPP::ECDH<CryptoPP::ECP>::Domain                | Curve=secp256r1 (ASN1::secp256r1())
//   EC | ecdh_cofactor_k1          | ECDH<ECP, IncompatibleCofactorMultiplication>::Domain | Curve=secp256k1
//   EC | ecdh_binary_curve         | ECDH<EC2N>::Domain                                   | Curve=sect283k1
//   EC | ecdh_from_group_params    | ECDH<ECP>::Domain(DL_GroupParameters_EC<ECP>)        | Curve=secp521r1 (via params.Initialize)
//   EC | ecmqv                     | ECMQV<ECP>::Domain                                   | Curve=secp384r1
//   EC | hashed_mqv                | ECHMQV256 / ECFHMQV<ECP>::Domain                     | Curve=secp256r1 / brainpoolP256r1
//   EC | ecies_roundtrip           | ECIES<ECP>::Decryptor / ECIES<ECP>::Encryptor        | Curve=secp256r1 CryptoFunction=Encrypt/Decrypt
//   EC | ecies_tuned               | ECIES<ECP, SHA256, IncompatibleCofactorMultiplication, true> (alias EciesSha256) | Curve=secp384r1
//   EC | ecies_p1363               | ECIES_P1363<ECP>::Encryptor                           | Curve not visible (key from caller)
//   EC | x25519_agree              | CryptoPP::x25519                                     | Curve=X25519
//   EC | KeyAgreementFactory::make | std::make_unique<ECDH<ECP>::Domain> behind SimpleKeyAgreementDomain | Curve=brainpoolP256r1 (unique_ptr / base-class pointer)
// Expected NOT detected:
//   SimpleKeyAgreementDomain::Agree / GenerateKeyPair (agree_generic) | algorithm-agnostic base-class calls
//   CryptoPP::ASN1::secp256r1() alone                                 | curve OID with no scheme (see not_ec.cpp)

#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>
#include <cryptopp/xed25519.h>

#include <memory>
#include <string>

using CryptoPP::byte;

CryptoPP::SecByteBlock ecdh_p256(const CryptoPP::SecByteBlock& peer_public) {
    CryptoPP::AutoSeededRandomPool rng;
    CryptoPP::ECDH<CryptoPP::ECP>::Domain dh(CryptoPP::ASN1::secp256r1());
    CryptoPP::SecByteBlock priv(dh.PrivateKeyLength());
    CryptoPP::SecByteBlock pub(dh.PublicKeyLength());
    dh.GenerateKeyPair(rng, priv, pub);
    CryptoPP::SecByteBlock shared(dh.AgreedValueLength());
    dh.Agree(shared, priv, peer_public);
    return shared;
}

using namespace CryptoPP;

SecByteBlock ecdh_cofactor_k1(const SecByteBlock& peer_public) {
    AutoSeededRandomPool rng;
    ECDH<ECP, IncompatibleCofactorMultiplication>::Domain dh(ASN1::secp256k1());
    SecByteBlock priv(dh.PrivateKeyLength());
    SecByteBlock pub(dh.PublicKeyLength());
    dh.GenerateKeyPair(rng, priv, pub);
    SecByteBlock shared(dh.AgreedValueLength());
    dh.Agree(shared, priv, peer_public);
    return shared;
}

unsigned int ecdh_binary_curve() {
    ECDH<EC2N>::Domain dh(ASN1::sect283k1());
    return dh.AgreedValueLength();
}

SecByteBlock ecdh_from_group_params(const SecByteBlock& peer_public) {
    AutoSeededRandomPool rng;
    DL_GroupParameters_EC<ECP> params;
    params.Initialize(ASN1::secp521r1());
    ECDH<ECP>::Domain dh(params);
    SecByteBlock priv(dh.PrivateKeyLength());
    SecByteBlock pub(dh.PublicKeyLength());
    dh.GenerateKeyPair(rng, priv, pub);
    SecByteBlock shared(dh.AgreedValueLength());
    dh.Agree(shared, priv, peer_public);
    return shared;
}

bool ecmqv(const SecByteBlock& static_priv, const SecByteBlock& eph_priv, const SecByteBlock& peer_static,
           const SecByteBlock& peer_eph) {
    ECMQV<ECP>::Domain mqv(ASN1::secp384r1());
    SecByteBlock shared(mqv.AgreedValueLength());
    return mqv.Agree(shared, static_priv, eph_priv, peer_static, peer_eph);
}

unsigned int hashed_mqv() {
    ECHMQV256 hmqv(ASN1::secp256r1());
    ECFHMQV<ECP>::Domain fhmqv(ASN1::brainpoolP256r1());
    return hmqv.AgreedValueLength() + fhmqv.AgreedValueLength();
}

std::string ecies_roundtrip(const std::string& plaintext) {
    AutoSeededRandomPool rng;
    ECIES<ECP>::Decryptor decryptor(rng, ASN1::secp256r1());
    ECIES<ECP>::Encryptor encryptor(decryptor);
    std::string ciphertext;
    StringSource encrypt(plaintext, true, new PK_EncryptorFilter(rng, encryptor, new StringSink(ciphertext)));
    std::string recovered;
    StringSource decrypt(ciphertext, true, new PK_DecryptorFilter(rng, decryptor, new StringSink(recovered)));
    return ciphertext;
}

using EciesSha256 = ECIES<ECP, SHA256, IncompatibleCofactorMultiplication, true>;

std::string ecies_tuned(const std::string& plaintext) {
    AutoSeededRandomPool rng;
    EciesSha256::Decryptor decryptor(rng, ASN1::secp384r1());
    EciesSha256::Encryptor encryptor(decryptor);
    std::string ciphertext;
    StringSource encrypt(plaintext, true, new PK_EncryptorFilter(rng, encryptor, new StringSink(ciphertext)));
    return ciphertext;
}

std::string ecies_p1363(const ECIES_P1363<ECP>::PublicKey& recipient, const std::string& plaintext) {
    AutoSeededRandomPool rng;
    ECIES_P1363<ECP>::Encryptor encryptor(recipient);
    std::string ciphertext;
    StringSource encrypt(plaintext, true, new PK_EncryptorFilter(rng, encryptor, new StringSink(ciphertext)));
    return ciphertext;
}

SecByteBlock x25519_agree(const byte peer_public[x25519::PUBLIC_KEYLENGTH]) {
    AutoSeededRandomPool rng;
    x25519 ecdh(rng);
    SecByteBlock priv(ecdh.PrivateKeyLength());
    SecByteBlock pub(ecdh.PublicKeyLength());
    ecdh.GenerateKeyPair(rng, priv, pub);
    SecByteBlock shared(ecdh.AgreedValueLength());
    ecdh.Agree(shared, priv, peer_public);
    return shared;
}

struct KeyAgreementFactory {
    static std::unique_ptr<SimpleKeyAgreementDomain> make() {
        return std::make_unique<ECDH<ECP>::Domain>(ASN1::brainpoolP256r1());
    }
};

bool agree_generic(const SimpleKeyAgreementDomain& domain, byte* shared, const byte* priv, const byte* peer) {
    return domain.Agree(shared, priv, peer);
}
