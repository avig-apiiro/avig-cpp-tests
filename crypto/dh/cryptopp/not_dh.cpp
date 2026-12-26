// False-positive traps for the DH label in Crypto++ code. ECDH / ECMQV / ECHMQV / ECFHMQV / x25519 are key agreement
// over elliptic curves and map to the "EC" label. Crucially, ECDH<EC>::Domain IS DH_Domain<DL_GroupParameters_EC<EC>>,
// so "DH_Domain" alone does not mean finite-field DH: only DH_Domain with a GF(p) group parameter
// (DL_GroupParameters_GFP*) is DH. DH2 is a wrapper and takes the algorithm of the domain it wraps.
// Expected EncryptionAlgorithm usages:
//   (none for DH)
// Expected NOT detected:
//   ecdh_domain: CryptoPP::ECDH<CryptoPP::ECP>::Domain                            | ECDH -> EC
//   ecdh_explicit_dh_domain: CryptoPP::DH_Domain<CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>> | ECDH spelled with DH_Domain -> EC
//   ecmqv: CryptoPP::ECMQV<CryptoPP::ECP>::Domain / CryptoPP::ECHMQV256            | EC MQV -> EC (name contains "MQV")
//   x25519_agree: CryptoPP::x25519                                                | XDH -> EC
//   dh2_over_ecdh: CryptoPP::DH2 wrapping an ECDH domain                           | EC; DH2 is not DH by itself
//   elgamal_gfp: CryptoPP::ElGamal::Decryptor (DL_GroupParameters_GFP_DefaultSafePrime inside) | ElGamal shares the GF(p) group type
//   dsa_gfp: CryptoPP::DL_GroupParameters_GFP used for DSA                         | DSA shares the GF(p) group type
//   prime_and_generator: CryptoPP::PrimeAndGenerator                               | generic number theory (used by DH and ElGamal)

#include <cryptopp/asn.h>
#include <cryptopp/dh2.h>
#include <cryptopp/dsa.h>
#include <cryptopp/eccrypto.h>
#include <cryptopp/elgamal.h>
#include <cryptopp/nbtheory.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>
#include <cryptopp/xed25519.h>

unsigned int ecdh_domain()
{
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdh(CryptoPP::ASN1::secp256r1());
    return ecdh.AgreedValueLength();
}

unsigned int ecdh_explicit_dh_domain()
{
    CryptoPP::DH_Domain<CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP>> ecdh(CryptoPP::ASN1::secp384r1());
    return ecdh.AgreedValueLength();
}

unsigned int ecmqv()
{
    CryptoPP::ECMQV<CryptoPP::ECP>::Domain mqv(CryptoPP::ASN1::secp256r1());
    CryptoPP::ECHMQV256 hmqv(CryptoPP::ASN1::secp256r1());
    return mqv.AgreedValueLength() + hmqv.AgreedValueLength();
}

bool x25519_agree(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::SecByteBlock& peerPublic)
{
    CryptoPP::x25519 x;
    CryptoPP::SecByteBlock priv(x.PrivateKeyLength()), pub(x.PublicKeyLength()), shared(x.AgreedValueLength());
    x.GenerateKeyPair(rng, priv, pub);
    return x.Agree(shared, priv, peerPublic);
}

unsigned int dh2_over_ecdh()
{
    CryptoPP::ECDH<CryptoPP::ECP>::Domain ecdh(CryptoPP::ASN1::secp256r1());
    CryptoPP::DH2 unified(ecdh);
    return unified.AgreedValueLength();
}

void elgamal_gfp(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::ElGamal::Decryptor decryptor(rng, 2048);
    (void)decryptor;
}

void dsa_gfp(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::DL_GroupParameters_GFP params;
    params.GenerateRandomWithKeySize(rng, 2048);
    CryptoPP::DSA::PrivateKey key;
    key.Initialize(rng, params.GetModulus(), params.GetSubgroupOrder(), params.GetGenerator());
}

CryptoPP::Integer prime_and_generator(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::PrimeAndGenerator pg(1, rng, 1024);
    return pg.Prime();
}
