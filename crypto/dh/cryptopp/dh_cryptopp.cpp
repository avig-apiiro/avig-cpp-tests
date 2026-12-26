// Crypto++ 8.9 finite-field Diffie-Hellman. The algorithm is named by the TYPE: CryptoPP::DH (a typedef of
// DH_Domain<DL_GroupParameters_GFP_DefaultSafePrime>, header cryptopp/dh.h), CryptoPP::DH2 (unified two-key DH,
// cryptopp/dh2.h), and the authenticated variants CryptoPP::MQV / HMQV / FHMQV (cryptopp/mqv.h, hmqv.h, fhmqv.h; all
// typedefs over DL_GroupParameters_GFP_DefaultSafePrime, i.e. finite field). The methods GenerateKeyPair / Agree /
// AgreedValueLength are inherited from SimpleKeyAgreementDomain / AuthenticatedKeyAgreementDomain and are shared with
// ECDH, ECMQV and x25519, so they only count when the object's type is a DH type.
// KeyLength is the modulusBits constructor / Initialize argument when present; with (p, g) it is not static.
// Expected EncryptionAlgorithm usages:
//   DH | generate_group          | CryptoPP::DH ctor (rng, 2048)                                         | CryptoFunction=keygen KeyLength=2048 (arg 2)
//   DH | agree                   | CryptoPP::DH (parameter type) + Agree                                  | CryptoFunction=keyagree
//   DH | initialize_later        | CryptoPP::DH + AccessGroupParameters().Initialize(rng, 3072)           | CryptoFunction=keygen KeyLength=3072
//   DH | from_rfc3526            | CryptoPP::DH ctor (p, g)                                              | (KeyLength from p, not static; 2048 for this RFC 3526 prime)
//   DH | from_rfc5114_pqg        | CryptoPP::DH ctor (p, q, g)                                           | (X9.42-style p, q, g)
//   DH | explicit_template       | CryptoPP::DH_Domain<CryptoPP::DL_GroupParameters_GFP_DefaultSafePrime> | KeyLength=1024 (template arg names a GF(p) group)
//   DH | alias_and_auto          | using KeyAgreement = CryptoPP::DH; auto dh = KeyAgreement(rng, 2048)   | KeyLength=2048 (alias resolves to DH)
//   DH | heap_owned              | std::make_unique<CryptoPP::DH>(rng, kModulusBits)                     | KeyLength=kModulusBits (constexpr 4096)
//   DH | unqualified_using_ns    | DH (with using namespace CryptoPP) + GenerateRandomWithKeySize(rng, 2048) | KeyLength=2048 (common shape)
//   DH | unified_dh2             | CryptoPP::DH2 over a CryptoPP::DH domain                              | CryptoFunction=keyagree (DH from the wrapped domain)
//   DH | mqv                     | CryptoPP::MQV ctor (rng, 2048)                                        | KeyLength=2048 (Java maps MQV to DH)
//   DH | hmqv                    | CryptoPP::HMQV ctor (rng, 2048)                                       | KeyLength=2048
//   DH | fhmqv_sha256            | CryptoPP::FHMQV_Domain<DL_GroupParameters_GFP_DefaultSafePrime, ..., SHA256> | KeyLength=2048
// Expected NOT detected:
//   GenerateKeyPair / Agree / PrivateKeyLength / PublicKeyLength / AgreedValueLength | generic key-agreement interface
//   CryptoPP::AutoSeededRandomPool / SecByteBlock / Integer                         | generic

#include <cryptopp/dh.h>
#include <cryptopp/dh2.h>
#include <cryptopp/fhmqv.h>
#include <cryptopp/hmqv.h>
#include <cryptopp/integer.h>
#include <cryptopp/mqv.h>
#include <cryptopp/osrng.h>
#include <cryptopp/secblock.h>
#include <cryptopp/sha.h>

#include <memory>

namespace
{
constexpr unsigned int kModulusBits = 4096;

// RFC 3526 group 14 (2048-bit MODP), generator 2.
const char* const kModp2048Hex =
    "0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF";
}

CryptoPP::DH generate_group(CryptoPP::RandomNumberGenerator& rng)
{
    return CryptoPP::DH(rng, 2048);
}

bool agree(const CryptoPP::DH& dh, CryptoPP::RandomNumberGenerator& rng, const CryptoPP::SecByteBlock& peerPublic,
           CryptoPP::SecByteBlock& shared)
{
    CryptoPP::SecByteBlock priv(dh.PrivateKeyLength());
    CryptoPP::SecByteBlock pub(dh.PublicKeyLength());
    dh.GenerateKeyPair(rng, priv, pub);
    shared.resize(dh.AgreedValueLength());
    return dh.Agree(shared, priv, peerPublic);
}

CryptoPP::DH initialize_later(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::DH dh;
    dh.AccessGroupParameters().Initialize(rng, 3072);
    return dh;
}

CryptoPP::DH from_rfc3526()
{
    const CryptoPP::Integer p(kModp2048Hex);
    const CryptoPP::Integer g(2);
    CryptoPP::DH dh(p, g);
    return dh;
}

CryptoPP::DH from_rfc5114_pqg(const CryptoPP::Integer& p, const CryptoPP::Integer& q, const CryptoPP::Integer& g)
{
    return CryptoPP::DH(p, q, g);
}

void explicit_template(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::DH_Domain<CryptoPP::DL_GroupParameters_GFP_DefaultSafePrime> domain(rng, 1024);
    CryptoPP::SecByteBlock priv(domain.PrivateKeyLength());
    CryptoPP::SecByteBlock pub(domain.PublicKeyLength());
    domain.GenerateKeyPair(rng, priv, pub);
}

using KeyAgreement = CryptoPP::DH;

unsigned int alias_and_auto(CryptoPP::RandomNumberGenerator& rng)
{
    auto dh = KeyAgreement(rng, 2048);
    return dh.AgreedValueLength();
}

std::unique_ptr<CryptoPP::DH> heap_owned(CryptoPP::RandomNumberGenerator& rng)
{
    return std::make_unique<CryptoPP::DH>(rng, kModulusBits);
}

namespace app
{
using namespace CryptoPP;

unsigned int unqualified_using_ns()
{
    AutoSeededRandomPool rng;
    DH dh;
    dh.AccessGroupParameters().GenerateRandomWithKeySize(rng, 2048);
    return dh.PublicKeyLength();
}
}

bool unified_dh2(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::SecByteBlock& peerStatic,
                 const CryptoPP::SecByteBlock& peerEphemeral)
{
    CryptoPP::DH dh(rng, 2048);
    CryptoPP::DH2 dh2(dh);
    CryptoPP::SecByteBlock sPriv(dh2.StaticPrivateKeyLength()), sPub(dh2.StaticPublicKeyLength());
    CryptoPP::SecByteBlock ePriv(dh2.EphemeralPrivateKeyLength()), ePub(dh2.EphemeralPublicKeyLength());
    dh2.GenerateStaticKeyPair(rng, sPriv, sPub);
    dh2.GenerateEphemeralKeyPair(rng, ePriv, ePub);
    CryptoPP::SecByteBlock shared(dh2.AgreedValueLength());
    return dh2.Agree(shared, sPriv, ePriv, peerStatic, peerEphemeral);
}

unsigned int mqv(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::MQV mqv(rng, 2048);
    return mqv.AgreedValueLength();
}

unsigned int hmqv(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::HMQV hmqv(rng, 2048);
    return hmqv.AgreedValueLength();
}

unsigned int fhmqv_sha256(CryptoPP::RandomNumberGenerator& rng)
{
    using Fhmqv256 = CryptoPP::FHMQV_Domain<CryptoPP::DL_GroupParameters_GFP_DefaultSafePrime,
                                            CryptoPP::DL_GroupParameters_GFP_DefaultSafePrime::DefaultCofactorOption,
                                            CryptoPP::SHA256>;
    Fhmqv256 fhmqv(rng, 2048);
    return fhmqv.AgreedValueLength();
}
