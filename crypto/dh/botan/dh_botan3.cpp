// Botan 3.x finite-field Diffie-Hellman. DH is named by the key class (Botan::DH_PrivateKey / DH_PublicKey, header
// botan/dh.h) or by the algorithm-name string "DH" (exact, case-sensitive) passed to Botan::create_private_key
// (botan/pk_algs.h). The group is a Botan::DL_Group (botan/dl_group.h) built from a case-sensitive name:
// "ffdhe/ietf/{2048,3072,4096,6144,8192}" (RFC 7919), "modp/ietf/{1024,1536,2048,3072,4096,6144,8192}" (RFC 2409/3526),
// "modp/srp/*" (RFC 5054 SRP groups). The number in the name is the KeyLength.
// create_private_key("DH", rng) with no group defaults to "modp/ietf/2048".
// PK_Key_Agreement (botan/pubkey.h) is GENERIC (ECDH, X25519, X448 too): only the key's type makes it DH.
// Expected EncryptionAlgorithm usages:
//   DH | keygen_ffdhe            | Botan::DH_PrivateKey ctor (rng, group)                    | CryptoFunction=keygen
//   DH | keygen_ffdhe            | Botan::DL_Group::from_name "ffdhe/ietf/2048"              | KeyLength=2048 (group name; only DH because it feeds a DH key)
//   DH | agree                   | Botan::DH_PrivateKey (parameter type)                     | CryptoFunction=keyagree
//   DH | factory_by_name         | Botan::create_private_key arg 1 "DH" arg 3 "modp/ietf/3072" | CryptoFunction=keygen KeyLength=3072
//   DH | factory_default_group   | Botan::create_private_key arg 1 "DH"                     | CryptoFunction=keygen (KeyLength=2048 by library default)
//   DH | from_pg                 | Botan::DH_PublicKey ctor (group, y) / DL_Group(p, g)      | (KeyLength not static)
//   DH | owned_and_auto          | std::make_unique<Botan::DH_PrivateKey>(rng, group)        | CryptoFunction=keygen KeyLength=kGroup ("ffdhe/ietf/4096")
//   DH | alias                   | using DhKey = Botan::DH_PrivateKey                        | CryptoFunction=keygen KeyLength=8192
//   DH | srp_group               | Botan::DH_PrivateKey with DL_Group::from_name "modp/srp/2048" | KeyLength=2048
// Expected NOT detected:
//   Botan::PK_Key_Agreement / derive_key | generic key agreement, algorithm comes from the key
//   Botan::AutoSeeded_RNG / BigInt      | generic
//   Botan::DL_Group::from_name alone    | DL_Group also backs DSA and ElGamal (see not_dh.cpp)

#include <botan/auto_rng.h>
#include <botan/bigint.h>
#include <botan/dh.h>
#include <botan/dl_group.h>
#include <botan/pk_algs.h>
#include <botan/pubkey.h>

#include <memory>
#include <span>
#include <string_view>
#include <vector>

namespace
{
constexpr std::string_view kGroup = "ffdhe/ietf/4096";
}

Botan::DH_PrivateKey keygen_ffdhe(Botan::RandomNumberGenerator& rng)
{
    const auto group = Botan::DL_Group::from_name("ffdhe/ietf/2048");
    return Botan::DH_PrivateKey(rng, group);
}

Botan::secure_vector<uint8_t> agree(const Botan::DH_PrivateKey& own, Botan::RandomNumberGenerator& rng,
                                    std::span<const uint8_t> peerPublic)
{
    Botan::PK_Key_Agreement ka(own, rng, "KDF2(SHA-256)");
    return ka.derive_key(32, peerPublic).bits_of();
}

std::unique_ptr<Botan::Private_Key> factory_by_name(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("DH", rng, "modp/ietf/3072");
}

std::unique_ptr<Botan::Private_Key> factory_default_group(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("DH", rng);
}

Botan::DH_PublicKey from_pg(const Botan::BigInt& p, const Botan::BigInt& g, const Botan::BigInt& y)
{
    const Botan::DL_Group group(p, g);
    return Botan::DH_PublicKey(group, y);
}

std::vector<uint8_t> owned_and_auto()
{
    Botan::AutoSeeded_RNG rng;
    auto key = std::make_unique<Botan::DH_PrivateKey>(rng, Botan::DL_Group::from_name(kGroup));
    return key->public_value();
}

using DhKey = Botan::DH_PrivateKey;

std::vector<uint8_t> alias(Botan::RandomNumberGenerator& rng)
{
    DhKey key(rng, Botan::DL_Group::from_name("ffdhe/ietf/8192"));
    return key.public_value();
}

std::vector<uint8_t> srp_group(Botan::RandomNumberGenerator& rng)
{
    Botan::DH_PrivateKey key(rng, Botan::DL_Group::from_name("modp/srp/2048"));
    return key.public_value();
}
