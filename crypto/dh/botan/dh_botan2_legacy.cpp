// Botan 2.19 (EOL) finite-field Diffie-Hellman. Same classes as Botan 3 (Botan::DH_PrivateKey / DH_PublicKey in
// botan/dh.h), but the group is usually built with the DL_Group(std::string) constructor, which Botan 3 deprecates in
// favour of DL_Group::from_name. Group names are the same case-sensitive strings ("modp/ietf/2048", "ffdhe/ietf/2048").
// Build with -std=c++17 against botan-2.
// Expected EncryptionAlgorithm usages:
//   DH | keygen_modp            | Botan::DH_PrivateKey ctor (rng, group)                 | CryptoFunction=keygen
//   DH | keygen_modp            | Botan::DL_Group ctor "modp/ietf/2048"                  | KeyLength=2048
//   DH | agree_raw              | Botan::DH_PrivateKey (parameter type)                  | CryptoFunction=keyagree
//   DH | keygen_generated_group | Botan::DH_PrivateKey with DL_Group(rng, Strong, 2048)  | KeyLength=2048 (DL_Group::Strong safe prime)
// Expected NOT detected:
//   Botan::PK_Key_Agreement("Raw") / derive_key | generic

#include <botan/auto_rng.h>
#include <botan/dh.h>
#include <botan/dl_group.h>
#include <botan/pubkey.h>

#include <vector>

Botan::DH_PrivateKey keygen_modp(Botan::RandomNumberGenerator& rng)
{
    Botan::DL_Group group("modp/ietf/2048");
    return Botan::DH_PrivateKey(rng, group);
}

Botan::SymmetricKey agree_raw(const Botan::DH_PrivateKey& own, Botan::RandomNumberGenerator& rng,
                              const std::vector<uint8_t>& peerPublic)
{
    Botan::PK_Key_Agreement ka(own, rng, "Raw");
    return ka.derive_key(0, peerPublic);
}

Botan::DH_PrivateKey keygen_generated_group(Botan::RandomNumberGenerator& rng)
{
    Botan::DL_Group group(rng, Botan::DL_Group::Strong, 2048);
    return Botan::DH_PrivateKey(rng, group);
}
