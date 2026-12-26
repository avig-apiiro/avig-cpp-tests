// False-positive traps for the DH label in Botan code.
// Expected EncryptionAlgorithm usages:
//   (none for DH)
// Expected NOT detected:
//   ecdh_key: Botan::ECDH_PrivateKey / Botan::EC_Group::from_name("secp256r1")   | ECDH -> EC; class name contains "DH"
//   x25519_key: Botan::X25519_PrivateKey                                        | XDH -> EC
//   factory_ecdh: Botan::create_private_key("ECDH", rng, "secp384r1")          | ECDH -> EC ("ECDH" contains "DH": match the whole string)
//   dsa_group: Botan::DSA_PrivateKey with DL_Group::from_name("dsa/botan/2048")| DSA uses DL_Group too
//   elgamal_modp: Botan::ElGamal_PrivateKey with DL_Group::from_name("modp/ietf/2048") | ElGamal over a MODP group: the group name alone is not DH
//   tls_ffdhe: Botan::TLS::Group_Params_Code::FFDHE_2048                       | TLS group (Types Tls), not a DH key
//   tls_policy_text: "key_exchange_groups = ffdhe/ietf/2048 x25519"            | TLS policy text: same string as the DL_Group name

#include <botan/dl_group.h>
#include <botan/dsa.h>
#include <botan/ec_group.h>
#include <botan/ecdh.h>
#include <botan/elgamal.h>
#include <botan/pk_algs.h>
#include <botan/tls_algos.h>
#include <botan/tls_policy.h>
#include <botan/x25519.h>

#include <memory>
#include <sstream>

Botan::ECDH_PrivateKey ecdh_key(Botan::RandomNumberGenerator& rng)
{
    return Botan::ECDH_PrivateKey(rng, Botan::EC_Group::from_name("secp256r1"));
}

Botan::X25519_PrivateKey x25519_key(Botan::RandomNumberGenerator& rng)
{
    return Botan::X25519_PrivateKey(rng);
}

std::unique_ptr<Botan::Private_Key> factory_ecdh(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("ECDH", rng, "secp384r1");
}

Botan::DSA_PrivateKey dsa_group(Botan::RandomNumberGenerator& rng)
{
    return Botan::DSA_PrivateKey(rng, Botan::DL_Group::from_name("dsa/botan/2048"));
}

Botan::ElGamal_PrivateKey elgamal_modp(Botan::RandomNumberGenerator& rng)
{
    return Botan::ElGamal_PrivateKey(rng, Botan::DL_Group::from_name("modp/ietf/2048"));
}

Botan::TLS::Group_Params tls_ffdhe()
{
    return Botan::TLS::Group_Params(Botan::TLS::Group_Params_Code::FFDHE_2048);
}

std::unique_ptr<Botan::TLS::Text_Policy> tls_policy_text()
{
    std::istringstream in("key_exchange_groups = ffdhe/ietf/2048 x25519\n");
    return std::make_unique<Botan::TLS::Text_Policy>(in);
}
