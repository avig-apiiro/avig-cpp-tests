// Botan 3.x (checked 3.14.1) RSA. RSA is named by (a) the key classes Botan::RSA_PrivateKey / Botan::RSA_PublicKey,
// (b) the algorithm-name string "RSA" passed to Botan::create_private_key (exact, case-sensitive), or (c) an RSA-only
// padding string passed to the algorithm-agnostic operation classes PK_Signer / PK_Verifier / PK_Encryptor_EME /
// PK_Decryptor_EME. Padding strings (case-sensitive):
//   encryption: "OAEP(<hash>)" "OAEP(<hash>,MGF1(<hash>))" "OAEP(<hash>,MGF1,<label>)", aliases "EME-OAEP(...)" "EME1(...)";
//               "PKCS1v15" / "EME-PKCS1-v1_5"; "Raw". These are also accepted by ElGamal keys (rare): RSA is certain only
//               when the key object is an RSA type in the same function; otherwise report RSA (ElGamal is negligible).
//   signature : "PSS(<hash>)" "PSS(<hash>,MGF1,<salt>)" "PSS_Raw(<hash>)", aliases "PSSR" "EMSA-PSS" "PSS-MGF1" "EMSA4";
//               "PKCS1v15(<hash>)" "PKCS1v15(Raw[,<hash>])", aliases "EMSA_PKCS1" "EMSA-PKCS1-v1_5" "EMSA3";
//               "X9.31(<hash>)" aliases "EMSA_X931" "EMSA2"; "ISO_9796_DS2(<hash>[,imp|exp[,salt]])" "ISO_9796_DS3(...)".
//               All of these are RSA-only. "EMSA1(<hash>)" and a bare "<hash>" ("SHA-256") are DSA/ECDSA - NOT RSA.
// 3.14 also has an options builder: PK_Signature_Options().with_padding("PSS").with_hash("SHA-256") and
// PK_Encryption_Options().with_padding("OAEP").with_hash("SHA-256") (padding names "PSS" "PKCS1v15" "X9.31"
// "ISO_9796_DS2" "ISO_9796_DS3" "PSS_Raw" "Raw" / "OAEP" "PKCS1v15" "Raw").
// Expected EncryptionAlgorithm usages:
//   RSA | keygen_class             | Botan::RSA_PrivateKey(rng, 3072)                  | CryptoFunction=keygen KeyLength=3072 (ctor arg 2)
//   RSA | keygen_factory           | Botan::create_private_key arg 1 "RSA", arg 3 "4096" | CryptoFunction=keygen KeyLength=4096 (string; default 3072 when "")
//   RSA | keygen_factory_default   | Botan::create_private_key arg 1 "RSA"             | CryptoFunction=keygen KeyLength=3072 (library default, params omitted)
//   RSA | load_components          | Botan::RSA_PublicKey(n, e)                        | key load
//   RSA | load_der_typed           | Botan::RSA_PrivateKey(alg_id, key_bits)           | key load
//   RSA | load_der_typed           | dynamic_cast<const Botan::RSA_PrivateKey*>        | key load (type reference)
//   RSA | encrypt_oaep             | Botan::PK_Encryptor_EME arg 3 "OAEP(SHA-256)"     | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | decrypt_oaep_alias       | Botan::PK_Decryptor_EME arg 3 "EME1(SHA-1)"       | CryptoFunction=decrypt Padding=OAEPWithSHA-1AndMGF1Padding (Botan 2 alias, still accepted)
//   RSA | decrypt_oaep_mgf         | Botan::PK_Decryptor_EME arg 3 "OAEP(SHA-384,MGF1(SHA-1))" | CryptoFunction=decrypt Padding=OAEPWithSHA-384AndMGF1Padding
//   RSA | encrypt_pkcs1            | Botan::PK_Encryptor_EME arg 3 "PKCS1v15"          | CryptoFunction=encrypt Padding=PKCS1Padding
//   RSA | encrypt_raw              | Botan::PK_Encryptor_EME arg 3 "Raw"               | CryptoFunction=encrypt Padding=NoPadding (RSA only if the key is RSA_PublicKey; here it is)
//   RSA | encrypt_options          | Botan::PK_Encryption_Options with_padding "OAEP" with_hash "SHA-512" | CryptoFunction=encrypt Padding=OAEPWithSHA-512AndMGF1Padding
// Expected DigitalSignature usages:
//   RSA | sign_pss                 | Botan::PK_Signer arg 3 "PSS(SHA-256)"             | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | verify_pss_alias         | Botan::PK_Verifier arg 2 "EMSA4(SHA-512)"         | CryptoFunction=verify Padding=PSS SignatureSpec=SHA512withRSA/PSS
//   RSA | sign_pkcs1               | Botan::PK_Signer arg 3 "PKCS1v15(SHA-256)"        | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | verify_pkcs1_alias       | Botan::PK_Verifier arg 2 "EMSA3(SHA-1)"           | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA1withRSA
//   RSA | sign_x931                | Botan::PK_Signer arg 3 "X9.31(SHA-256)"           | CryptoFunction=sign SignatureSpec=SHA256withRSA (X9.31 padding)
//   RSA | sign_options             | Botan::PK_Signature_Options with_padding "PSS" with_hash "SHA-384" | CryptoFunction=sign Padding=PSS SignatureSpec=SHA384withRSA/PSS
//   RSA | sign_owned               | std::unique_ptr<Botan::PK_Signer> make_unique(..., kSigPadding = "PSS(SHA-256)") | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS (string via constexpr)
// Expected NOT detected:
//   Botan::AutoSeeded_RNG, Botan::PK_Signer/PK_Verifier/PK_Encryptor_EME without an RSA padding string or RSA key in scope | agnostic
//   Botan::PKCS8::load_key / Botan::X509::load_key (load_generic)                    | any key type
//   key->algo_name() == "RSA" (load_generic)                                          | a type test, not a use (optional)

#include <botan/asn1_obj.h>
#include <botan/auto_rng.h>
#include <botan/bigint.h>
#include <botan/data_src.h>
#include <botan/pk_algs.h>
#include <botan/pk_options.h>
#include <botan/pkcs8.h>
#include <botan/pubkey.h>
#include <botan/rsa.h>

#include <memory>
#include <span>
#include <string>
#include <vector>

std::unique_ptr<Botan::RSA_PrivateKey> keygen_class(Botan::RandomNumberGenerator& rng)
{
    return std::make_unique<Botan::RSA_PrivateKey>(rng, 3072);
}

std::unique_ptr<Botan::Private_Key> keygen_factory(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("RSA", rng, "4096");
}

std::unique_ptr<Botan::Private_Key> keygen_factory_default(Botan::RandomNumberGenerator& rng)
{
    return Botan::create_private_key("RSA", rng);
}

Botan::RSA_PublicKey load_components(const Botan::BigInt& n, const Botan::BigInt& e)
{
    return Botan::RSA_PublicKey(n, e);
}

size_t load_der_typed(const Botan::AlgorithmIdentifier& alg_id, std::span<const uint8_t> key_bits, const Botan::Private_Key& other)
{
    Botan::RSA_PrivateKey priv(alg_id, key_bits);
    const auto* as_rsa = dynamic_cast<const Botan::RSA_PrivateKey*>(&other);
    return priv.key_length() + (as_rsa != nullptr ? 1 : 0);
}

std::vector<uint8_t> encrypt_oaep(const Botan::RSA_PublicKey& pub, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Encryptor_EME enc(pub, rng, "OAEP(SHA-256)");
    return enc.encrypt(msg, rng);
}

Botan::secure_vector<uint8_t> decrypt_oaep_alias(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> ct)
{
    Botan::PK_Decryptor_EME dec(priv, rng, "EME1(SHA-1)");
    return dec.decrypt(ct);
}

Botan::secure_vector<uint8_t> decrypt_oaep_mgf(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> ct)
{
    Botan::PK_Decryptor_EME dec(priv, rng, "OAEP(SHA-384,MGF1(SHA-1))");
    return dec.decrypt(ct);
}

std::vector<uint8_t> encrypt_pkcs1(const Botan::Public_Key& pub, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Encryptor_EME enc(pub, rng, "PKCS1v15");
    return enc.encrypt(msg, rng);
}

std::vector<uint8_t> encrypt_raw(const Botan::RSA_PublicKey& pub, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Encryptor_EME enc(pub, rng, "Raw");
    return enc.encrypt(msg, rng);
}

std::vector<uint8_t> encrypt_options(const Botan::Public_Key& pub, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Encryptor_EME enc(pub, rng, Botan::PK_Encryption_Options().with_padding("OAEP").with_hash("SHA-512"));
    return enc.encrypt(msg, rng);
}

std::vector<uint8_t> sign_pss(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Signer signer(priv, rng, "PSS(SHA-256)");
    return signer.sign_message(msg, rng);
}

bool verify_pss_alias(const Botan::Public_Key& pub, std::span<const uint8_t> msg, std::span<const uint8_t> sig)
{
    Botan::PK_Verifier verifier(pub, "EMSA4(SHA-512)");
    return verifier.verify_message(msg, sig);
}

std::vector<uint8_t> sign_pkcs1(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Signer signer(priv, rng, "PKCS1v15(SHA-256)");
    return signer.sign_message(msg, rng);
}

bool verify_pkcs1_alias(const Botan::Public_Key& pub, std::span<const uint8_t> msg, std::span<const uint8_t> sig)
{
    Botan::PK_Verifier verifier(pub, "EMSA3(SHA-1)");
    return verifier.verify_message(msg, sig);
}

std::vector<uint8_t> sign_x931(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Signer signer(priv, rng, "X9.31(SHA-256)");
    return signer.sign_message(msg, rng);
}

std::vector<uint8_t> sign_options(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, std::span<const uint8_t> msg)
{
    Botan::PK_Signer signer(priv, rng, Botan::PK_Signature_Options().with_padding("PSS").with_hash("SHA-384"));
    return signer.sign_message(msg, rng);
}

namespace app
{
constexpr const char* kSigPadding = "PSS(SHA-256)";

std::unique_ptr<Botan::PK_Signer> sign_owned(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng)
{
    auto signer = std::make_unique<Botan::PK_Signer>(priv, rng, kSigPadding);
    return signer;
}
} // namespace app

bool load_generic(Botan::DataSource& source)
{
    auto key = Botan::PKCS8::load_key(source);
    return key->algo_name() == "RSA";
}
