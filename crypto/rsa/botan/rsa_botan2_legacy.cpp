// Botan 2.19 (EOL, still common in distro-packaged code). Same class names as Botan 3 (Botan::RSA_PrivateKey,
// Botan::RSA_PublicKey, Botan::create_private_key("RSA", ...)), but padding strings are usually the old EME/EMSA names:
//   encryption "EME1(<hash>)" "EME-OAEP(<hash>)" "OAEP(<hash>)" "EME-PKCS1-v1_5" "PKCS1v15" "Raw"
//   signature  "EMSA4(<hash>)" "EMSA-PSS(<hash>)" "PSSR(<hash>)" "PSS(<hash>)" "PSS-MGF1(<hash>)" "PSSR_Raw(<hash>)" "PSS_Raw(<hash>)"
//              "EMSA3(<hash>)" "EMSA_PKCS1(<hash>)" "EMSA-PKCS1-v1_5(<hash>)" "PKCS1v15(<hash>)"
//              "EMSA2(<hash>)" "EMSA_X931(<hash>)" "X9.31(<hash>)" "ISO_9796_DS2(...)" "ISO_9796_DS3(...)"
//   (verified against Botan 2.19.5 src/lib/pk_pad/eme.cpp and emsa.cpp). "EMSA1(<hash>)" is DSA/ECDSA, not RSA.
// Expected EncryptionAlgorithm usages:
//   RSA | b2_keygen                | Botan::RSA_PrivateKey(rng, 2048)                  | CryptoFunction=keygen KeyLength=2048
//   RSA | b2_encrypt_eme1          | Botan::PK_Encryptor_EME arg 3 "EME1(SHA-256)"     | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | b2_decrypt_pkcs1         | Botan::PK_Decryptor_EME arg 3 "EME-PKCS1-v1_5"    | CryptoFunction=decrypt Padding=PKCS1Padding
// Expected DigitalSignature usages:
//   RSA | b2_sign_emsa4            | Botan::PK_Signer arg 3 "EMSA4(SHA-256)"           | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | b2_verify_emsa3          | Botan::PK_Verifier arg 2 "EMSA3(SHA-256)"         | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | b2_verify_emsa_pkcs1     | Botan::PK_Verifier arg 2 "EMSA_PKCS1(SHA-1)"      | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA1withRSA
// Expected NOT detected:
//   Botan::AutoSeeded_RNG | plumbing

#include <botan/auto_rng.h>
#include <botan/pubkey.h>
#include <botan/rsa.h>

#include <memory>
#include <vector>

std::unique_ptr<Botan::RSA_PrivateKey> b2_keygen(Botan::RandomNumberGenerator& rng)
{
    return std::unique_ptr<Botan::RSA_PrivateKey>(new Botan::RSA_PrivateKey(rng, 2048));
}

std::vector<uint8_t> b2_encrypt_eme1(const Botan::Public_Key& pub, Botan::RandomNumberGenerator& rng, const std::vector<uint8_t>& msg)
{
    Botan::PK_Encryptor_EME enc(pub, rng, "EME1(SHA-256)");
    return enc.encrypt(msg, rng);
}

Botan::secure_vector<uint8_t> b2_decrypt_pkcs1(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, const std::vector<uint8_t>& ct)
{
    Botan::PK_Decryptor_EME dec(priv, rng, "EME-PKCS1-v1_5");
    return dec.decrypt(ct);
}

std::vector<uint8_t> b2_sign_emsa4(const Botan::Private_Key& priv, Botan::RandomNumberGenerator& rng, const std::vector<uint8_t>& msg)
{
    Botan::PK_Signer signer(priv, rng, "EMSA4(SHA-256)");
    return signer.sign_message(msg, rng);
}

bool b2_verify_emsa3(const Botan::Public_Key& pub, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig)
{
    Botan::PK_Verifier verifier(pub, "EMSA3(SHA-256)");
    return verifier.verify_message(msg, sig);
}

bool b2_verify_emsa_pkcs1(const Botan::Public_Key& pub, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig)
{
    Botan::PK_Verifier verifier(pub, "EMSA_PKCS1(SHA-1)");
    return verifier.verify_message(msg, sig);
}
