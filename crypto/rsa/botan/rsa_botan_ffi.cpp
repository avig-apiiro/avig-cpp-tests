// Botan C FFI (botan/ffi.h), used from C, C++ and language bindings. RSA in the function name for keygen/loading
// (botan_privkey_create_rsa, botan_privkey_load_rsa[_pkcs1], botan_pubkey_load_rsa[_pkcs1], botan_*_rsa_get_*), or as the
// algorithm-name string "RSA" in botan_privkey_create; the padding string of botan_pk_op_*_create uses the same grammar as
// the C++ API ("OAEP(SHA-256)", "PSS(SHA-256)", "PKCS1v15(SHA-256)", "EMSA4(...)" ...). KeyLength: arg 3 of
// botan_privkey_create_rsa (size_t), or arg 3 string of botan_privkey_create ("2048").
// Expected EncryptionAlgorithm usages:
//   RSA | ffi_keygen_rsa           | botan_privkey_create_rsa (deprecated in 3.x: "Use botan_privkey_create") | CryptoFunction=keygen KeyLength=2048 (arg 3)
//   RSA | ffi_keygen_generic       | botan_privkey_create arg 2 "RSA" arg 3 "3072"   | CryptoFunction=keygen KeyLength=3072
//   RSA | ffi_load_components      | botan_pubkey_load_rsa                            | key load
//   RSA | ffi_load_pkcs1           | botan_privkey_load_rsa_pkcs1                     | key load
//   RSA | ffi_load_pkcs1           | botan_pubkey_load_rsa_pkcs1 (FFI 3.11+)          | key load
//   RSA | ffi_load_pkcs1           | botan_privkey_rsa_get_n (deprecated in 3.x: "Use botan_privkey_get_field", which is generic) | key access
//   RSA | ffi_encrypt_oaep         | botan_pk_op_encrypt_create arg 3 "OAEP(SHA-256)" | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | ffi_decrypt_pkcs1        | botan_pk_op_decrypt_create arg 3 "PKCS1v15"      | CryptoFunction=decrypt Padding=PKCS1Padding
// Expected DigitalSignature usages:
//   RSA | ffi_sign_pss             | botan_pk_op_sign_create arg 3 "PSS(SHA-256)"     | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | ffi_verify_pkcs1         | botan_pk_op_verify_create arg 3 "PKCS1v15(SHA-512)" | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA512withRSA
// Expected NOT detected:
//   botan_privkey_create arg 2 "ECDSA" / "Ed25519" (ffi_not_rsa)          | other algorithms
//   botan_pk_op_sign_create arg 3 "SHA-256" / "EMSA1(SHA-256)" (ffi_not_rsa) | ECDSA/DSA hash spec, not RSA
//   botan_privkey_load (generic)                                             | any key type

#include <botan/ffi.h>

#include <cstdint>
#include <vector>

botan_privkey_t ffi_keygen_rsa(botan_rng_t rng)
{
    botan_privkey_t key = nullptr;
    botan_privkey_create_rsa(&key, rng, 2048);
    return key;
}

botan_privkey_t ffi_keygen_generic(botan_rng_t rng)
{
    botan_privkey_t key = nullptr;
    botan_privkey_create(&key, "RSA", "3072", rng);
    return key;
}

botan_pubkey_t ffi_load_components(botan_mp_t n, botan_mp_t e)
{
    botan_pubkey_t pub = nullptr;
    botan_pubkey_load_rsa(&pub, n, e);
    return pub;
}

botan_privkey_t ffi_load_pkcs1(const std::vector<uint8_t>& priv_der, const std::vector<uint8_t>& pub_der, botan_mp_t n)
{
    botan_privkey_t priv = nullptr;
    botan_privkey_load_rsa_pkcs1(&priv, priv_der.data(), priv_der.size());
    botan_pubkey_t pub = nullptr;
    botan_pubkey_load_rsa_pkcs1(&pub, pub_der.data(), pub_der.size());
    botan_privkey_rsa_get_n(n, priv);
    botan_pubkey_destroy(pub);
    return priv;
}

std::vector<uint8_t> ffi_encrypt_oaep(botan_pubkey_t pub, botan_rng_t rng, const std::vector<uint8_t>& msg)
{
    botan_pk_op_encrypt_t op = nullptr;
    botan_pk_op_encrypt_create(&op, pub, "OAEP(SHA-256)", 0);
    size_t out_len = 0;
    botan_pk_op_encrypt_output_length(op, msg.size(), &out_len);
    std::vector<uint8_t> out(out_len);
    botan_pk_op_encrypt(op, rng, out.data(), &out_len, msg.data(), msg.size());
    botan_pk_op_encrypt_destroy(op);
    return out;
}

std::vector<uint8_t> ffi_decrypt_pkcs1(botan_privkey_t priv, const std::vector<uint8_t>& ct)
{
    botan_pk_op_decrypt_t op = nullptr;
    botan_pk_op_decrypt_create(&op, priv, "PKCS1v15", 0);
    size_t out_len = ct.size();
    std::vector<uint8_t> out(out_len);
    botan_pk_op_decrypt(op, out.data(), &out_len, ct.data(), ct.size());
    botan_pk_op_decrypt_destroy(op);
    return out;
}

std::vector<uint8_t> ffi_sign_pss(botan_privkey_t priv, botan_rng_t rng, const std::vector<uint8_t>& msg)
{
    botan_pk_op_sign_t op = nullptr;
    botan_pk_op_sign_create(&op, priv, "PSS(SHA-256)", 0);
    botan_pk_op_sign_update(op, msg.data(), msg.size());
    size_t sig_len = 0;
    botan_pk_op_sign_output_length(op, &sig_len);
    std::vector<uint8_t> sig(sig_len);
    botan_pk_op_sign_finish(op, rng, sig.data(), &sig_len);
    botan_pk_op_sign_destroy(op);
    return sig;
}

bool ffi_verify_pkcs1(botan_pubkey_t pub, const std::vector<uint8_t>& msg, const std::vector<uint8_t>& sig)
{
    botan_pk_op_verify_t op = nullptr;
    botan_pk_op_verify_create(&op, pub, "PKCS1v15(SHA-512)", 0);
    botan_pk_op_verify_update(op, msg.data(), msg.size());
    bool ok = botan_pk_op_verify_finish(op, sig.data(), sig.size()) == 0;
    botan_pk_op_verify_destroy(op);
    return ok;
}

void ffi_not_rsa(botan_rng_t rng, const std::vector<uint8_t>& der)
{
    botan_privkey_t ec = nullptr;
    botan_privkey_create(&ec, "ECDSA", "secp256r1", rng);
    botan_privkey_t ed = nullptr;
    botan_privkey_create(&ed, "Ed25519", "", rng);
    botan_pk_op_sign_t op1 = nullptr;
    botan_pk_op_sign_create(&op1, ec, "SHA-256", 0);
    botan_pk_op_sign_t op2 = nullptr;
    botan_pk_op_sign_create(&op2, ec, "EMSA1(SHA-256)", 0);
    botan_privkey_t loaded = nullptr;
    botan_privkey_load(&loaded, rng, der.data(), der.size(), nullptr);
    botan_pk_op_sign_destroy(op1);
    botan_pk_op_sign_destroy(op2);
    botan_privkey_destroy(ec);
    botan_privkey_destroy(ed);
    botan_privkey_destroy(loaded);
}
