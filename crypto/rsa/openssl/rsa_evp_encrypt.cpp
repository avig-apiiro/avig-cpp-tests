// OpenSSL 3.x EVP RSA encryption / decryption. EVP_PKEY_encrypt / EVP_PKEY_decrypt are algorithm-agnostic (they also
// drive SM2 encryption). RSA is named by the RSA-only padding setters (EVP_PKEY_CTX_set_rsa_padding, *_rsa_oaep_md*,
// *_rsa_mgf1_md*, set0_rsa_oaep_label), by the RSA_*_PADDING constants, by OSSL_PKEY_RSA_PAD_MODE_* / the pad-mode
// strings "oaep" "pkcs1" "none", or by the provider name "RSA" in EVP_ASYM_CIPHER_fetch / EVP_KEM_fetch.
// OAEP digest default is SHA-1 for both OAEP and MGF1 when no *_oaep_md call is made.
// Expected EncryptionAlgorithm usages:
//   RSA | encrypt_oaep_sha256      | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_OAEP_PADDING   | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding (digest from the oaep_md call below)
//   RSA | encrypt_oaep_sha256      | EVP_PKEY_CTX_set_rsa_oaep_md arg 2 EVP_sha256()             | (OAEP digest SHA-256)
//   RSA | encrypt_oaep_sha256      | EVP_PKEY_CTX_set_rsa_mgf1_md arg 2 EVP_sha256()             | (MGF1 digest SHA-256)
//   RSA | decrypt_oaep_named_md    | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_OAEP_PADDING   | CryptoFunction=decrypt Padding=OAEPWithSHA-384AndMGF1Padding
//   RSA | decrypt_oaep_named_md    | EVP_PKEY_CTX_set_rsa_oaep_md_name arg 2 "SHA384"            | (OAEP digest by name)
//   RSA | decrypt_oaep_named_md    | EVP_PKEY_CTX_set0_rsa_oaep_label                            | (OAEP label; RSA-only)
//   RSA | encrypt_oaep_default     | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_OAEP_PADDING   | CryptoFunction=encrypt Padding=OAEPPadding (SHA-1 default; no md call)
//   RSA | encrypt_pkcs1            | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_PADDING        | CryptoFunction=encrypt Padding=PKCS1Padding
//   RSA | decrypt_raw              | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_NO_PADDING           | CryptoFunction=decrypt Padding=NoPadding
//   RSA | encrypt_params           | OSSL_PARAM_construct_utf8_string OSSL_PKEY_RSA_PAD_MODE_OAEP | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding (with OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST "SHA256")
//   RSA | encrypt_params_literal   | OSSL_PARAM_construct_utf8_string "pad-mode" = "oaep"        | CryptoFunction=encrypt Padding=OAEPPadding (string literals instead of macros)
//   RSA | encrypt_ctrl_str         | EVP_PKEY_CTX_ctrl_str arg 2 "rsa_padding_mode" arg 3 "oaep" | CryptoFunction=encrypt Padding=OAEPWithSHA-512AndMGF1Padding
//   RSA | encrypt_ctrl_str         | EVP_PKEY_CTX_ctrl_str arg 2 "rsa_oaep_md" arg 3 "sha512"    | (OAEP digest)
//   RSA | encrypt_fetched_cipher   | EVP_ASYM_CIPHER_fetch arg 2 "RSA"                           | CryptoFunction=encrypt
//   RSA | kem_rsasve               | EVP_KEM_fetch arg 2 "RSA"                                   | CryptoFunction=encapsulate (RSASVE, SP 800-56B)
//   RSA | kem_rsasve               | EVP_PKEY_CTX_set_kem_op arg 2 OSSL_KEM_PARAM_OPERATION_RSASVE | ("RSASVE" names RSA)
//   RSA | padding_setter_ptr       | EVP_PKEY_CTX_set_rsa_padding (function pointer, no call)   | Padding unknown (identifier reference)
// Expected NOT detected:
//   EVP_PKEY_CTX_new(pkey, NULL) + EVP_PKEY_encrypt_init/EVP_PKEY_encrypt only (encrypt_generic) | key type unknown statically; could be SM2
//   EVP_SealInit / EVP_OpenInit (envelope_generic) | wraps the session key with whatever EVP_PKEY is given; RSA not named
//   EVP_PKEY_CTX_new_from_pkey | key type unknown

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <cstring>
#include <vector>

using Bytes = std::vector<unsigned char>;

static Bytes run_encrypt(EVP_PKEY_CTX* ctx, const Bytes& in)
{
    size_t out_len = 0;
    EVP_PKEY_encrypt(ctx, nullptr, &out_len, in.data(), in.size());
    Bytes out(out_len);
    EVP_PKEY_encrypt(ctx, out.data(), &out_len, in.data(), in.size());
    out.resize(out_len);
    return out;
}

Bytes encrypt_oaep_sha256(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256());
    EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256());
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes decrypt_oaep_named_md(EVP_PKEY* priv, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr);
    EVP_PKEY_decrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx, "SHA384", nullptr);
    auto* label = static_cast<unsigned char*>(OPENSSL_malloc(5));
    std::memcpy(label, "label", 5);
    EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, label, 5);
    size_t out_len = 0;
    EVP_PKEY_decrypt(ctx, nullptr, &out_len, in.data(), in.size());
    Bytes out(out_len);
    EVP_PKEY_decrypt(ctx, out.data(), &out_len, in.data(), in.size());
    out.resize(out_len);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes encrypt_oaep_default(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING);
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes encrypt_pkcs1(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes decrypt_raw(EVP_PKEY* priv, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
    EVP_PKEY_decrypt_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING);
    size_t out_len = in.size();
    Bytes out(out_len);
    EVP_PKEY_decrypt(ctx, out.data(), &out_len, in.data(), in.size());
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes encrypt_params(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pub, nullptr);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_PAD_MODE, const_cast<char*>(OSSL_PKEY_RSA_PAD_MODE_OAEP), 0),
        OSSL_PARAM_construct_utf8_string(OSSL_ASYM_CIPHER_PARAM_OAEP_DIGEST, const_cast<char*>("SHA256"), 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_encrypt_init_ex(ctx, params);
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes encrypt_params_literal(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pub, nullptr);
    char pad_mode[] = "oaep";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string("pad-mode", pad_mode, 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_PKEY_encrypt_init_ex(ctx, params);
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes encrypt_ctrl_str(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    EVP_PKEY_CTX_ctrl_str(ctx, "rsa_padding_mode", "oaep");
    EVP_PKEY_CTX_ctrl_str(ctx, "rsa_oaep_md", "sha512");
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

Bytes encrypt_fetched_cipher(EVP_PKEY* pub, const Bytes& in)
{
    EVP_ASYM_CIPHER* rsa_cipher = EVP_ASYM_CIPHER_fetch(nullptr, "RSA", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    EVP_ASYM_CIPHER_free(rsa_cipher);
    return out;
}

Bytes kem_rsasve(EVP_PKEY* pub, Bytes& secret)
{
    EVP_KEM* kem = EVP_KEM_fetch(nullptr, "RSA", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pub, nullptr);
    EVP_PKEY_encapsulate_init(ctx, nullptr);
    EVP_PKEY_CTX_set_kem_op(ctx, OSSL_KEM_PARAM_OPERATION_RSASVE);
    size_t wrapped_len = 0;
    size_t secret_len = 0;
    EVP_PKEY_encapsulate(ctx, nullptr, &wrapped_len, nullptr, &secret_len);
    Bytes wrapped(wrapped_len);
    secret.resize(secret_len);
    EVP_PKEY_encapsulate(ctx, wrapped.data(), &wrapped_len, secret.data(), &secret_len);
    EVP_PKEY_CTX_free(ctx);
    EVP_KEM_free(kem);
    return wrapped;
}

using PaddingSetter = int (*)(EVP_PKEY_CTX*, int);
PaddingSetter padding_setter_ptr()
{
    return &EVP_PKEY_CTX_set_rsa_padding;
}

Bytes encrypt_generic(EVP_PKEY* pub, const Bytes& in)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(pub, nullptr);
    EVP_PKEY_encrypt_init(ctx);
    Bytes out = run_encrypt(ctx, in);
    EVP_PKEY_CTX_free(ctx);
    return out;
}

int envelope_generic(EVP_PKEY* pub, unsigned char* ek, int* ekl, unsigned char* iv)
{
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_PKEY* keys[] = {pub};
    unsigned char* eks[] = {ek};
    int ok = EVP_SealInit(ctx, EVP_aes_256_cbc(), eks, ekl, iv, keys, 1);
    EVP_CIPHER_CTX_free(ctx);
    return ok;
}
