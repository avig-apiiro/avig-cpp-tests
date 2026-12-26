// OpenSSL 3.x EVP RSA signatures. EVP_DigestSign* / EVP_PKEY_sign* are algorithm-agnostic: with an EC key they make
// ECDSA, with Ed25519 EdDSA. RSA is named only by (a) RSA-only ctx setters (EVP_PKEY_CTX_set_rsa_padding with
// RSA_PKCS1_PSS_PADDING, *_rsa_pss_saltlen, *_rsa_mgf1_md), (b) OSSL_PKEY_RSA_PAD_MODE_PSS / "pss" params, or (c) a
// composite signature-algorithm name fetched with EVP_SIGNATURE_fetch (OpenSSL 3.4+ sign_message API).
// Composite names (case-insensitive) from `openssl list -signature-algorithms` (3.5.2):
//   RSA-SHA1 RSA-SHA-1 sha1WithRSAEncryption, RSA-SHA224 RSA-SHA2-224 sha224WithRSAEncryption, RSA-SHA256 RSA-SHA2-256
//   sha256WithRSAEncryption, RSA-SHA384 RSA-SHA2-384, RSA-SHA512 RSA-SHA2-512, RSA-SHA512-224 RSA-SHA2-512/224,
//   RSA-SHA512-256 RSA-SHA2-512/256, RSA-SHA3-224..512 id-rsassa-pkcs1-v1_5-with-sha3-*, RSA-RIPEMD160 ripemd160WithRSA,
//   RSA-SM3 sm3WithRSAEncryption, plus the dotted OIDs 1.2.840.113549.1.1.{5,11,12,13,14,15,16}.
// Expected DigitalSignature usages:
//   RSA | sign_pss_sha256          | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_PSS_PADDING     | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS (digest from EVP_DigestSignInit arg 3 EVP_sha256())
//   RSA | sign_pss_sha256          | EVP_PKEY_CTX_set_rsa_pss_saltlen arg 2 RSA_PSS_SALTLEN_DIGEST | (salt length)
//   RSA | sign_pss_sha256          | EVP_PKEY_CTX_set_rsa_mgf1_md arg 2 EVP_sha256()             | (MGF1 digest)
//   RSA | verify_pkcs1_sha384      | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_PADDING         | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA384withRSA (EVP_DigestVerifyInit_ex arg 3 "SHA384")
//   RSA | sign_message_composite   | EVP_SIGNATURE_fetch arg 2 "RSA-SHA256"                       | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | verify_message_oid_name  | EVP_SIGNATURE_fetch arg 2 "sha512WithRSAEncryption"          | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA512withRSA
//   RSA | sign_message_sha3        | EVP_SIGNATURE_fetch arg 2 "RSA-SHA3-256"                     | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA3-256withRSA
//   RSA | sign_hash_plain_rsa      | EVP_SIGNATURE_fetch arg 2 "RSA"                              | CryptoFunction=sign (raw pre-hashed sign; padding from ctx)
//   RSA | sign_hash_plain_rsa      | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_PKCS1_PADDING         | Padding=PKCS1Padding
//   RSA | sign_hash_plain_rsa      | EVP_PKEY_CTX_set_signature_md arg 2 EVP_sha256()             | SignatureSpec=SHA256withRSA (generic setter; only meaningful next to an RSA signal)
//   RSA | sign_pss_params          | OSSL_PARAM_construct_utf8_string OSSL_SIGNATURE_PARAM_PAD_MODE = OSSL_PKEY_RSA_PAD_MODE_PSS | CryptoFunction=sign Padding=PSS SignatureSpec=SHA512withRSA/PSS (EVP_DigestSignInit_ex "SHA512")
//   RSA | sign_ctrl_str            | EVP_PKEY_CTX_ctrl_str arg 2 "rsa_padding_mode" arg 3 "pss"   | CryptoFunction=sign Padding=PSS
//   RSA | sign_x931                | EVP_PKEY_CTX_set_rsa_padding arg 2 RSA_X931_PADDING          | CryptoFunction=sign Padding=X931Padding (legacy ANSI X9.31)
// Expected NOT detected:
//   sign_generic: EVP_DigestSignInit + EVP_DigestSign with no RSA-only call | could be ECDSA/EdDSA/DSA
//   EVP_PKEY_CTX_set_signature_md alone (sign_generic)                    | algorithm-agnostic
//   EVP_SIGNATURE_fetch "ECDSA" / "ED25519" / "ML-DSA-65"                  | other algorithms (see not_rsa.cpp)

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>

#include <vector>

using Bytes = std::vector<unsigned char>;

Bytes sign_pss_sha256(EVP_PKEY* priv, const Bytes& msg)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    EVP_DigestSignInit(mdctx, &pctx, EVP_sha256(), nullptr, priv);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING);
    EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, RSA_PSS_SALTLEN_DIGEST);
    EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, EVP_sha256());
    size_t sig_len = 0;
    EVP_DigestSign(mdctx, nullptr, &sig_len, msg.data(), msg.size());
    Bytes sig(sig_len);
    EVP_DigestSign(mdctx, sig.data(), &sig_len, msg.data(), msg.size());
    EVP_MD_CTX_free(mdctx);
    return sig;
}

bool verify_pkcs1_sha384(EVP_PKEY* pub, const Bytes& msg, const Bytes& sig)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    EVP_DigestVerifyInit_ex(mdctx, &pctx, "SHA384", nullptr, nullptr, pub, nullptr);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING);
    bool ok = EVP_DigestVerify(mdctx, sig.data(), sig.size(), msg.data(), msg.size()) == 1;
    EVP_MD_CTX_free(mdctx);
    return ok;
}

Bytes sign_message_composite(EVP_PKEY* priv, const Bytes& msg)
{
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "RSA-SHA256", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr);
    EVP_PKEY_sign_message_init(ctx, alg, nullptr);
    size_t sig_len = 0;
    EVP_PKEY_sign(ctx, nullptr, &sig_len, msg.data(), msg.size());
    Bytes sig(sig_len);
    EVP_PKEY_sign(ctx, sig.data(), &sig_len, msg.data(), msg.size());
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return sig;
}

bool verify_message_oid_name(EVP_PKEY* pub, const Bytes& msg, const Bytes& sig)
{
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "sha512WithRSAEncryption", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, pub, nullptr);
    EVP_PKEY_verify_message_init(ctx, alg, nullptr);
    EVP_PKEY_CTX_set_signature(ctx, sig.data(), sig.size());
    EVP_PKEY_verify_message_update(ctx, msg.data(), msg.size());
    bool ok = EVP_PKEY_verify_message_final(ctx) == 1;
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return ok;
}

Bytes sign_message_sha3(EVP_PKEY* priv, const Bytes& msg)
{
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "RSA-SHA3-256", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr);
    EVP_PKEY_sign_message_init(ctx, alg, nullptr);
    size_t sig_len = 512;
    Bytes sig(sig_len);
    EVP_PKEY_sign(ctx, sig.data(), &sig_len, msg.data(), msg.size());
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return sig;
}

Bytes sign_hash_plain_rsa(EVP_PKEY* priv, const Bytes& digest)
{
    EVP_SIGNATURE* alg = EVP_SIGNATURE_fetch(nullptr, "RSA", nullptr);
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_pkey(nullptr, priv, nullptr);
    EVP_PKEY_sign_init_ex2(ctx, alg, nullptr);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING);
    EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha256());
    size_t sig_len = 512;
    Bytes sig(sig_len);
    EVP_PKEY_sign(ctx, sig.data(), &sig_len, digest.data(), digest.size());
    EVP_PKEY_CTX_free(ctx);
    EVP_SIGNATURE_free(alg);
    return sig;
}

Bytes sign_pss_params(EVP_PKEY* priv, const Bytes& msg)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, const_cast<char*>(OSSL_PKEY_RSA_PAD_MODE_PSS), 0),
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, const_cast<char*>(OSSL_PKEY_RSA_PSS_SALT_LEN_MAX), 0),
        OSSL_PARAM_construct_end(),
    };
    EVP_DigestSignInit_ex(mdctx, nullptr, "SHA512", nullptr, nullptr, priv, params);
    size_t sig_len = 0;
    EVP_DigestSign(mdctx, nullptr, &sig_len, msg.data(), msg.size());
    Bytes sig(sig_len);
    EVP_DigestSign(mdctx, sig.data(), &sig_len, msg.data(), msg.size());
    EVP_MD_CTX_free(mdctx);
    return sig;
}

Bytes sign_ctrl_str(EVP_PKEY* priv, const Bytes& msg)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    EVP_DigestSignInit(mdctx, &pctx, EVP_sha256(), nullptr, priv);
    EVP_PKEY_CTX_ctrl_str(pctx, "rsa_padding_mode", "pss");
    size_t sig_len = 512;
    Bytes sig(sig_len);
    EVP_DigestSign(mdctx, sig.data(), &sig_len, msg.data(), msg.size());
    EVP_MD_CTX_free(mdctx);
    return sig;
}

Bytes sign_x931(EVP_PKEY* priv, const Bytes& digest)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(priv, nullptr);
    EVP_PKEY_sign_init(ctx);
    EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_X931_PADDING);
    size_t sig_len = 512;
    Bytes sig(sig_len);
    EVP_PKEY_sign(ctx, sig.data(), &sig_len, digest.data(), digest.size());
    EVP_PKEY_CTX_free(ctx);
    return sig;
}

Bytes sign_generic(EVP_PKEY* priv, const Bytes& msg)
{
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX* pctx = nullptr;
    EVP_DigestSignInit(mdctx, &pctx, nullptr, nullptr, priv);
    EVP_PKEY_CTX_set_signature_md(pctx, EVP_sha256());
    size_t sig_len = 0;
    EVP_DigestSign(mdctx, nullptr, &sig_len, msg.data(), msg.size());
    Bytes sig(sig_len);
    EVP_DigestSign(mdctx, sig.data(), &sig_len, msg.data(), msg.size());
    EVP_MD_CTX_free(mdctx);
    return sig;
}
