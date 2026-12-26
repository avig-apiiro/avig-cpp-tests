// OpenSSL 3.x EVP: computing the DH shared secret. EVP_PKEY_derive_init / EVP_PKEY_derive_set_peer / EVP_PKEY_derive
// are GENERIC: the same three calls do DH, ECDH, X25519 and X448. The algorithm is a property of the EVP_PKEY, fixed
// where the key was generated or loaded (see dh_evp_named_group.cpp), not of the derive call. Only DH-only setters on
// the derive ctx name DH at the derive site: EVP_PKEY_CTX_set_dh_pad, EVP_PKEY_CTX_set_dh_kdf_* and the ctrl strings
// "dh_pad"; and the explicit key-exchange fetch EVP_KEYEXCH_fetch(.., "DH", ..).
// Expected EncryptionAlgorithm usages:
//   DH | derive_padded          | EVP_PKEY_CTX_set_dh_pad                        | CryptoFunction=keyagree
//   DH | derive_x942_kdf        | EVP_PKEY_CTX_set_dh_kdf_type arg 2 EVP_PKEY_DH_KDF_X9_42 | CryptoFunction=keyagree (X9.42 DH + KDF, CMS)
//   DH | derive_x942_kdf        | EVP_PKEY_CTX_set_dh_kdf_md / _outlen / set0_dh_kdf_oid    | (KDF settings, DH-only setters)
//   DH | derive_ctrl_str_pad    | EVP_PKEY_CTX_ctrl_str arg 2 "dh_pad"           | CryptoFunction=keyagree
//   DH | derive_typed           | EVP_PKEY_is_a arg 2 "DH"                       | (optional: type guard naming DH; see RESEARCH.md)
// Expected NOT detected:
//   derive_generic: EVP_PKEY_CTX_new_from_pkey / EVP_PKEY_derive_init / EVP_PKEY_derive_set_peer / EVP_PKEY_derive
//                   | shared with ECDH / X25519 / X448; the key type is not visible at this call site

#include <openssl/dh.h>
#include <openssl/evp.h>
#include <openssl/objects.h>

#include <memory>
#include <vector>

namespace
{
using PkeyCtxPtr = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;

std::vector<unsigned char> run_derive(EVP_PKEY_CTX* ctx, EVP_PKEY* peer)
{
    size_t len = 0;
    if (EVP_PKEY_derive_set_peer(ctx, peer) <= 0 || EVP_PKEY_derive(ctx, nullptr, &len) <= 0)
    {
        return {};
    }
    std::vector<unsigned char> secret(len);
    if (EVP_PKEY_derive(ctx, secret.data(), &len) <= 0)
    {
        return {};
    }
    secret.resize(len);
    return secret;
}
}

std::vector<unsigned char> derive_generic(EVP_PKEY* own, EVP_PKEY* peer)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0)
    {
        return {};
    }
    return run_derive(ctx.get(), peer);
}

std::vector<unsigned char> derive_padded(EVP_PKEY* own, EVP_PKEY* peer)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 || EVP_PKEY_CTX_set_dh_pad(ctx.get(), 1) <= 0)
    {
        return {};
    }
    return run_derive(ctx.get(), peer);
}

std::vector<unsigned char> derive_x942_kdf(EVP_PKEY* own, EVP_PKEY* peer)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0)
    {
        return {};
    }
    EVP_PKEY_CTX_set_dh_kdf_type(ctx.get(), EVP_PKEY_DH_KDF_X9_42);
    EVP_PKEY_CTX_set_dh_kdf_md(ctx.get(), EVP_sha256());
    EVP_PKEY_CTX_set_dh_kdf_outlen(ctx.get(), 32);
    EVP_PKEY_CTX_set0_dh_kdf_oid(ctx.get(), OBJ_nid2obj(NID_id_aes256_wrap));
    return run_derive(ctx.get(), peer);
}

std::vector<unsigned char> derive_ctrl_str_pad(EVP_PKEY* own, EVP_PKEY* peer)
{
    PkeyCtxPtr ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, own, nullptr), &EVP_PKEY_CTX_free);
    if (!ctx || EVP_PKEY_derive_init(ctx.get()) <= 0 || EVP_PKEY_CTX_ctrl_str(ctx.get(), "dh_pad", "1") <= 0)
    {
        return {};
    }
    return run_derive(ctx.get(), peer);
}

std::vector<unsigned char> derive_typed(EVP_PKEY* own, EVP_PKEY* peer)
{
    if (!EVP_PKEY_is_a(own, "DH"))
    {
        return {};
    }
    return derive_generic(own, peer);
}
