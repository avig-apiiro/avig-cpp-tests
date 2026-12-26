// BoringSSL (Chromium, gRPC, Envoy, Android). Same headers as OpenSSL (openssl/rsa, openssl/evp), but: RSA_* is NOT
// deprecated; it adds RSA_encrypt/RSA_decrypt (padding as last arg), RSA_sign_pss_mgf1/RSA_verify_pss_mgf1,
// RSA_generate_key_fips, RSA_new_public_key/RSA_new_private_key, RSA_parse_*/RSA_marshal_*, *_from_bytes/_to_bytes,
// and the EVP_PKEY_ALG getters EVP_pkey_rsa() / EVP_pkey_rsa_pss_sha256|384|512() (a function NAMES the key type,
// like EVP_aes_256_gcm names the cipher). No OpenSSL-3 provider API: no EVP_PKEY_Q_keygen, EVP_*_fetch, OSSL_PARAM.
// EVP_RSA_gen exists here as a real function (unsigned bits).
// Expected EncryptionAlgorithm usages:
//   RSA | gen_fips                 | RSA_generate_key_fips                    | CryptoFunction=keygen KeyLength=3072 (arg 2)
//   RSA | gen_evp                  | EVP_RSA_gen                              | CryptoFunction=keygen KeyLength=2048 (arg 1)
//   RSA | gen_from_alg             | EVP_pkey_rsa (argument of EVP_PKEY_generate_from_alg) | CryptoFunction=keygen KeyLength=2048 (fixed default for EVP_pkey_rsa)
//   RSA | encrypt_oaep             | RSA_encrypt arg 7 RSA_PKCS1_OAEP_PADDING | CryptoFunction=encrypt Padding=OAEPWithSHA-1AndMGF1Padding
//   RSA | decrypt_pkcs1            | RSA_decrypt arg 7 RSA_PKCS1_PADDING      | CryptoFunction=decrypt Padding=PKCS1Padding
//   RSA | load_public              | RSA_new_public_key                       | key load
//   RSA | load_public              | EVP_PKEY_from_rsa_public_key + EVP_pkey_rsa | key load
//   RSA | load_private_der         | RSA_private_key_from_bytes               | key load
//   RSA | load_private_cbs         | RSA_parse_private_key                    | key load
//   RSA | load_spki_allow_list     | EVP_pkey_rsa (in the allowed-algorithm array, function reference via call) | key load
// Expected DigitalSignature usages:
//   RSA | sign_pss                 | RSA_sign_pss_mgf1 arg 7 EVP_sha256()     | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | verify_pss               | RSA_verify_pss_mgf1 arg 4 EVP_sha384()   | CryptoFunction=verify Padding=PSS SignatureSpec=SHA384withRSA/PSS
//   RSA | pss_key_alg              | EVP_pkey_rsa_pss_sha256                  | Padding=PSS SignatureSpec=SHA256withRSA/PSS (key restricted to PSS/SHA-256)
//   RSA | owned                    | RSA_sign arg 1 NID_sha256 via bssl::UniquePtr<RSA> | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
// Expected NOT detected:
//   EVP_pkey_ec_p256 / EVP_pkey_ed25519 in the same allow-list (load_spki_allow_list) | other algorithms
//   EVP_PKEY_from_subject_public_key_info itself                                     | generic; only its EVP_pkey_rsa argument names RSA

#include <openssl/base.h>
#include <openssl/bn.h>
#include <openssl/bytestring.h>
#include <openssl/digest.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/rsa.h>

#include <cstdint>
#include <vector>

using Bytes = std::vector<uint8_t>;

RSA* gen_fips()
{
    RSA* rsa = RSA_new();
    RSA_generate_key_fips(rsa, 3072, nullptr);
    return rsa;
}

EVP_PKEY* gen_evp()
{
    return EVP_RSA_gen(2048);
}

EVP_PKEY* gen_from_alg()
{
    return EVP_PKEY_generate_from_alg(EVP_pkey_rsa());
}

Bytes encrypt_oaep(RSA* rsa, const Bytes& in)
{
    Bytes out(RSA_size(rsa));
    size_t out_len = 0;
    RSA_encrypt(rsa, &out_len, out.data(), out.size(), in.data(), in.size(), RSA_PKCS1_OAEP_PADDING);
    out.resize(out_len);
    return out;
}

Bytes decrypt_pkcs1(RSA* rsa, const Bytes& in)
{
    Bytes out(RSA_size(rsa));
    size_t out_len = 0;
    RSA_decrypt(rsa, &out_len, out.data(), out.size(), in.data(), in.size(), RSA_PKCS1_PADDING);
    out.resize(out_len);
    return out;
}

EVP_PKEY* load_public(const BIGNUM* n, const BIGNUM* e, const Bytes& der)
{
    RSA* rsa = RSA_new_public_key(n, e);
    RSA_free(rsa);
    return EVP_PKEY_from_rsa_public_key(EVP_pkey_rsa(), der.data(), der.size());
}

RSA* load_private_der(const Bytes& der)
{
    return RSA_private_key_from_bytes(der.data(), der.size());
}

RSA* load_private_cbs(const Bytes& der)
{
    CBS cbs;
    CBS_init(&cbs, der.data(), der.size());
    return RSA_parse_private_key(&cbs);
}

EVP_PKEY* load_spki_allow_list(const Bytes& spki)
{
    const EVP_PKEY_ALG* algs[] = {EVP_pkey_rsa(), EVP_pkey_ec_p256(), EVP_pkey_ed25519()};
    return EVP_PKEY_from_subject_public_key_info(spki.data(), spki.size(), algs, 3);
}

Bytes sign_pss(RSA* rsa, const Bytes& digest)
{
    Bytes sig(RSA_size(rsa));
    size_t sig_len = 0;
    RSA_sign_pss_mgf1(rsa, &sig_len, sig.data(), sig.size(), digest.data(), digest.size(), EVP_sha256(), nullptr, -1);
    sig.resize(sig_len);
    return sig;
}

bool verify_pss(RSA* rsa, const Bytes& digest, const Bytes& sig)
{
    return RSA_verify_pss_mgf1(rsa, digest.data(), digest.size(), EVP_sha384(), nullptr, -1, sig.data(), sig.size()) == 1;
}

const EVP_PKEY_ALG* pss_key_alg()
{
    return EVP_pkey_rsa_pss_sha256();
}

Bytes owned(const Bytes& digest)
{
    bssl::UniquePtr<RSA> rsa(RSA_new());
    RSA_generate_key_fips(rsa.get(), 2048, nullptr);
    Bytes sig(RSA_size(rsa.get()));
    unsigned sig_len = 0;
    RSA_sign(NID_sha256, digest.data(), digest.size(), sig.data(), &sig_len, rsa.get());
    sig.resize(sig_len);
    return sig;
}
