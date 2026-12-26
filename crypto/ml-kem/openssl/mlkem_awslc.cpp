// AWS-LC (aws/aws-lc main, v1.6x; also AWS-LC-FIPS 3.x). Same include paths as OpenSSL (openssl/evp, openssl/nid) but a
// different, NID-based KEM API: an EVP_PKEY of type EVP_PKEY_KEM whose concrete KEM is chosen by a NID.
// ML-KEM is named by the NID argument: NID_MLKEM512 / NID_MLKEM768 / NID_MLKEM1024 (SN "MLKEM512" ...).
// Older AWS-LC (<= ~1.4x) also had pre-standard Kyber: NID_KYBER512_R3 / NID_KYBER768_R3 / NID_KYBER1024_R3 and the
// draft-FIPS NID_MLKEM512IPD / NID_MLKEM768IPD / NID_MLKEM1024IPD.
// Build against AWS-LC headers, not OpenSSL: EVP_PKEY_KEM, EVP_PKEY_CTX_kem_set_params and EVP_PKEY_kem_* do not exist
// in OpenSSL.
// Expected EncryptionAlgorithm usages:
//   ML-KEM | keygen_768          | EVP_PKEY_CTX_kem_set_params arg 2 NID_MLKEM768      | ParameterSet=ML-KEM-768 CryptoFunction=keygen
//   ML-KEM | keygen_1024         | EVP_PKEY_CTX_kem_set_params arg 2 NID_MLKEM1024     | ParameterSet=ML-KEM-1024 CryptoFunction=keygen
//   ML-KEM | import_public       | EVP_PKEY_kem_new_raw_public_key arg 1 NID_MLKEM768  | ParameterSet=ML-KEM-768
//   ML-KEM | import_secret       | EVP_PKEY_kem_new_raw_secret_key arg 1 NID_MLKEM512  | ParameterSet=ML-KEM-512
//   ML-KEM | import_both         | EVP_PKEY_kem_new_raw_key arg 1 NID_MLKEM1024        | ParameterSet=ML-KEM-1024
//   ML-KEM | generic_helper_call | NID_MLKEM768 passed to own helper generate_kem | ParameterSet=ML-KEM-768 (only if the bare NID identifier is matched; optional)
//   ML-KEM | kyber_r3_keygen     | EVP_PKEY_CTX_kem_set_params arg 2 NID_KYBER768_R3   | ParameterSet=ML-KEM-768 CryptoFunction=keygen (pre-standard Kyber, old AWS-LC)
// Expected NOT detected:
//   EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, ..) | EVP_PKEY_KEM is any KEM; the NID that follows decides
//   EVP_PKEY_encapsulate / EVP_PKEY_decapsulate | generic
//   EVP_PKEY_kem_get_type | returns a NID, no algorithm named

#include <openssl/evp.h>
#include <openssl/nid.h>

#include <cstdint>
#include <vector>

namespace
{
EVP_PKEY* generate_kem(int nid)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, nullptr);
    EVP_PKEY* key = nullptr;
    if (ctx != nullptr && EVP_PKEY_CTX_kem_set_params(ctx, nid) && EVP_PKEY_keygen_init(ctx))
    {
        EVP_PKEY_keygen(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}
}

EVP_PKEY* keygen_768()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, nullptr);
    EVP_PKEY* key = nullptr;
    if (ctx != nullptr && EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM768) && EVP_PKEY_keygen_init(ctx))
    {
        EVP_PKEY_keygen(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* keygen_1024()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, nullptr);
    EVP_PKEY* key = nullptr;
    if (ctx != nullptr && EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM1024) && EVP_PKEY_keygen_init(ctx))
    {
        EVP_PKEY_keygen(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* kyber_r3_keygen()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, nullptr);
    EVP_PKEY* key = nullptr;
    if (ctx != nullptr && EVP_PKEY_CTX_kem_set_params(ctx, NID_KYBER768_R3) && EVP_PKEY_keygen_init(ctx))
    {
        EVP_PKEY_keygen(ctx, &key);
    }
    EVP_PKEY_CTX_free(ctx);
    return key;
}

EVP_PKEY* import_public(const std::vector<uint8_t>& pub)
{
    return EVP_PKEY_kem_new_raw_public_key(NID_MLKEM768, pub.data(), pub.size());
}

EVP_PKEY* import_secret(const std::vector<uint8_t>& sec)
{
    return EVP_PKEY_kem_new_raw_secret_key(NID_MLKEM512, sec.data(), sec.size());
}

EVP_PKEY* import_both(const std::vector<uint8_t>& pub, const std::vector<uint8_t>& sec)
{
    return EVP_PKEY_kem_new_raw_key(NID_MLKEM1024, pub.data(), pub.size(), sec.data(), sec.size());
}

bool round_trip(EVP_PKEY* key)
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new(key, nullptr);
    size_t ctLen = 0;
    size_t ssLen = 0;
    bool ok = ctx != nullptr && EVP_PKEY_encapsulate(ctx, nullptr, &ctLen, nullptr, &ssLen);
    std::vector<uint8_t> ct(ctLen);
    std::vector<uint8_t> ss(ssLen);
    std::vector<uint8_t> ss2(ssLen);
    ok = ok && EVP_PKEY_encapsulate(ctx, ct.data(), &ctLen, ss.data(), &ssLen);
    ok = ok && EVP_PKEY_decapsulate(ctx, ss2.data(), &ssLen, ct.data(), ctLen);
    EVP_PKEY_CTX_free(ctx);
    return ok && ss == ss2 && EVP_PKEY_kem_get_type(key) != 0;
}

EVP_PKEY* generic_helper_call()
{
    return generate_kem(NID_MLKEM768);
}
