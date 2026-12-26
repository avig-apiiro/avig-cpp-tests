// OpenSSL low-level RSA API (openssl/rsa.h): every RSA_* function is deprecated since OpenSSL 3.0 but still the most
// common shape in real C++ code (and NOT deprecated in BoringSSL / LibreSSL). RSA is in the symbol name; key length and
// padding are runtime arguments. Padding constants: RSA_PKCS1_PADDING (1), RSA_NO_PADDING (3), RSA_PKCS1_OAEP_PADDING (4,
// always SHA-1 in this API), RSA_X931_PADDING (5), RSA_PKCS1_PSS_PADDING (6, EVP only), RSA_PKCS1_WITH_TLS_PADDING (7).
// Expected EncryptionAlgorithm usages:
//   RSA | keygen_ex                | RSA_new                                       | (key object)
//   RSA | keygen_ex                | RSA_generate_key_ex                           | CryptoFunction=keygen KeyLength=2048 (arg 2)
//   RSA | keygen_ancient           | RSA_generate_key (deprecated since 0.9.8)     | CryptoFunction=keygen KeyLength=1024 (arg 1)
//   RSA | keygen_multi_prime       | RSA_generate_multi_prime_key                  | CryptoFunction=keygen KeyLength=4096 (arg 2)
//   RSA | encrypt_oaep             | RSA_public_encrypt arg 5 RSA_PKCS1_OAEP_PADDING | CryptoFunction=encrypt Padding=OAEPWithSHA-1AndMGF1Padding
//   RSA | decrypt_oaep             | RSA_private_decrypt arg 5 RSA_PKCS1_OAEP_PADDING | CryptoFunction=decrypt Padding=OAEPWithSHA-1AndMGF1Padding
//   RSA | encrypt_pkcs1            | RSA_public_encrypt arg 5 RSA_PKCS1_PADDING    | CryptoFunction=encrypt Padding=PKCS1Padding
//   RSA | raw_private              | RSA_private_encrypt arg 5 RSA_NO_PADDING      | CryptoFunction=sign Padding=NoPadding (textbook RSA)
//   RSA | raw_public               | RSA_public_decrypt arg 5 RSA_NO_PADDING       | CryptoFunction=verify Padding=NoPadding
//   RSA | manual_oaep              | RSA_padding_add_PKCS1_OAEP_mgf1               | Padding=OAEPWithSHA-256AndMGF1Padding (arg 6 EVP_sha256())
//   RSA | manual_oaep              | RSA_public_encrypt arg 5 RSA_NO_PADDING       | CryptoFunction=encrypt
//   RSA | build_public_key         | RSA_new + RSA_set0_key                        | key load (n, e)
// Expected DigitalSignature usages:
//   RSA | sign_pkcs1               | RSA_sign arg 1 NID_sha256                     | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | verify_pkcs1             | RSA_verify arg 1 NID_sha1                     | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA1withRSA
//   RSA | sign_pss_manual          | RSA_padding_add_PKCS1_PSS_mgf1 arg 4 EVP_sha256() | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | sign_pss_manual          | RSA_private_encrypt arg 5 RSA_NO_PADDING      | (raw op that completes the PSS sign)
//   RSA | verify_pss_manual        | RSA_verify_PKCS1_PSS arg 4 EVP_sha384()       | CryptoFunction=verify Padding=PSS SignatureSpec=SHA384withRSA/PSS
//   RSA | owned_and_pointer        | RSA_sign (through std::unique_ptr<RSA, ...>)  | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA512withRSA
//   RSA | owned_and_pointer        | RSA_verify (function pointer, no call)        | CryptoFunction=verify (identifier reference)
// Expected NOT detected:
//   RSA_free / RSA_size / RSA_bits / RSA_get0_n  | lifecycle/getters; they never appear without one of the calls above (matching them is harmless but adds no information)
//   BN_set_word(e, RSA_F4)                        | constant only

#define OPENSSL_SUPPRESS_DEPRECATED
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/rsa.h>

#include <memory>
#include <vector>

using Bytes = std::vector<unsigned char>;

RSA* keygen_ex()
{
    RSA* rsa = RSA_new();
    BIGNUM* e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_key_ex(rsa, 2048, e, nullptr);
    BN_free(e);
    return rsa;
}

RSA* keygen_ancient()
{
    return RSA_generate_key(1024, RSA_F4, nullptr, nullptr);
}

RSA* keygen_multi_prime()
{
    RSA* rsa = RSA_new();
    BIGNUM* e = BN_new();
    BN_set_word(e, RSA_F4);
    RSA_generate_multi_prime_key(rsa, 4096, 3, e, nullptr);
    BN_free(e);
    return rsa;
}

Bytes encrypt_oaep(RSA* rsa, const Bytes& in)
{
    Bytes out(RSA_size(rsa));
    int n = RSA_public_encrypt(static_cast<int>(in.size()), in.data(), out.data(), rsa, RSA_PKCS1_OAEP_PADDING);
    out.resize(n > 0 ? n : 0);
    return out;
}

Bytes decrypt_oaep(RSA* rsa, const Bytes& in)
{
    Bytes out(RSA_size(rsa));
    int n = RSA_private_decrypt(static_cast<int>(in.size()), in.data(), out.data(), rsa, RSA_PKCS1_OAEP_PADDING);
    out.resize(n > 0 ? n : 0);
    return out;
}

Bytes encrypt_pkcs1(RSA* rsa, const Bytes& in)
{
    Bytes out(RSA_size(rsa));
    RSA_public_encrypt(static_cast<int>(in.size()), in.data(), out.data(), rsa, RSA_PKCS1_PADDING);
    return out;
}

Bytes raw_private(RSA* rsa, const Bytes& block)
{
    Bytes out(RSA_size(rsa));
    RSA_private_encrypt(static_cast<int>(block.size()), block.data(), out.data(), rsa, RSA_NO_PADDING);
    return out;
}

Bytes raw_public(RSA* rsa, const Bytes& sig)
{
    Bytes out(RSA_size(rsa));
    RSA_public_decrypt(static_cast<int>(sig.size()), sig.data(), out.data(), rsa, RSA_NO_PADDING);
    return out;
}

Bytes manual_oaep(RSA* rsa, const Bytes& in)
{
    const int k = RSA_size(rsa);
    Bytes em(k);
    RSA_padding_add_PKCS1_OAEP_mgf1(em.data(), k, in.data(), static_cast<int>(in.size()), nullptr, 0, EVP_sha256(), EVP_sha256());
    Bytes out(k);
    RSA_public_encrypt(k, em.data(), out.data(), rsa, RSA_NO_PADDING);
    return out;
}

RSA* build_public_key(BIGNUM* n, BIGNUM* e)
{
    RSA* rsa = RSA_new();
    RSA_set0_key(rsa, n, e, nullptr);
    return rsa;
}

Bytes sign_pkcs1(RSA* rsa, const Bytes& digest)
{
    Bytes sig(RSA_size(rsa));
    unsigned int sig_len = 0;
    RSA_sign(NID_sha256, digest.data(), static_cast<unsigned int>(digest.size()), sig.data(), &sig_len, rsa);
    sig.resize(sig_len);
    return sig;
}

bool verify_pkcs1(RSA* rsa, const Bytes& digest, const Bytes& sig)
{
    return RSA_verify(NID_sha1, digest.data(), static_cast<unsigned int>(digest.size()), sig.data(),
                      static_cast<unsigned int>(sig.size()), rsa) == 1;
}

Bytes sign_pss_manual(RSA* rsa, const Bytes& digest)
{
    const int k = RSA_size(rsa);
    Bytes em(k);
    RSA_padding_add_PKCS1_PSS_mgf1(rsa, em.data(), digest.data(), EVP_sha256(), EVP_sha256(), RSA_PSS_SALTLEN_DIGEST);
    Bytes sig(k);
    RSA_private_encrypt(k, em.data(), sig.data(), rsa, RSA_NO_PADDING);
    return sig;
}

bool verify_pss_manual(RSA* rsa, const Bytes& digest, const Bytes& sig)
{
    Bytes em(RSA_size(rsa));
    RSA_public_decrypt(static_cast<int>(sig.size()), sig.data(), em.data(), rsa, RSA_NO_PADDING);
    return RSA_verify_PKCS1_PSS(rsa, digest.data(), EVP_sha384(), em.data(), -1) == 1;
}

using RsaPtr = std::unique_ptr<RSA, decltype(&RSA_free)>;
using VerifyFn = int (*)(int, const unsigned char*, unsigned int, const unsigned char*, unsigned int, RSA*);

Bytes owned_and_pointer(RsaPtr& rsa, const Bytes& digest, VerifyFn& verify_out)
{
    Bytes sig(RSA_size(rsa.get()));
    unsigned int sig_len = 0;
    RSA_sign(NID_sha512, digest.data(), static_cast<unsigned int>(digest.size()), sig.data(), &sig_len, rsa.get());
    verify_out = &RSA_verify;
    return sig;
}
