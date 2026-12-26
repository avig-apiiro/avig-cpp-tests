// Crypto++ false-positive traps for RSA. The padding/encoding standards (OAEP<>, PKCS1v15, PSS, PSSR) are shared by the
// other trapdoor-function schemes (Rabin, Rabin-Williams, LUC), so matching on "OAEP" / "PSS" / "PKCS1v15" alone would
// misreport them as RSA. Only RSA, RSAES, RSASS, RSASS_ISO, RSAFunction, InvertibleRSAFunction(_ISO), RSA_ISO and the
// RSAES_* / RSASSA_* typedefs name RSA.
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   CryptoPP::RWSS<CryptoPP::PSSR, CryptoPP::SHA256>::Signer   | Rabin-Williams signature (rw.h), not RSA
//   CryptoPP::RabinES<CryptoPP::OAEP<CryptoPP::SHA1>>::Encryptor | Rabin encryption with OAEP, not RSA
//   CryptoPP::LUCES<CryptoPP::OAEP<CryptoPP::SHA1>>::Encryptor | LUC encryption with OAEP, not RSA
//   CryptoPP::LUCSS<CryptoPP::PKCS1v15, CryptoPP::SHA1>::Signer | LUC signature with PKCS#1 v1.5 encoding, not RSA
//   CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer   | ECDSA
//   CryptoPP::OAEP<CryptoPP::SHA256> / CryptoPP::PKCS1v15 as a bare type | padding standard only
//   CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256>              | "PKCS" substring, password KDF
//   rsaDisplayName string, kRsaBits constant                    | identifiers / text only

#include <cryptopp/eccrypto.h>
#include <cryptopp/filters.h>
#include <cryptopp/luc.h>
#include <cryptopp/oaep.h>
#include <cryptopp/oids.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pkcspad.h>
#include <cryptopp/pssr.h>
#include <cryptopp/pwdbased.h>
#include <cryptopp/rabin.h>
#include <cryptopp/rw.h>
#include <cryptopp/sha.h>

#include <string>

std::string rw_sign(CryptoPP::RandomNumberGenerator& rng, const std::string& msg)
{
    CryptoPP::RWSS<CryptoPP::PSSR, CryptoPP::SHA256>::Signer signer;
    signer.AccessKey().GenerateRandomWithKeySize(rng, 2048);
    std::string sig;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig)));
    return sig;
}

std::string rabin_encrypt(CryptoPP::RandomNumberGenerator& rng, const std::string& msg)
{
    CryptoPP::InvertibleRabinFunction key;
    key.GenerateRandomWithKeySize(rng, 2048);
    CryptoPP::RabinES<CryptoPP::OAEP<CryptoPP::SHA1>>::Encryptor enc(key);
    std::string out;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::PK_EncryptorFilter(rng, enc, new CryptoPP::StringSink(out)));
    return out;
}

std::string luc_schemes(CryptoPP::RandomNumberGenerator& rng, const std::string& msg)
{
    CryptoPP::InvertibleLUCFunction key;
    key.GenerateRandomWithKeySize(rng, 1024);
    CryptoPP::LUCES<CryptoPP::OAEP<CryptoPP::SHA1>>::Encryptor enc(key);
    CryptoPP::LUCSS<CryptoPP::PKCS1v15, CryptoPP::SHA1>::Signer signer(key);
    std::string out;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::PK_EncryptorFilter(rng, enc, new CryptoPP::StringSink(out)));
    return out;
}

std::string ecdsa_sign(CryptoPP::RandomNumberGenerator& rng, const std::string& msg)
{
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::PrivateKey priv;
    priv.Initialize(rng, CryptoPP::ASN1::secp256r1());
    CryptoPP::ECDSA<CryptoPP::ECP, CryptoPP::SHA256>::Signer signer(priv);
    std::string sig;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig)));
    return sig;
}

void bare_padding_and_kdf(const std::string& password, CryptoPP::byte* out, size_t out_len)
{
    using PaddingOnly = CryptoPP::OAEP<CryptoPP::SHA256>;
    PaddingOnly oaep_scheme;
    CryptoPP::PKCS1v15 pkcs1_standard;
    (void)oaep_scheme;
    (void)pkcs1_standard;
    CryptoPP::PKCS5_PBKDF2_HMAC<CryptoPP::SHA256> kdf;
    kdf.DeriveKey(out, out_len, 0, reinterpret_cast<const CryptoPP::byte*>(password.data()), password.size(), nullptr, 0, 1000);
}

const char* rsa_display_name()
{
    static const std::string rsaDisplayName = "RSA";
    static constexpr int kRsaBits = 2048;
    (void)kRsaBits;
    return rsaDisplayName.c_str();
}
