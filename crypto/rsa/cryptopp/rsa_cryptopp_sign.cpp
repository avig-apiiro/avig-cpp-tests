// Crypto++ 8.9 RSA signatures. Signal = RSASS<STANDARD, HASH> (STANDARD = PKCS1v15 | PSS | PSSR), the
// RSASSA_PKCS1v15_<H>_Signer/Verifier typedefs/classes, or RSASS_ISO<H> (ISO 9796-2 / P1363 EMSA2 over RSA_ISO).
// Hash and padding are template arguments; key length comes from the key.
// Expected DigitalSignature usages:
//   RSA | sign_pss_sha256          | CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer     | CryptoFunction=sign Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | verify_pss_sha256        | CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Verifier   | CryptoFunction=verify Padding=PSS SignatureSpec=SHA256withRSA/PSS
//   RSA | sign_pssr_recovery       | CryptoPP::RSASS<CryptoPP::PSSR, CryptoPP::SHA1>::Signer      | CryptoFunction=sign Padding=PSS SignatureSpec=SHA1withRSA/PSS (PSS with message recovery)
//   RSA | sign_pkcs1_tpl           | CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA384>::Signer | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA384withRSA
//   RSA | sign_pkcs1_typedef       | CryptoPP::RSASSA_PKCS1v15_SHA256_Signer                      | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA256withRSA
//   RSA | verify_pkcs1_sha1        | CryptoPP::RSASSA_PKCS1v15_SHA_Verifier (SHA = SHA-1)          | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=SHA1withRSA
//   RSA | verify_pkcs1_md5         | CryptoPP::Weak::RSASSA_PKCS1v15_MD5_Verifier (namespace Weak; needs CRYPTOPP_ENABLE_NAMESPACE_WEAK) | CryptoFunction=verify Padding=PKCS1Padding SignatureSpec=MD5withRSA
//   RSA | sign_sha3                | CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA3_256>::Signer | CryptoFunction=sign Padding=PKCS1Padding SignatureSpec=SHA3-256withRSA
//   RSA | sign_iso9796             | CryptoPP::RSASS_ISO<CryptoPP::SHA1>::Signer                  | CryptoFunction=sign (ISO 9796-2 / EMSA2 padding; SignatureSpec=SHA1withRSA)
//   RSA | sign_alias_auto          | PssSigner = RSASS<PSS, SHA512>::Signer (using-alias + auto + unique_ptr<PK_Signer>) | CryptoFunction=sign Padding=PSS SignatureSpec=SHA512withRSA/PSS
// Expected NOT detected:
//   CryptoPP::SignerFilter / SignatureVerificationFilter / PK_Signer / PK_Verifier | algorithm-agnostic plumbing
//   CryptoPP::PSS / CryptoPP::PKCS1v15 on their own                               | padding standards also usable with RWSS / LUCSS (see not_rsa.cpp)

#define CRYPTOPP_ENABLE_NAMESPACE_WEAK 1
#include <cryptopp/cryptlib.h>
#include <cryptopp/filters.h>
#include <cryptopp/md5.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pkcspad.h>
#include <cryptopp/pssr.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>
#include <cryptopp/sha3.h>

#include <memory>
#include <string>

std::string sign_pss_sha256(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& msg)
{
    CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Signer signer(priv);
    std::string sig;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig)));
    return sig;
}

bool verify_pss_sha256(const CryptoPP::RSA::PublicKey& pub, const std::string& msg, const std::string& sig)
{
    CryptoPP::RSASS<CryptoPP::PSS, CryptoPP::SHA256>::Verifier verifier(pub);
    return verifier.VerifyMessage(reinterpret_cast<const CryptoPP::byte*>(msg.data()), msg.size(),
                                  reinterpret_cast<const CryptoPP::byte*>(sig.data()), sig.size());
}

std::string sign_pssr_recovery(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& msg)
{
    CryptoPP::RSASS<CryptoPP::PSSR, CryptoPP::SHA1>::Signer signer(priv);
    std::string sig;
    CryptoPP::StringSource ss(msg, true,
                              new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig), true));
    return sig;
}

std::string sign_pkcs1_tpl(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& msg)
{
    CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA384>::Signer signer(priv);
    std::string sig;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig)));
    return sig;
}

std::string sign_pkcs1_typedef(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& msg)
{
    CryptoPP::RSASSA_PKCS1v15_SHA256_Signer signer(priv);
    std::string sig(signer.MaxSignatureLength(), '\0');
    size_t len = signer.SignMessage(rng, reinterpret_cast<const CryptoPP::byte*>(msg.data()), msg.size(),
                                    reinterpret_cast<CryptoPP::byte*>(&sig[0]));
    sig.resize(len);
    return sig;
}

bool verify_pkcs1_sha1(const CryptoPP::RSA::PublicKey& pub, const std::string& msg, const std::string& sig)
{
    CryptoPP::RSASSA_PKCS1v15_SHA_Verifier verifier(pub);
    bool ok = false;
    CryptoPP::StringSource ss(sig + msg, true,
                              new CryptoPP::SignatureVerificationFilter(
                                  verifier, new CryptoPP::ArraySink(reinterpret_cast<CryptoPP::byte*>(&ok), sizeof(ok)),
                                  CryptoPP::SignatureVerificationFilter::SIGNATURE_AT_BEGIN |
                                      CryptoPP::SignatureVerificationFilter::PUT_RESULT));
    return ok;
}

bool verify_pkcs1_md5(const CryptoPP::RSA::PublicKey& pub, const std::string& msg, const std::string& sig)
{
    CryptoPP::Weak::RSASSA_PKCS1v15_MD5_Verifier verifier(pub);
    return verifier.VerifyMessage(reinterpret_cast<const CryptoPP::byte*>(msg.data()), msg.size(),
                                  reinterpret_cast<const CryptoPP::byte*>(sig.data()), sig.size());
}

std::string sign_sha3(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& msg)
{
    CryptoPP::RSASS<CryptoPP::PKCS1v15, CryptoPP::SHA3_256>::Signer signer(priv);
    std::string sig;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig)));
    return sig;
}

std::string sign_iso9796(CryptoPP::RandomNumberGenerator& rng, const std::string& msg)
{
    CryptoPP::RSASS_ISO<CryptoPP::SHA1>::Signer signer;
    signer.AccessKey().GenerateRandomWithKeySize(rng, 2048);
    std::string sig;
    CryptoPP::StringSource ss(msg, true, new CryptoPP::SignerFilter(rng, signer, new CryptoPP::StringSink(sig)));
    return sig;
}

namespace app
{
using namespace CryptoPP;
using PssSigner = RSASS<PSS, SHA512>::Signer;

std::unique_ptr<PK_Signer> sign_alias_auto(const RSA::PrivateKey& priv)
{
    auto signer = std::make_unique<PssSigner>(priv);
    return signer;
}
} // namespace app
