// Crypto++ 8.9 RSA key generation, key loading and encryption. No free function names RSA: the signal is a TYPE
// (CryptoPP::RSA, RSA::PrivateKey / RSA::PublicKey, InvertibleRSAFunction / RSAFunction, RSAES<...>, RSAES_* typedefs).
// Padding lives in the template argument of RSAES (OAEP<H[, MGF]> or PKCS1v15) or in the typedef name.
// KeyLength is a runtime argument of GenerateRandomWithKeySize(rng, bits) / Initialize(rng, bits[, e]).
// Expected EncryptionAlgorithm usages:
//   RSA | keygen_private           | CryptoPP::RSA::PrivateKey + GenerateRandomWithKeySize       | CryptoFunction=keygen KeyLength=3072 (arg 2)
//   RSA | keygen_params            | CryptoPP::InvertibleRSAFunction + GenerateRandomWithKeySize | CryptoFunction=keygen KeyLength=2048
//   RSA | keygen_params            | CryptoPP::RSA::PrivateKey / RSA::PublicKey (constructed from params) | (key objects)
//   RSA | keygen_initialize        | CryptoPP::RSA::PrivateKey::Initialize(rng, 4096, 65537)     | CryptoFunction=keygen KeyLength=4096 (arg 2)
//   RSA | load_der                 | CryptoPP::RSA::PublicKey + Load / BERDecode                | key load
//   RSA | load_components          | CryptoPP::RSAFunction + Initialize(n, e)                   | key load
//   RSA | encrypt_oaep_sha1        | CryptoPP::RSAES_OAEP_SHA_Encryptor                          | CryptoFunction=encrypt Padding=OAEPWithSHA-1AndMGF1Padding
//   RSA | decrypt_oaep_sha1        | CryptoPP::RSAES_OAEP_SHA_Decryptor + PK_DecryptorFilter    | CryptoFunction=decrypt Padding=OAEPWithSHA-1AndMGF1Padding
//   RSA | encrypt_oaep_sha256_tpl  | CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA256>>::Encryptor | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding (hash = template arg of OAEP)
//   RSA | encrypt_oaep_sha256_typedef | CryptoPP::RSAES_OAEP_SHA256_Encryptor (8.x typedef)       | CryptoFunction=encrypt Padding=OAEPWithSHA-256AndMGF1Padding
//   RSA | encrypt_pkcs1            | CryptoPP::RSAES_PKCS1v15_Encryptor                          | CryptoFunction=encrypt Padding=PKCS1Padding
//   RSA | decrypt_pkcs1_tpl        | CryptoPP::RSAES<CryptoPP::PKCS1v15>::Decryptor              | CryptoFunction=decrypt Padding=PKCS1Padding
//   RSA | using_alias              | OaepSha512Encryptor = RSAES<OAEP<SHA512>>::Encryptor (using-alias, `using namespace CryptoPP`) | CryptoFunction=encrypt Padding=OAEPWithSHA-512AndMGF1Padding
//   RSA | owned_auto               | std::make_unique<RSAES_OAEP_SHA_Encryptor> held as PK_Encryptor | CryptoFunction=encrypt Padding=OAEPWithSHA-1AndMGF1Padding
//   RSA | raw_textbook             | CryptoPP::RSAFunction::ApplyFunction                       | CryptoFunction=encrypt Padding=NoPadding
//   RSA | raw_textbook             | CryptoPP::InvertibleRSAFunction::CalculateInverse          | CryptoFunction=decrypt Padding=NoPadding
// Expected NOT detected:
//   CryptoPP::AutoSeededRandomPool, StringSource, StringSink, PK_EncryptorFilter, PK_DecryptorFilter, ByteQueue, Integer | algorithm-agnostic plumbing
//   CryptoPP::PK_Encryptor (base class)                                                         | algorithm-agnostic

#include <cryptopp/cryptlib.h>
#include <cryptopp/filters.h>
#include <cryptopp/integer.h>
#include <cryptopp/oaep.h>
#include <cryptopp/osrng.h>
#include <cryptopp/pkcspad.h>
#include <cryptopp/queue.h>
#include <cryptopp/rsa.h>
#include <cryptopp/sha.h>

#include <memory>
#include <string>

CryptoPP::RSA::PrivateKey keygen_private(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::RSA::PrivateKey priv;
    priv.GenerateRandomWithKeySize(rng, 3072);
    return priv;
}

CryptoPP::RSA::PublicKey keygen_params(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::InvertibleRSAFunction params;
    params.GenerateRandomWithKeySize(rng, 2048);
    CryptoPP::RSA::PrivateKey priv(params);
    CryptoPP::RSA::PublicKey pub(params);
    return pub;
}

CryptoPP::RSA::PrivateKey keygen_initialize(CryptoPP::RandomNumberGenerator& rng)
{
    CryptoPP::RSA::PrivateKey priv;
    priv.Initialize(rng, 4096, 65537);
    return priv;
}

CryptoPP::RSA::PublicKey load_der(const std::string& der)
{
    CryptoPP::RSA::PublicKey pub;
    CryptoPP::StringSource source(der, true);
    pub.Load(source);
    CryptoPP::RSA::PublicKey pkcs1;
    CryptoPP::StringSource source2(der, true);
    pkcs1.BERDecodePublicKey(source2, false, der.size());
    return pub;
}

CryptoPP::RSAFunction load_components(const CryptoPP::Integer& n, const CryptoPP::Integer& e)
{
    CryptoPP::RSAFunction fn;
    fn.Initialize(n, e);
    return fn;
}

std::string encrypt_oaep_sha1(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PublicKey& pub, const std::string& plain)
{
    CryptoPP::RSAES_OAEP_SHA_Encryptor enc(pub);
    std::string cipher(enc.CiphertextLength(plain.size()), '\0');
    enc.Encrypt(rng, reinterpret_cast<const CryptoPP::byte*>(plain.data()), plain.size(),
                reinterpret_cast<CryptoPP::byte*>(&cipher[0]));
    return cipher;
}

std::string decrypt_oaep_sha1(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& cipher)
{
    CryptoPP::RSAES_OAEP_SHA_Decryptor dec(priv);
    std::string plain;
    CryptoPP::StringSource ss(cipher, true,
                              new CryptoPP::PK_DecryptorFilter(rng, dec, new CryptoPP::StringSink(plain)));
    return plain;
}

std::string encrypt_oaep_sha256_tpl(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PublicKey& pub, const std::string& plain)
{
    CryptoPP::RSAES<CryptoPP::OAEP<CryptoPP::SHA256>>::Encryptor enc(pub);
    std::string cipher;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::PK_EncryptorFilter(rng, enc, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string encrypt_oaep_sha256_typedef(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PublicKey& pub, const std::string& plain)
{
    CryptoPP::RSAES_OAEP_SHA256_Encryptor enc(pub);
    std::string cipher;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::PK_EncryptorFilter(rng, enc, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string encrypt_pkcs1(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PublicKey& pub, const std::string& plain)
{
    CryptoPP::RSAES_PKCS1v15_Encryptor enc(pub);
    std::string cipher;
    CryptoPP::StringSource ss(plain, true,
                              new CryptoPP::PK_EncryptorFilter(rng, enc, new CryptoPP::StringSink(cipher)));
    return cipher;
}

std::string decrypt_pkcs1_tpl(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::RSA::PrivateKey& priv, const std::string& cipher)
{
    CryptoPP::RSAES<CryptoPP::PKCS1v15>::Decryptor dec(priv);
    std::string plain;
    CryptoPP::StringSource ss(cipher, true,
                              new CryptoPP::PK_DecryptorFilter(rng, dec, new CryptoPP::StringSink(plain)));
    return plain;
}

namespace app
{
using namespace CryptoPP;
using OaepSha512Encryptor = RSAES<OAEP<SHA512>>::Encryptor;

std::string using_alias(RandomNumberGenerator& rng, const RSA::PublicKey& pub, const std::string& plain)
{
    OaepSha512Encryptor enc(pub);
    std::string cipher;
    StringSource ss(plain, true, new PK_EncryptorFilter(rng, enc, new StringSink(cipher)));
    return cipher;
}

std::unique_ptr<PK_Encryptor> owned_auto(const RSA::PublicKey& pub)
{
    auto enc = std::make_unique<RSAES_OAEP_SHA_Encryptor>(pub);
    return enc;
}
} // namespace app

CryptoPP::Integer raw_textbook(CryptoPP::RandomNumberGenerator& rng, const CryptoPP::InvertibleRSAFunction& priv,
                               const CryptoPP::Integer& m)
{
    const CryptoPP::RSAFunction& pub = priv;
    CryptoPP::Integer c = pub.ApplyFunction(m);
    return priv.CalculateInverse(rng, c);
}
