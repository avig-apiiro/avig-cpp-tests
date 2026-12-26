// POCO C++ Libraries SHA-512/256 (checked against pocoproject/poco main 7b75d30, version 1.15.4; same enumerator in
// 1.12.5 and 1.14.2). Poco::SHA2Engine (Poco/SHA2Engine.h, Foundation) is selected ONLY by its constructor argument,
// enumerator SHA2Engine::ALGORITHM::SHA_512_256 (1.12-1.14: plain `enum ALGORITHM`, so `SHA2Engine::SHA_512_256` also
// works; main: `enum class ALGORITHM` + `using enum ALGORITHM;`, so both spellings still compile). There is no
// SHA2Engine512_256 convenience class (only SHA2Engine224/256/384/512) and HMACEngine<> needs an engine with
// BLOCK_SIZE / DIGEST_SIZE enums, so Poco has no native HMAC-SHA-512/256. Poco::Crypto::DigestEngine(name) (PocoCrypto)
// passes the name to OpenSSL EVP_get_digestbyname, so OpenSSL's names apply ("SHA512-256", "SHA2-512/256",
// "SHA-512/256", OID; case-insensitive on 3.x).
//
// Expected EncryptionAlgorithm usages:
//   SHA-512/256 | sha512_256_hex             | Poco::SHA2Engine(Poco::SHA2Engine::SHA_512_256)               | CryptoFunction=digest
//   SHA-512/256 | sha512_256_qualified_enum  | Poco::SHA2Engine(Poco::SHA2Engine::ALGORITHM::SHA_512_256)    | CryptoFunction=digest
//   SHA-512/256 | sha512_256_heap            | std::make_unique<Poco::SHA2Engine>(Poco::SHA2Engine::SHA_512_256) | CryptoFunction=digest
//   SHA-512/256 | FileChecksum (member)      | Poco::SHA2Engine engine_{Poco::SHA2Engine::SHA_512_256}       | CryptoFunction=digest
//   SHA-512/256 | sha512_256_from_constant   | kAlgorithm = Algorithm::SHA_512_256 (constexpr, later passed to SHA2Engine) | CryptoFunction=digest
//   SHA-512/256 | sha512_256_crypto_engine   | Poco::Crypto::DigestEngine("SHA512-256")                      | CryptoFunction=digest
// Expected NOT detected:
//   Poco::DigestEngine::digestToHex / Poco::DigestOutputStream | generic plumbing; the engine construction decides

#include <Poco/Crypto/DigestEngine.h>
#include <Poco/DigestEngine.h>
#include <Poco/DigestStream.h>
#include <Poco/SHA2Engine.h>

#include <istream>
#include <memory>
#include <string>

namespace {

using Algorithm = Poco::SHA2Engine::ALGORITHM;
constexpr Algorithm kAlgorithm = Algorithm::SHA_512_256;

}

std::string sha512_256_hex(const std::string &data)
{
    Poco::SHA2Engine engine(Poco::SHA2Engine::SHA_512_256);
    engine.update(data);
    return Poco::DigestEngine::digestToHex(engine.digest());
}

std::string sha512_256_qualified_enum(const std::string &data)
{
    Poco::SHA2Engine engine(Poco::SHA2Engine::ALGORITHM::SHA_512_256);
    engine.update(data);
    return Poco::DigestEngine::digestToHex(engine.digest());
}

std::unique_ptr<Poco::DigestEngine> sha512_256_heap()
{
    return std::make_unique<Poco::SHA2Engine>(Poco::SHA2Engine::SHA_512_256);
}

class FileChecksum {
public:
    std::string of(std::istream &in)
    {
        Poco::DigestOutputStream out(engine_);
        out << in.rdbuf();
        out.close();
        return Poco::DigestEngine::digestToHex(engine_.digest());
    }

private:
    Poco::SHA2Engine engine_{Poco::SHA2Engine::SHA_512_256};
};

std::string sha512_256_from_constant(const std::string &data)
{
    Poco::SHA2Engine engine(kAlgorithm);
    engine.update(data);
    return Poco::DigestEngine::digestToHex(engine.digest());
}

std::string sha512_256_crypto_engine(const std::string &data)
{
    Poco::Crypto::DigestEngine engine("SHA512-256");
    engine.update(data);
    return Poco::DigestEngine::digestToHex(engine.digest());
}
