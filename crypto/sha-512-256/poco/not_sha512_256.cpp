// False-positive traps for Poco SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   Poco::SHA2Engine engine;  (no argument)              | the default is SHA_256 - SHA-256, not SHA-512/256
//   Poco::SHA2Engine(Poco::SHA2Engine::SHA_512)           | SHA-512
//   Poco::SHA2Engine(Poco::SHA2Engine::SHA_512_224)       | SHA-512/224
//   Poco::SHA2Engine512 / Poco::SHA2Engine256             | SHA-512 / SHA-256 convenience classes
//   Poco::Crypto::DigestEngine("SHA512") / ("SHA3-256")  | SHA-512 / SHA3-256 via OpenSSL
//   algorithm == "SHA-512-256" (HTTP Digest, RFC 7616)    | protocol token comparison, no hashing; Poco::Net::HTTPDigestCredentials
//                                                        | hashes it internally with SHA2Engine(SHA_512_256) - library code, not a user call

#include <Poco/Crypto/DigestEngine.h>
#include <Poco/SHA2Engine.h>

#include <memory>
#include <string>

std::string default_engine_is_sha256(const std::string &data)
{
    Poco::SHA2Engine engine;
    engine.update(data);
    return Poco::DigestEngine::digestToHex(engine.digest());
}

std::unique_ptr<Poco::SHA2Engine> sha512_engine()
{
    return std::make_unique<Poco::SHA2Engine>(Poco::SHA2Engine::SHA_512);
}

std::unique_ptr<Poco::SHA2Engine> sha512_224_engine()
{
    return std::make_unique<Poco::SHA2Engine>(Poco::SHA2Engine::ALGORITHM::SHA_512_224);
}

std::string convenience_classes(const std::string &data)
{
    Poco::SHA2Engine512 sha512;
    Poco::SHA2Engine256 sha256;
    sha512.update(data);
    sha256.update(data);
    return Poco::DigestEngine::digestToHex(sha512.digest()) + Poco::DigestEngine::digestToHex(sha256.digest());
}

std::string crypto_engine_other(const std::string &data, bool sha3)
{
    Poco::Crypto::DigestEngine engine(sha3 ? "SHA3-256" : "SHA512");
    engine.update(data);
    return Poco::DigestEngine::digestToHex(engine.digest());
}

bool is_sha512_256_challenge(const std::string &algorithm)
{
    return algorithm == "SHA-512-256" || algorithm == "SHA-512-256-sess";
}
