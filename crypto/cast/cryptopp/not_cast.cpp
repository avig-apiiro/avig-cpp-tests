// False-positive traps for CAST detection in Crypto++ code: the mode templates are cipher-agnostic, Crypto++ code is
// full of C++ cast operators, and Crypto++ itself has helpers whose names contain "Cast"/"cast".
//
// Expected EncryptionAlgorithm usages:
//   (none for CAST in this file)
// Expected NOT detected:
//   CBC_Mode<Blowfish>::Encryption / CBC_Mode<IDEA>::Encryption | other 64-bit legacy block ciphers in the same templates
//   GCM<Camellia>::Encryption / CamelliaEncryption | Camellia starts with "Ca"; a /^Ca/ or /CA.*/ pattern must not match
//   static_cast / reinterpret_cast / dynamic_cast<SimpleKeyingInterface *> (next to CryptoPP::UnsignedMin) | C++ cast operators
//   ForecastModel / BroadcastChannel (user types) | user identifiers containing "cast"

#include <cryptopp/blowfish.h>
#include <cryptopp/camellia.h>
#include <cryptopp/filters.h>
#include <cryptopp/gcm.h>
#include <cryptopp/idea.h>
#include <cryptopp/modes.h>
#include <cryptopp/secblock.h>

#include <string>

using namespace CryptoPP;

struct ForecastModel {
    double temperature;
};

struct BroadcastChannel {
    unsigned id;
};

std::string other_64_bit_ciphers(const SecByteBlock &key, const byte *iv, const std::string &plain, bool useIdea)
{
    std::string out;
    if (useIdea) {
        CBC_Mode<IDEA>::Encryption enc(key, key.size(), iv);
        StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    } else {
        CBC_Mode<Blowfish>::Encryption enc(key, key.size(), iv);
        StringSource ss(plain, true, new StreamTransformationFilter(enc, new StringSink(out)));
    }
    return out;
}

std::string camellia_gcm(const SecByteBlock &key, const byte *iv, size_t ivLen, const std::string &plain)
{
    std::string out;
    GCM<Camellia>::Encryption enc;
    enc.SetKeyWithIV(key, key.size(), iv, ivLen);
    StringSource ss(plain, true, new AuthenticatedEncryptionFilter(enc, new StringSink(out)));
    CamelliaEncryption raw(key, key.size());
    return out;
}

size_t casts_everywhere(SymmetricCipher &cipher, const std::string &data, const ForecastModel &f,
                        const BroadcastChannel &b)
{
    auto *keying = dynamic_cast<SimpleKeyingInterface *>(&cipher);
    const byte *bytes = reinterpret_cast<const byte *>(data.data());
    size_t n = UnsignedMin(data.size(), static_cast<size_t>(f.temperature) + b.id);
    return keying != nullptr ? n + bytes[0] : n;
}
