// Crypto++ 8.1+ (checked against 8.9.0): SHAKE256 is the class CryptoPP::SHAKE256 in cryptopp/shake.h
// (Debian/Ubuntu: crypto++/shake.h). class SHAKE256 : public SHAKE_Final<256>; StaticAlgorithmName() = "SHAKE-256";
// default output (DIGESTSIZE) = 64 bytes; ctor SHAKE256(outputSize) sets the output size in BYTES; BLOCKSIZE = 136.
// Output length lives in the ctor argument or in the TruncatedFinal size argument. Crypto++ has no cSHAKE / KMAC.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_default_output      | CryptoPP::SHAKE256 (local, default 64-byte output) |
//   SHAKE256 | shake256_custom_output       | CryptoPP::SHAKE256 shake(32) (output size ctor arg) |
//   SHAKE256 | shake256_truncated_final     | CryptoPP::SHAKE256 + TruncatedFinal               |
//   SHAKE256 | shake256_filter_pipeline     | SHAKE256 (temporary inside HashFilter, using namespace) |
//   SHAKE256 | make_shake256                | std::make_unique<CryptoPP::SHAKE256>              |
//   SHAKE256 | XofHasher alias              | using XofHasher = CryptoPP::SHAKE256              |
//   SHAKE256 | shake256_via_alias           | XofHasher (alias of SHAKE256)                     |
//   SHAKE256 | shake256_template_directly   | CryptoPP::SHAKE_Final<256>                        |
//   SHAKE256 | ShakeHolder<CryptoPP::SHAKE256> | SHAKE256 as a template argument of a user class |
// Expected NOT detected:
//   CryptoPP::SHAKE                    | abstract base for SHAKE128 and SHAKE256 (size unknown)
//   CryptoPP::HashTransformation       | generic interface
//   CryptoPP::SHAKE256::DIGESTSIZE     | size constant, not a use (shake256_sizes)

#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/shake.h>

#include <memory>
#include <string>

std::string shake256_default_output(const std::string &data)
{
    CryptoPP::SHAKE256 shake;
    std::string digest(shake.DigestSize(), '\0');
    shake.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                          reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string shake256_custom_output(const std::string &data)
{
    CryptoPP::SHAKE256 shake(32);
    shake.Update(reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    std::string digest(shake.DigestSize(), '\0');
    shake.Final(reinterpret_cast<CryptoPP::byte *>(&digest[0]));
    return digest;
}

std::string shake256_truncated_final(const std::string &data, size_t outLen)
{
    CryptoPP::SHAKE256 shake;
    shake.Update(reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    std::string digest(outLen, '\0');
    shake.TruncatedFinal(reinterpret_cast<CryptoPP::byte *>(&digest[0]), outLen);
    return digest;
}

using namespace CryptoPP;

std::string shake256_filter_pipeline(const std::string &data)
{
    std::string hex;
    SHAKE256 shake;
    StringSource source(data, true, new HashFilter(shake, new HexEncoder(new StringSink(hex))));
    return hex;
}

std::unique_ptr<HashTransformation> make_shake256()
{
    return std::make_unique<CryptoPP::SHAKE256>(48);
}

using XofHasher = CryptoPP::SHAKE256;

std::string shake256_via_alias(const std::string &data)
{
    XofHasher hasher;
    std::string digest(hasher.DigestSize(), '\0');
    hasher.CalculateDigest(reinterpret_cast<byte *>(&digest[0]), reinterpret_cast<const byte *>(data.data()),
                           data.size());
    return digest;
}

std::string shake256_template_directly(const std::string &data)
{
    CryptoPP::SHAKE_Final<256> shake(64);
    std::string digest(shake.DigestSize(), '\0');
    shake.CalculateDigest(reinterpret_cast<byte *>(&digest[0]), reinterpret_cast<const byte *>(data.data()),
                          data.size());
    return digest;
}

template <typename Xof>
struct ShakeHolder
{
    Xof xof;
};

ShakeHolder<CryptoPP::SHAKE256> holder;

unsigned int shake256_sizes()
{
    return static_cast<unsigned int>(CryptoPP::SHAKE256::DIGESTSIZE) + CryptoPP::SHAKE256::BLOCKSIZE;
}
