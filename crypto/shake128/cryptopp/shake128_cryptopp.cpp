// Crypto++ 8.1+ (checked against 8.9.0): SHAKE128 is the class CryptoPP::SHAKE128 in cryptopp/shake.h
// (Debian/Ubuntu: crypto++/shake.h). class SHAKE128 : public SHAKE_Final<128>; StaticAlgorithmName() = "SHAKE-128";
// default output (DIGESTSIZE) = 32 bytes; ctor SHAKE128(outputSize) sets the output size in BYTES; BLOCKSIZE = 168.
// Output length lives in the ctor argument or in the TruncatedFinal size argument. Crypto++ has no cSHAKE / KMAC.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_default_output      | CryptoPP::SHAKE128 (local, default 32-byte output) |
//   SHAKE128 | shake128_custom_output       | CryptoPP::SHAKE128 shake(64) (output size ctor arg) |
//   SHAKE128 | shake128_truncated_final     | CryptoPP::SHAKE128 + TruncatedFinal               |
//   SHAKE128 | shake128_filter_pipeline     | SHAKE128 (temporary inside HashFilter, using namespace) |
//   SHAKE128 | make_shake128                | std::make_unique<CryptoPP::SHAKE128>              |
//   SHAKE128 | XofHasher alias              | using XofHasher = CryptoPP::SHAKE128              |
//   SHAKE128 | shake128_via_alias           | XofHasher (alias of SHAKE128)                     |
//   SHAKE128 | shake128_template_directly   | CryptoPP::SHAKE_Final<128>                        |
//   SHAKE128 | ShakeHolder<CryptoPP::SHAKE128> | SHAKE128 as a template argument of a user class |
// Expected NOT detected:
//   CryptoPP::SHAKE                    | abstract base for SHAKE128 and SHAKE256 (size unknown)
//   CryptoPP::HashTransformation       | generic interface
//   CryptoPP::SHAKE128::DIGESTSIZE     | size constant, not a use (shake128_sizes)

#include <cryptopp/filters.h>
#include <cryptopp/hex.h>
#include <cryptopp/shake.h>

#include <memory>
#include <string>

std::string shake128_default_output(const std::string &data)
{
    CryptoPP::SHAKE128 shake;
    std::string digest(shake.DigestSize(), '\0');
    shake.CalculateDigest(reinterpret_cast<CryptoPP::byte *>(&digest[0]),
                          reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    return digest;
}

std::string shake128_custom_output(const std::string &data)
{
    CryptoPP::SHAKE128 shake(64);
    shake.Update(reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    std::string digest(64, '\0');
    shake.Final(reinterpret_cast<CryptoPP::byte *>(&digest[0]));
    return digest;
}

std::string shake128_truncated_final(const std::string &data, size_t outLen)
{
    CryptoPP::SHAKE128 shake;
    shake.Update(reinterpret_cast<const CryptoPP::byte *>(data.data()), data.size());
    std::string digest(outLen, '\0');
    shake.TruncatedFinal(reinterpret_cast<CryptoPP::byte *>(&digest[0]), outLen);
    return digest;
}

using namespace CryptoPP;

std::string shake128_filter_pipeline(const std::string &data)
{
    std::string hex;
    SHAKE128 shake;
    StringSource source(data, true, new HashFilter(shake, new HexEncoder(new StringSink(hex))));
    return hex;
}

std::unique_ptr<CryptoPP::HashTransformation> make_shake128()
{
    return std::make_unique<CryptoPP::SHAKE128>();
}

using XofHasher = CryptoPP::SHAKE128;

std::string shake128_via_alias(const std::string &data)
{
    XofHasher hasher;
    std::string digest(XofHasher::DIGESTSIZE, '\0');
    hasher.CalculateDigest(reinterpret_cast<byte *>(&digest[0]), reinterpret_cast<const byte *>(data.data()),
                           data.size());
    return digest;
}

std::string shake128_template_directly(const std::string &data)
{
    CryptoPP::SHAKE_Final<128> shake(48);
    std::string digest(48, '\0');
    shake.CalculateDigest(reinterpret_cast<byte *>(&digest[0]), reinterpret_cast<const byte *>(data.data()),
                          data.size());
    return digest;
}

template <class Xof>
struct ShakeHolder
{
    Xof xof;
};

ShakeHolder<CryptoPP::SHAKE128> make_holder()
{
    return {};
}
