// Botan 3 (checked against 3.14 headers and master hash.cpp / xof.cpp / stream_cipher.cpp). SHAKE128 is named ONLY by a
// spec string, exact and case-sensitive, and the accepted form depends on the factory:
//   - Botan::HashFunction::create / create_or_throw: "SHAKE-128(<output bits>)" - the bit count is REQUIRED in Botan 3
//     (master: req.match("SHAKE-128({bits:int})"); 3.0-3.6: algo_name == "SHAKE-128" && arg_count() == 1).
//     Bare "SHAKE-128" returns nullptr here (it meant 128 output bits in Botan 2).
//   - Botan::XOF::create / create_or_throw (3.2+): exactly "SHAKE-128" (no argument).
//   - Botan::StreamCipher::create / create_or_throw: "SHAKE-128" or "SHAKE-128-XOF" (module shake_cipher, Deprecated).
// The SHAKE_128 / SHAKE_128_XOF / SHAKE_128_Cipher classes are internal in Botan 3 (botan/internal/...), so user code
// only reaches SHAKE128 through these strings. Output length: the "(bits)" argument, or the XOF output() size.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_as_hash               | Botan::HashFunction::create("SHAKE-128(256)")       | output 256 bits
//   SHAKE128 | shake128_as_hash_or_throw      | Botan::HashFunction::create_or_throw("SHAKE-128(512)") | output 512 bits
//   SHAKE128 | shake128_xof                   | Botan::XOF::create("SHAKE-128")                     |
//   SHAKE128 | shake128_xof_or_throw          | Botan::XOF::create_or_throw("SHAKE-128")            |
//   SHAKE128 | shake128_from_constant (kShakeSpec) | "SHAKE-128" (constexpr later passed to XOF::create_or_throw) |
//   SHAKE128 | shake128_from_constant (create) | Botan::XOF::create_or_throw(kShakeSpec)            |
//   SHAKE128 | shake128_keystream             | Botan::StreamCipher::create_or_throw("SHAKE-128")   | deprecated module
//   SHAKE128 | shake128_keystream_xof_alias   | Botan::StreamCipher::create("SHAKE-128-XOF")        | deprecated module
// Expected NOT detected:
//   Botan::XOF / Botan::HashFunction / Botan::StreamCipher (types)  | generic interfaces
//   xof->update / xof->output / hash->final                          | generic plumbing

#include <botan/hash.h>
#include <botan/stream_cipher.h>
#include <botan/xof.h>

#include <memory>
#include <string_view>
#include <vector>

std::vector<uint8_t> shake128_as_hash(std::span<const uint8_t> data)
{
    auto hash = Botan::HashFunction::create("SHAKE-128(256)");
    hash->update(data);
    return hash->final_stdvec();
}

std::vector<uint8_t> shake128_as_hash_or_throw(std::span<const uint8_t> data)
{
    std::unique_ptr<Botan::HashFunction> hash = Botan::HashFunction::create_or_throw("SHAKE-128(512)");
    hash->update(data);
    return hash->final_stdvec();
}

std::vector<uint8_t> shake128_xof(std::span<const uint8_t> seed, size_t outLen)
{
    auto xof = Botan::XOF::create("SHAKE-128");
    xof->update(seed);
    return xof->output_stdvec(outLen);
}

std::vector<uint8_t> shake128_xof_or_throw(std::span<const uint8_t> seed)
{
    auto xof = Botan::XOF::create_or_throw("SHAKE-128");
    xof->update(seed);
    std::vector<uint8_t> out(2 * 168);
    xof->output(std::span(out).first(168));
    xof->output(std::span(out).subspan(168));
    return out;
}

constexpr std::string_view kShakeSpec = "SHAKE-128";

std::vector<uint8_t> shake128_from_constant(std::span<const uint8_t> seed)
{
    const auto xof = Botan::XOF::create_or_throw(kShakeSpec);
    xof->update(seed);
    return xof->output_stdvec(32);
}

std::vector<uint8_t> shake128_keystream(std::span<const uint8_t> seed, size_t len)
{
    auto cipher = Botan::StreamCipher::create_or_throw("SHAKE-128");
    cipher->set_key(seed);
    std::vector<uint8_t> out(len);
    cipher->write_keystream(out);
    return out;
}

std::unique_ptr<Botan::StreamCipher> shake128_keystream_xof_alias()
{
    return Botan::StreamCipher::create("SHAKE-128-XOF");
}
