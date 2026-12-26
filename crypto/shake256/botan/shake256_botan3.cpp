// Botan 3 (checked against 3.14 headers and master hash.cpp / xof.cpp / stream_cipher.cpp / ed448.cpp). SHAKE256 is
// named ONLY by a spec string, exact and case-sensitive, and the accepted form depends on the factory:
//   - Botan::HashFunction::create / create_or_throw: "SHAKE-256(<output bits>)" - the bit count is REQUIRED in Botan 3
//     (master: req.match("SHAKE-256({bits:int})"); 3.0: algo_name == "SHAKE-256" && arg_count() == 1).
//     Bare "SHAKE-256" returns nullptr here (it meant 256 output bits in Botan 2).
//   - Botan::XOF::create / create_or_throw (3.2+): exactly "SHAKE-256" (no argument).
//   - Botan::StreamCipher::create / create_or_throw (3.0+; Botan 2 had only SHAKE-128): "SHAKE-256" or "SHAKE-256-XOF"
//     (module shake_cipher, lifecycle Deprecated).
//   - Ed448: arg 2 of Botan::PK_Signer / PK_Verifier with an Ed448 key selects Ed448ph with that prehash
//     ("SHAKE-256(512)" is the RFC 8032 prehash); "" / "Pure" is plain Ed448 (internal SHAKE-256(912), not reported).
// The SHAKE_256 / SHAKE_256_XOF / SHAKE_256_Cipher classes are internal in Botan 3 (botan/internal/...), so user code
// only reaches SHAKE256 through these strings. Output length: the "(bits)" argument, or the XOF output() size.
// cSHAKE-256 (cSHAKE_256_XOF) is internal only - "not exposed via XOF::create()" - so Botan has no public cSHAKE256.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_as_hash               | Botan::HashFunction::create("SHAKE-256(512)")       | output 512 bits
//   SHAKE256 | shake256_as_hash_or_throw      | Botan::HashFunction::create_or_throw("SHAKE-256(256)") | output 256 bits
//   SHAKE256 | shake256_xof                   | Botan::XOF::create("SHAKE-256")                     |
//   SHAKE256 | shake256_xof_or_throw          | Botan::XOF::create_or_throw("SHAKE-256")            |
//   SHAKE256 | shake256_from_constant (kShakeSpec) | "SHAKE-256" (constexpr later passed to XOF::create_or_throw) |
//   SHAKE256 | shake256_from_constant (create) | Botan::XOF::create_or_throw(kShakeSpec)            |
//   SHAKE256 | shake256_keystream             | Botan::StreamCipher::create_or_throw("SHAKE-256")   | deprecated module
//   SHAKE256 | shake256_keystream_xof_alias   | Botan::StreamCipher::create("SHAKE-256-XOF")        | deprecated module
//   SHAKE256 | ed448ph_sign                   | Botan::PK_Signer(key, rng, "SHAKE-256(512)")        | prehash of Ed448ph, output 512 bits
// Expected NOT detected:
//   Botan::XOF / Botan::HashFunction / Botan::StreamCipher (types)  | generic interfaces
//   xof->update / xof->output / hash->final                          | generic plumbing
//   Botan::PK_Signer(key, rng, "Pure") (ed448_pure_sign)             | plain Ed448 (own label); its internal SHAKE256 is not a use

#include <botan/hash.h>
#include <botan/pk_keys.h>
#include <botan/pubkey.h>
#include <botan/rng.h>
#include <botan/stream_cipher.h>
#include <botan/xof.h>

#include <memory>
#include <string_view>
#include <vector>

std::vector<uint8_t> shake256_as_hash(std::span<const uint8_t> data)
{
    auto hash = Botan::HashFunction::create("SHAKE-256(512)");
    hash->update(data);
    return hash->final_stdvec();
}

std::vector<uint8_t> shake256_as_hash_or_throw(std::span<const uint8_t> data)
{
    std::unique_ptr<Botan::HashFunction> hash = Botan::HashFunction::create_or_throw("SHAKE-256(256)");
    hash->update(data);
    return hash->final_stdvec();
}

std::vector<uint8_t> shake256_xof(std::span<const uint8_t> seed, size_t outLen)
{
    auto xof = Botan::XOF::create("SHAKE-256");
    xof->update(seed);
    return xof->output_stdvec(outLen);
}

std::vector<uint8_t> shake256_xof_or_throw(std::span<const uint8_t> seed)
{
    auto xof = Botan::XOF::create_or_throw("SHAKE-256");
    xof->update(seed);
    std::vector<uint8_t> out(2 * 136);
    xof->output(std::span(out).first(136));
    xof->output(std::span(out).subspan(136));
    return out;
}

constexpr std::string_view kShakeSpec = "SHAKE-256";

std::vector<uint8_t> shake256_from_constant(std::span<const uint8_t> seed)
{
    const auto xof = Botan::XOF::create_or_throw(kShakeSpec);
    xof->update(seed);
    return xof->output_stdvec(64);
}

std::vector<uint8_t> shake256_keystream(std::span<const uint8_t> seed, size_t len)
{
    auto cipher = Botan::StreamCipher::create_or_throw("SHAKE-256");
    cipher->set_key(seed);
    std::vector<uint8_t> out(len);
    cipher->write_keystream(out);
    return out;
}

std::unique_ptr<Botan::StreamCipher> shake256_keystream_xof_alias()
{
    return Botan::StreamCipher::create("SHAKE-256-XOF");
}

std::vector<uint8_t> ed448ph_sign(const Botan::Private_Key &ed448Key, Botan::RandomNumberGenerator &rng,
                                  std::span<const uint8_t> message)
{
    Botan::PK_Signer signer(ed448Key, rng, "SHAKE-256(512)");
    return signer.sign_message(message, rng);
}

std::vector<uint8_t> ed448_pure_sign(const Botan::Private_Key &ed448Key, Botan::RandomNumberGenerator &rng,
                                     std::span<const uint8_t> message)
{
    Botan::PK_Signer signer(ed448Key, rng, "Pure");
    return signer.sign_message(message, rng);
}
