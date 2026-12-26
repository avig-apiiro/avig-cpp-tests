// Botan 2.19 (legacy, still packaged by many distros). Public class Botan::SHAKE_256 (botan/shake.h, ctor arg = output
// BITS). Factory: HashFunction::create accepts "SHAKE-256" (default 256 output bits: req.arg_as_integer(0, 256)) and
// "SHAKE-256(<bits>)". Botan 2 has no SHAKE-256 stream cipher (only SHAKE_128_Cipher / "SHAKE-128") and no XOF class.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE256 | shake256_class            | Botan::SHAKE_256 (ctor arg 512 bits)            | output 512 bits
//   SHAKE256 | shake256_heap             | new Botan::SHAKE_256(256) in std::unique_ptr    | output 256 bits
//   SHAKE256 | shake256_bare_spec        | Botan::HashFunction::create("SHAKE-256")        | output 256 bits (Botan 2 default)
//   SHAKE256 | shake256_sized_spec       | Botan::HashFunction::create_or_throw("SHAKE-256(512)") | output 512 bits
// Expected NOT detected:
//   Botan::HashFunction (type)            | generic interface
//   Botan::SHAKE_128_Cipher (shake128_cipher_not_256) | SHAKE128 label, not SHAKE256

#include <botan/hash.h>
#include <botan/shake.h>
#include <botan/shake_cipher.h>

#include <memory>
#include <string>
#include <vector>

std::vector<uint8_t> shake256_class(const std::vector<uint8_t> &data)
{
    Botan::SHAKE_256 shake(512);
    shake.update(data);
    return shake.final_stdvec();
}

std::unique_ptr<Botan::HashFunction> shake256_heap()
{
    return std::unique_ptr<Botan::HashFunction>(new Botan::SHAKE_256(256));
}

std::unique_ptr<Botan::HashFunction> shake256_bare_spec()
{
    return Botan::HashFunction::create("SHAKE-256");
}

std::unique_ptr<Botan::HashFunction> shake256_sized_spec()
{
    return Botan::HashFunction::create_or_throw("SHAKE-256(512)");
}

std::vector<uint8_t> shake128_cipher_not_256(const std::vector<uint8_t> &seed, size_t len)
{
    Botan::SHAKE_128_Cipher cipher;
    cipher.set_key(seed);
    std::vector<uint8_t> out(len);
    cipher.write_keystream(out.data(), out.size());
    return out;
}
