// Botan 2.19 (legacy, still packaged by many distros). Public classes Botan::SHAKE_128 (botan/shake.h, ctor arg =
// output BITS) and Botan::SHAKE_128_Cipher (botan/shake_cipher.h). Factory strings: HashFunction::create accepts
// "SHAKE-128" (default 128 output bits: req.arg_as_integer(0, 128)) and "SHAKE-128(<bits>)"; StreamCipher::create
// accepts "SHAKE-128" and "SHAKE-128-XOF". Botan 2 has no XOF class.
//
// Expected EncryptionAlgorithm usages:
//   SHAKE128 | shake128_class            | Botan::SHAKE_128 (ctor arg 256 bits)            | output 256 bits
//   SHAKE128 | shake128_heap             | new Botan::SHAKE_128(512) in std::unique_ptr    | output 512 bits
//   SHAKE128 | shake128_bare_spec        | Botan::HashFunction::create("SHAKE-128")        | output 128 bits (Botan 2 default)
//   SHAKE128 | shake128_sized_spec       | Botan::HashFunction::create_or_throw("SHAKE-128(256)") | output 256 bits
//   SHAKE128 | shake128_cipher_class     | Botan::SHAKE_128_Cipher                         |
//   SHAKE128 | shake128_cipher_spec      | Botan::StreamCipher::create("SHAKE-128")        |
// Expected NOT detected:
//   Botan::HashFunction / Botan::StreamCipher (types) | generic interfaces

#include <botan/hash.h>
#include <botan/shake.h>
#include <botan/shake_cipher.h>
#include <botan/stream_cipher.h>

#include <memory>
#include <string>
#include <vector>

std::vector<uint8_t> shake128_class(const std::vector<uint8_t> &data)
{
    Botan::SHAKE_128 shake(256);
    shake.update(data);
    return shake.final_stdvec();
}

std::unique_ptr<Botan::HashFunction> shake128_heap()
{
    return std::unique_ptr<Botan::HashFunction>(new Botan::SHAKE_128(512));
}

std::unique_ptr<Botan::HashFunction> shake128_bare_spec()
{
    return Botan::HashFunction::create("SHAKE-128");
}

std::unique_ptr<Botan::HashFunction> shake128_sized_spec()
{
    return Botan::HashFunction::create_or_throw("SHAKE-128(256)");
}

std::vector<uint8_t> shake128_cipher_class(const std::vector<uint8_t> &seed, size_t len)
{
    Botan::SHAKE_128_Cipher cipher;
    cipher.set_key(seed);
    std::vector<uint8_t> out(len);
    cipher.write_keystream(out.data(), out.size());
    return out;
}

std::unique_ptr<Botan::StreamCipher> shake128_cipher_spec()
{
    return Botan::StreamCipher::create("SHAKE-128");
}
