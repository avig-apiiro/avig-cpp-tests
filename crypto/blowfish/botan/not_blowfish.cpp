// False-positive traps for Blowfish detection in Botan code.
// bcrypt is Blowfish-based internally (EksBlowfish), but every other LIM language models bcrypt password hashing as a
// separate technology with no "algorithm" label (Go.Bcrypt.json, Python.Bcrypt.json, Rust.Bcrypt.json,
// Java.Jbcrypt.json, Node.Bcrypt.json, ...), so bcrypt APIs must NOT produce algorithm=Blowfish.
//
// Expected EncryptionAlgorithm usages:
//   (none for Blowfish in this file)
// Expected NOT detected:
//   Botan::generate_bcrypt / Botan::check_bcrypt (botan/bcrypt)          | bcrypt password hashing (separate technology)
//   Botan::PasswordHashFamily::create("Bcrypt-PBKDF") (botan/pwdhash)     | OpenSSH bcrypt_pbkdf KDF, not a Blowfish cipher use
//   Botan::Bcrypt_PBKDF_Family (botan/bcrypt_pbkdf)                       | same
//   botan_bcrypt_generate / botan_bcrypt_is_valid (botan/ffi)             | bcrypt via FFI
//   BlockCipher::create("Twofish")                                        | Twofish - different algorithm, "fish" suffix
//   BlockCipher::create("Threefish-512")                                  | Threefish - different algorithm
//   Cipher_Mode::create("CAST-128/CBC/PKCS7")                             | CAST-128, another 64-bit cipher
//   Cipher_Mode::create("blowfish/CBC/PKCS7")                             | wrong case: Botan names are case-sensitive, returns nullptr

#include <botan/auto_rng.h>
#include <botan/bcrypt.h>
#include <botan/bcrypt_pbkdf.h>
#include <botan/block_cipher.h>
#include <botan/cipher_mode.h>
#include <botan/ffi.h>
#include <botan/pwdhash.h>

#include <memory>
#include <string>
#include <vector>

std::string hash_password(const std::string &password)
{
    Botan::AutoSeeded_RNG rng;
    return Botan::generate_bcrypt(password, rng, 12);
}

bool verify_password(const std::string &password, const std::string &hash)
{
    return Botan::check_bcrypt(password, hash);
}

std::vector<uint8_t> bcrypt_pbkdf(const std::string &password, const std::vector<uint8_t> &salt)
{
    auto family = Botan::PasswordHashFamily::create("Bcrypt-PBKDF");
    auto pwdhash = family->from_params(16);
    std::vector<uint8_t> out(32);
    pwdhash->derive_key(out.data(), out.size(), password.data(), password.size(), salt.data(), salt.size());
    return out;
}

std::unique_ptr<Botan::PasswordHashFamily> bcrypt_pbkdf_family()
{
    return std::make_unique<Botan::Bcrypt_PBKDF_Family>();
}

int ffi_bcrypt(const char *password, uint8_t out[64], size_t *outLen)
{
    botan_rng_t rng = nullptr;
    botan_rng_init(&rng, nullptr);
    int rc = botan_bcrypt_generate(out, outLen, password, rng, 12, 0);
    botan_rng_destroy(rng);
    return rc == 0 && botan_bcrypt_is_valid(password, reinterpret_cast<const char *>(out)) == 0;
}

void other_fish()
{
    auto twofish = Botan::BlockCipher::create("Twofish");
    auto threefish = Botan::BlockCipher::create("Threefish-512");
    auto cast = Botan::Cipher_Mode::create("CAST-128/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
    (void)twofish;
    (void)threefish;
    (void)cast;
}

std::unique_ptr<Botan::Cipher_Mode> wrong_case()
{
    return Botan::Cipher_Mode::create("blowfish/CBC/PKCS7", Botan::Cipher_Dir::Encryption);
}
