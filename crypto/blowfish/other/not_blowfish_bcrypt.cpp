// bcrypt password hashing and other look-alikes outside the five sampled libraries.
// bcrypt runs the EksBlowfish key schedule internally, but every other LIM language models bcrypt as a separate
// password-hashing technology with Types ["Encryption"] and no "algorithm" label (Go.Bcrypt.json, Python.Bcrypt.json,
// Rust.Bcrypt.json, Java.Jbcrypt.json, Kotlin.Bcrypt.json, Node.Bcrypt.json, Scala.ScalaBcrypt.json, ...). Follow
// that: none of the calls below may produce algorithm=Blowfish.
//
// Expected EncryptionAlgorithm usages:
//   (none for Blowfish in this file)
// Expected NOT detected:
//   blowfish_bcrypt_hash / blowfish_bcrypt_verify (nettle/blowfish) | bcrypt, declared in the SAME header as Nettle's Blowfish cipher - an Imports-only rule on nettle/blowfish would wrongly match this file
//   crypt(password, "$2b$12$...") (unistd / crypt)                  | libc / libxcrypt crypt(3) with a bcrypt salt prefix
//   crypt_gensalt_ra("$2b$", 12, ...) (crypt, libxcrypt)             | bcrypt salt generation
//   bcrypt_newhash / bcrypt_checkpass (pwd, OpenBSD libc)            | bcrypt
//   bcrypt_gensalt / bcrypt_hashpw / bcrypt_checkpw (bcrypt/bcrypt, trusch/libbcrypt) | bcrypt
//   BCrypt::generateHash / BCrypt::validatePassword (bcrypt/BCrypt, trusch/libbcrypt C++ wrapper) | bcrypt
//   bcrypt::generateHash / bcrypt::validatePassword (bcrypt, hilch/Bcrypt.cpp) | bcrypt
//   BCryptOpenAlgorithmProvider(..., BCRYPT_AES_ALGORITHM, ...) (bcrypt, Windows CNG) | "BCrypt" is the CNG API prefix, unrelated to bcrypt hashing; CNG has no Blowfish at all
//   gcry_cipher_open(..., GCRY_CIPHER_TWOFISH, ...) (gcrypt)         | Twofish
//   gcry_cipher_map_name("TWOFISH") (gcrypt)                         | Twofish by name - a "fish$"-style regex would wrongly match

#include <gcrypt.h>
#include <nettle/blowfish.h>
#include <unistd.h>

#include <cstdint>
#include <cstring>
#include <string>

#if __has_include(<crypt.h>)
#include <crypt.h>
#define HAVE_LIBXCRYPT 1
#endif

#if defined(__OpenBSD__)
#include <pwd.h>
#endif

#if __has_include(<bcrypt/BCrypt.hpp>)
#include <bcrypt/BCrypt.hpp>
#include <bcrypt/bcrypt.h>
#define HAVE_TRUSCH_LIBBCRYPT 1
#endif

#if defined(_WIN32)
#include <windows.h>
#include <bcrypt.h>
#endif

bool nettle_bcrypt(const std::string &password, const uint8_t salt[BLOWFISH_BCRYPT_BINSALT_SIZE],
                   uint8_t out[BLOWFISH_BCRYPT_HASH_SIZE])
{
    const char *scheme = "$2b$";
    int ok = blowfish_bcrypt_hash(out, password.size(), reinterpret_cast<const uint8_t *>(password.data()),
                                  std::strlen(scheme), reinterpret_cast<const uint8_t *>(scheme), 12, salt);
    return ok && blowfish_bcrypt_verify(password.size(), reinterpret_cast<const uint8_t *>(password.data()),
                                        std::strlen(reinterpret_cast<const char *>(out)), out);
}

std::string libc_crypt(const char *password)
{
    const char *hash = crypt(password, "$2b$12$abcdefghijklmnopqrstuu");
    return hash ? hash : "";
}

#if defined(HAVE_LIBXCRYPT)
std::string libxcrypt_gensalt()
{
    char *salt = crypt_gensalt_ra("$2b$", 12, nullptr, 0);
    std::string s = salt ? salt : "";
    free(salt);
    return s;
}
#endif

#if defined(__OpenBSD__)
bool openbsd_bcrypt(const char *password, char hash[128])
{
    bcrypt_newhash(password, 12, hash, 128);
    return bcrypt_checkpass(password, hash) == 0;
}
#endif

#if defined(HAVE_TRUSCH_LIBBCRYPT)
bool trusch_bcrypt(const char *password)
{
    char salt[BCRYPT_HASHSIZE];
    char hash[BCRYPT_HASHSIZE];
    bcrypt_gensalt(12, salt);
    bcrypt_hashpw(password, salt, hash);
    std::string h = BCrypt::generateHash(password);
    return bcrypt_checkpw(password, hash) == 0 && BCrypt::validatePassword(password, h);
}
#endif

// hilch/Bcrypt.cpp is normally pulled in with #include "bcrypt.h"; its two functions are declared here so the file
// parses on any host.
namespace bcrypt {
std::string generateHash(const std::string &password, unsigned rounds = 10);
bool validatePassword(const std::string &password, const std::string &hash);
}

bool hilch_bcrypt(const std::string &password)
{
    std::string hash = bcrypt::generateHash(password, 12);
    return bcrypt::validatePassword(password, hash);
}

#if defined(_WIN32)
bool cng_aes()
{
    BCRYPT_ALG_HANDLE h = nullptr;
    NTSTATUS status = BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, nullptr, 0);
    BCryptCloseAlgorithmProvider(h, 0);
    return status == 0;
}
#endif

gcry_error_t gcrypt_twofish(gcry_cipher_hd_t *h)
{
    int byName = gcry_cipher_map_name("TWOFISH");
    (void)byName;
    return gcry_cipher_open(h, GCRY_CIPHER_TWOFISH, GCRY_CIPHER_MODE_CBC, 0);
}
