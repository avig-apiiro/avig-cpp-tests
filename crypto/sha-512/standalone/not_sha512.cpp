// Standalone/user-code false-positive traps for SHA-512: Ed25519 (which hashes with SHA-512 internally), SHA-512-crypt
// password strings, and identifiers/strings that contain "sha512" but perform no hashing.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512)
// Expected NOT detected:
//   ed25519_create_keypair / ed25519_sign / ed25519_verify (orlp/ed25519) | Ed25519 (EdDSA label); SHA-512 runs inside the library, not named by the caller
//   sha384_init / sha384 (ogay sha2.h) on a sha512_ctx                    | SHA-384
//   crypt(password, "$6$...") / crypt_r                                   | glibc SHA-512-crypt; no LIM language detects crypt(3) schemes (optional, see RESEARCH.md)
//   ArtifactManifest::sha512 (member), "sha512" JSON key                  | data field holding a checksum computed elsewhere
//   "sha512-" SRI prefix, "SHA512SUMS" / ".sha512" file names             | strings
//   ChecksumKind::Sha512 (user enum)                                      | user enum, no library call
//   verify_sha512_hex(...) (user function, compares hex strings)          | user identifier, no hashing
//   CSHA512::OUTPUT_SIZE / SHA512_DIGEST_SIZE                             | size constants

#include "bitcoin/crypto/sha512.h"
#include "ogay/sha2.h"
#include "orlp-ed25519/ed25519.h"

#include <unistd.h>

#include <array>
#include <map>
#include <string>
#include <vector>

enum class ChecksumKind
{
    Sha256,
    Sha512,
};

struct ArtifactManifest
{
    std::string name;
    std::string sha512;
    ChecksumKind kind = ChecksumKind::Sha512;
};

std::array<unsigned char, 64> ed25519_signature(const std::string &message, const unsigned char seed[32])
{
    unsigned char public_key[32];
    unsigned char private_key[64];
    ed25519_create_keypair(public_key, private_key, seed);
    std::array<unsigned char, 64> signature{};
    ed25519_sign(signature.data(), reinterpret_cast<const unsigned char *>(message.data()), message.size(),
                 public_key, private_key);
    return signature;
}

bool ed25519_check(const unsigned char signature[64], const std::string &message, const unsigned char public_key[32])
{
    return ed25519_verify(signature, reinterpret_cast<const unsigned char *>(message.data()), message.size(),
                          public_key) == 1;
}

std::array<unsigned char, SHA384_DIGEST_SIZE> sha384_digest(const std::string &message)
{
    std::array<unsigned char, SHA384_DIGEST_SIZE> out{};
    sha384(reinterpret_cast<const uint8 *>(message.data()), message.size(), out.data());
    return out;
}

std::string sha512_crypt_password(const std::string &password)
{
    const char *hashed = crypt(password.c_str(), "$6$rounds=656000$saltsalt$");
    return hashed != nullptr ? hashed : "";
}

std::map<std::string, std::string> manifest_json(const ArtifactManifest &manifest)
{
    return {{"name", manifest.name}, {"sha512", manifest.sha512}};
}

std::string integrity_attribute(const std::string &base64_digest)
{
    return "sha512-" + base64_digest;
}

std::vector<std::string> checksum_files()
{
    return {"SHA512SUMS", "release.tar.gz.sha512"};
}

bool verify_sha512_hex(const std::string &expected, const std::string &actual)
{
    return expected == actual;
}

size_t digest_sizes()
{
    return CSHA512::OUTPUT_SIZE + SHA512_DIGEST_SIZE;
}
