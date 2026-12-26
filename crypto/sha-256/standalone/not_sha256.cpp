// Standalone/user-code false-positive traps for SHA-256: identifiers and strings that contain "sha256" but perform no
// hashing, plus non-hashing helpers of the vendored libraries.
//
// Expected EncryptionAlgorithm usages:
//   (none)
// Expected NOT detected:
//   ArtifactManifest::sha256 (member), "sha256" JSON key          | data field holding a checksum computed elsewhere
//   "sha256:" OCI/Docker digest prefix                            | string format
//   "SHA256SUMS" / ".sha256" file names                           | file names
//   ChecksumKind::Sha256 (user enum)                              | user enum, no library call
//   verify_sha256_hex(...) (user function, compares hex strings)  | user identifier, no hashing
//   SHA256AutoDetect()                                            | Bitcoin Core implementation selector, no hashing
//   CSHA256::OUTPUT_SIZE                                          | size constant
//   picosha2::bytes_to_hex_string                                 | hex encoding only

#include "bitcoin/crypto/sha256.h"
#include "picosha2/picosha2.h"

#include <map>
#include <string>
#include <vector>

enum class ChecksumKind
{
    Md5,
    Sha256,
};

struct ArtifactManifest
{
    std::string name;
    std::string sha256;
    ChecksumKind kind = ChecksumKind::Sha256;
};

std::map<std::string, std::string> to_json(const ArtifactManifest &manifest)
{
    return {{"name", manifest.name}, {"sha256", manifest.sha256}};
}

std::string image_reference(const std::string &repo, const std::string &hex)
{
    return repo + "@sha256:" + hex;
}

std::vector<std::string> checksum_files()
{
    return {"SHA256SUMS", "release.tar.gz.sha256"};
}

bool verify_sha256_hex(const std::string &expected, const std::string &actual)
{
    return expected == actual;
}

std::string selected_sha256_implementation()
{
    return SHA256AutoDetect();
}

size_t sha256_output_size()
{
    return CSHA256::OUTPUT_SIZE;
}

std::string hexify(const std::vector<unsigned char> &bytes)
{
    return picosha2::bytes_to_hex_string(bytes);
}
