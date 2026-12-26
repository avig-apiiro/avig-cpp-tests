// False-positive traps for OpenSSL SHA-512/256 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-512/256)
// Expected NOT detected:
//   EVP_sha512 / SHA512 / EVP_MD_fetch(..., "SHA2-512", ...)   | plain SHA-512 (same compression function, different IV)
//   sha512_truncated_to_256                                     | SHA-512 output cut to 32 bytes: NOT SHA-512/256 (different IV, different digest) - label SHA-512
//   EVP_sha512_224 / EVP_MD_fetch(..., "SHA2-512/224" | "SHA512-224", ...) | SHA-512/224, the sibling truncation
//   EVP_sha256 / EVP_MD_fetch(..., "SHA-256", ...)              | SHA-256: same 256-bit output, different algorithm
//   EVP_sha3_256 / EVP_MD_fetch(..., "SHA3-256", ...)           | SHA3-256; also "SHA3-512" - regex must be anchored
//   EVP_get_digestbyname("md_gost12_256")                       | Streebog-256 (GOST R 34.11-2012, 512-bit state)
//   EVP_MD_fetch(..., "BLAKE2B-512", ...) / "BLAKE2S-256"       | BLAKE2
//   EVP_MD_fetch(..., "SHA512/256" | "SHA-512-256" | "SHA512_256", ...) | spellings OpenSSL REJECTS (NULL); "SHA-512-256" is Botan's name
//   EVP_get_digestbyname("RSA-SHA512/256") / NID_sha512_256WithRSAEncryption | combined RSA-signature names (RSA label by the cross-language rule), although the lookup returns the SHA-512/256 digest
//   OBJ_nid2sn(NID_sha512_256) / EVP_MD_is_a(md, "SHA2-512/256") / EVP_MD_get_type(md) == NID_sha512_256 | inspection, no hashing
//   SHA512_CTX on its own                                       | context type shared by SHA-384, SHA-512 (and SHA-512/256 in BoringSSL)
//   sha512_256 local / Record::sha512_256 / "sha512_256" JSON key | identifiers and strings that merely contain the name

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/sha.h>
#include <openssl/x509.h>

#include <cstring>
#include <string>
#include <vector>

const EVP_MD *sha512_digest()
{
    return EVP_sha512();
}

std::vector<unsigned char> sha512_truncated_to_256(const std::string &data)
{
    unsigned char full[SHA512_DIGEST_LENGTH];
    SHA512(reinterpret_cast<const unsigned char *>(data.data()), data.size(), full);
    return std::vector<unsigned char>(full, full + 32);
}

EVP_MD *sha512_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA2-512", nullptr);
}

const EVP_MD *sha512_224_digest()
{
    return EVP_sha512_224();
}

EVP_MD *sha512_224_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA2-512/224", nullptr);
}

const EVP_MD *sha512_224_short_name()
{
    return EVP_get_digestbyname("SHA512-224");
}

const EVP_MD *sha256_digest()
{
    return EVP_sha256();
}

EVP_MD *sha256_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA-256", nullptr);
}

const EVP_MD *sha3_256_digest()
{
    return EVP_sha3_256();
}

EVP_MD *sha3_256_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA3-256", nullptr);
}

EVP_MD *sha3_512_by_name()
{
    return EVP_MD_fetch(nullptr, "SHA3-512", nullptr);
}

const EVP_MD *streebog_256()
{
    return EVP_get_digestbyname("md_gost12_256");
}

EVP_MD *blake2b_512()
{
    return EVP_MD_fetch(nullptr, "BLAKE2B-512", nullptr);
}

EVP_MD *rejected_spellings(int which)
{
    if (which == 0) {
        return EVP_MD_fetch(nullptr, "SHA512/256", nullptr);
    }
    if (which == 1) {
        return EVP_MD_fetch(nullptr, "SHA-512-256", nullptr);
    }
    return EVP_MD_fetch(nullptr, "SHA512_256", nullptr);
}

const EVP_MD *rsa_signature_alias()
{
    return EVP_get_digestbyname("RSA-SHA512/256");
}

bool is_rsa_sha512_256_certificate(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_sha512_256WithRSAEncryption;
}

const char *sha512_256_short_name()
{
    return OBJ_nid2sn(NID_sha512_256);
}

bool is_sha512_256(const EVP_MD *md)
{
    return EVP_MD_is_a(md, "SHA2-512/256") || EVP_MD_get_type(md) == NID_sha512_256;
}

struct Record {
    std::string sha512_256;
};

std::string record_field(const Record &record)
{
    std::string sha512_256 = record.sha512_256;
    return std::string("sha512_256") + ":" + sha512_256;
}
