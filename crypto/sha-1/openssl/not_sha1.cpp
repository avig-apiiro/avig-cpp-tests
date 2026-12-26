// False-positive traps for OpenSSL SHA-1 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA-1)
// Expected NOT detected:
//   EVP_md5_sha1 / EVP_MD_fetch(..., "MD5-SHA1", ...) | MD5||SHA-1 concatenated TLS 1.0/1.1 handshake digest; a distinct digest
//   EVP_get_digestbyname(SN_md5_sha1)              | same via macro "MD5-SHA1"; a SHA-1 name regex must be anchored (^SHA-?1$)
//   EVP_get_digestbyname("SHA") / SN_sha / NID_sha | SHA-0 (OpenSSL <= 1.0.2 EVP_sha()); returns NULL in 3.x. Do NOT port Java's ^SHA(-?1)?$
//   EVP_sha224 / EVP_sha256 / EVP_sha512_256       | SHA-2 family; never match a bare ^SHA prefix or EVP_sha\d+
//   EVP_sha3_256 / "SHA3-256"                      | SHA-3
//   EVP_aes_128_cbc_hmac_sha1                      | stitched AES-CBC+HMAC-SHA1 TLS cipher, label AES (see crypto/aes)
//   SSL_CTX_set_cipher_list(ctx, "HIGH:!SHA1")     | TLS cipher string (TLS CBOM, not EncryptionAlgorithm)
//   SSL_CTX_set1_sigalgs_list(ctx, "RSA+SHA256")   | TLS signature-algorithm list
//   X509_get_signature_nid(...) == NID_sha1WithRSAEncryption | comparison against a signature NID, not a use
//   OBJ_nid2sn(NID_sha1)                           | name lookup only
//   SHA_DIGEST_LENGTH                              | constant
//   EVP_MD_fetch(..., "SHA256", ...) into `sha1`   | variable named sha1 holding SHA-256
//   git_sha1_hex / Commit::sha1 / "X-Hub-Signature" | identifiers and strings that merely contain "sha1"
//   EVP_PKEY_CTX_set_rsa_padding(..., RSA_PKCS1_OAEP_PADDING) | OAEP defaults to SHA-1 implicitly; nothing names it

#include <openssl/evp.h>
#include <openssl/obj_mac.h>
#include <openssl/objects.h>
#include <openssl/rsa.h>
#include <openssl/sha.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <string>
#include <vector>

std::vector<unsigned char> tls10_handshake_digest(const std::string &transcript)
{
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(transcript.data(), transcript.size(), out.data(), &len, EVP_md5_sha1(), nullptr);
    out.resize(len);
    return out;
}

EVP_MD *fetch_md5_sha1()
{
    return EVP_MD_fetch(nullptr, "MD5-SHA1", nullptr);
}

const EVP_MD *md5_sha1_by_sn()
{
    return EVP_get_digestbyname(SN_md5_sha1);
}

const EVP_MD *legacy_sha0_lookup()
{
    return EVP_get_digestbyname("SHA");
}

const EVP_MD *legacy_sha0_by_nid()
{
    return EVP_get_digestbynid(NID_sha);
}

const EVP_MD *other_sha_family(int bits)
{
    if (bits == 224)
    {
        return EVP_sha224();
    }
    if (bits == 512)
    {
        return EVP_sha512_256();
    }
    return EVP_sha256();
}

EVP_MD *fetch_sha3()
{
    return EVP_MD_fetch(nullptr, "SHA3-256", nullptr);
}

const EVP_CIPHER *tls_stitched_cipher()
{
    return EVP_aes_128_cbc_hmac_sha1();
}

void configure_tls(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!SHA1");
    SSL_CTX_set1_sigalgs_list(ctx, "RSA+SHA256:ECDSA+SHA256");
}

bool is_sha1_signed(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_sha1WithRSAEncryption;
}

const char *sha1_short_name()
{
    return OBJ_nid2sn(NID_sha1);
}

std::vector<unsigned char> digest_buffer()
{
    return std::vector<unsigned char>(SHA_DIGEST_LENGTH);
}

std::vector<unsigned char> misnamed_variable(const std::string &data)
{
    EVP_MD *sha1 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int len = 0;
    EVP_Digest(data.data(), data.size(), out.data(), &len, sha1, nullptr);
    EVP_MD_free(sha1);
    out.resize(len);
    return out;
}

struct Commit
{
    std::string sha1;
};

std::string git_sha1_hex(const Commit &commit)
{
    return commit.sha1.substr(0, 7);
}

const char *signature_header_name()
{
    return "X-Hub-Signature";
}

bool rsa_oaep_default_md(EVP_PKEY_CTX *ctx)
{
    return EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) == 1;
}
