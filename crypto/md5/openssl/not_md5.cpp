// False-positive traps for OpenSSL MD5 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label MD5)
// Expected NOT detected:
//   EVP_md5_sha1                                   | MD5||SHA-1 concatenated digest for the TLS 1.0/1.1 handshake; a distinct digest ("MD5-SHA1")
//   EVP_MD_fetch(..., "MD5-SHA1", ...)             | same by name; an MD5 name regex must be anchored (^MD5$)
//   EVP_get_digestbyname(SN_md5_sha1)              | same via macro "MD5-SHA1"
//   EVP_md4 / EVP_MD_fetch(..., "MD4", ...) / MD4  | MD4 (legacy provider), different algorithm
//   EVP_rc4_hmac_md5                               | stitched RC4+HMAC-MD5 TLS cipher, label RC4 (see crypto/rc4)
//   SSL_CTX_set_cipher_list(ctx, "HIGH:!MD5")      | TLS cipher string that *excludes* MD5 (TLS CBOM, not EncryptionAlgorithm)
//   SSL_CTX_set_cipher_list(ctx, SSL_TXT_MD5)      | TLS cipher-string macro "MD5"
//   X509_get_signature_nid(...) == NID_md5WithRSAEncryption | comparison against a signature NID, not a use
//   OBJ_nid2sn(NID_md5)                            | name lookup only
//   MD5_DIGEST_LENGTH                              | constant
//   EVP_MD_fetch(..., "SHA256", ...) into `md5`    | variable named md5 holding SHA-256
//   md5sum_of / Record::md5 / "Content-MD5"        | identifiers and strings that merely contain "md5"

#include <openssl/evp.h>
#include <openssl/md5.h>
#include <openssl/objects.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>

#include <string>

const EVP_MD *tls10_handshake_digest()
{
    return EVP_md5_sha1();
}

EVP_MD *tls10_handshake_digest_by_name()
{
    return EVP_MD_fetch(nullptr, "MD5-SHA1", nullptr);
}

const EVP_MD *tls10_handshake_digest_by_macro()
{
    return EVP_get_digestbyname(SN_md5_sha1);
}

const EVP_MD *md4_digest()
{
    return EVP_md4();
}

EVP_MD *md4_by_name()
{
    return EVP_MD_fetch(nullptr, "MD4", "provider=legacy");
}

const EVP_CIPHER *stitched_rc4()
{
    return EVP_rc4_hmac_md5();
}

void harden_tls(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, "HIGH:!aNULL:!MD5");
}

void legacy_tls(SSL_CTX *ctx)
{
    SSL_CTX_set_cipher_list(ctx, SSL_TXT_MD5);
}

bool is_md5_signed(const X509 *cert)
{
    return X509_get_signature_nid(cert) == NID_md5WithRSAEncryption;
}

const char *md5_short_name()
{
    return OBJ_nid2sn(NID_md5);
}

size_t md5_size()
{
    return MD5_DIGEST_LENGTH;
}

EVP_MD *misnamed()
{
    EVP_MD *md5 = EVP_MD_fetch(nullptr, "SHA256", nullptr);
    return md5;
}

struct Record {
    std::string name;
    std::string md5;
};

std::string md5sum_of(const Record &record)
{
    return record.md5;
}

std::string content_md5_header()
{
    return "Content-MD5";
}
