// Vendored RFC 1321 reference / BSD libmd API (FreeBSD/OpenBSD <md5.h>, libmd on Linux, libbsd <bsd/md5.h>).
// Declarations only; the vendored md5.c is not reproduced.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_md5.cpp)
// Expected NOT detected:
//   MD5Init / MD5Update / MD5Final / MD5End / MD5Data / MD5File declarations | prototypes, not calls

#ifndef VENDORED_RFC1321_MD5_H
#define VENDORED_RFC1321_MD5_H

#include <stddef.h>
#include <stdint.h>

#define MD5_BLOCK_LENGTH 64
#define MD5_DIGEST_LENGTH 16
#define MD5_DIGEST_STRING_LENGTH (MD5_DIGEST_LENGTH * 2 + 1)

typedef struct MD5Context {
    uint32_t state[4];
    uint64_t count;
    uint8_t buffer[MD5_BLOCK_LENGTH];
} MD5_CTX;

#ifdef __cplusplus
extern "C" {
#endif
void MD5Init(MD5_CTX *);
void MD5Update(MD5_CTX *, const uint8_t *, size_t);
void MD5Pad(MD5_CTX *);
void MD5Final(uint8_t[MD5_DIGEST_LENGTH], MD5_CTX *);
void MD5Transform(uint32_t[4], const uint8_t[MD5_BLOCK_LENGTH]);
char *MD5End(MD5_CTX *, char *);
char *MD5File(const char *, char *);
char *MD5Data(const uint8_t *, size_t, char *);
#ifdef __cplusplus
}
#endif

#endif
