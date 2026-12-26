// Vendored Solar Designer (Openwall) public-domain MD5 (2001), used by John the Ripper, many embedded and game
// projects. Function names are IDENTICAL to OpenSSL's deprecated low-level API. Declarations only.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_md5.cpp)
// Expected NOT detected:
//   MD5_Init / MD5_Update / MD5_Final declarations | prototypes, not calls

#ifndef VENDORED_OPENWALL_MD5_H
#define VENDORED_OPENWALL_MD5_H

typedef unsigned int MD5_u32plus;

typedef struct {
    MD5_u32plus lo, hi;
    MD5_u32plus a, b, c, d;
    unsigned char buffer[64];
    MD5_u32plus block[16];
} MD5_CTX;

#ifdef __cplusplus
extern "C" {
#endif
extern void MD5_Init(MD5_CTX *ctx);
extern void MD5_Update(MD5_CTX *ctx, const void *data, unsigned long size);
extern void MD5_Final(unsigned char *result, MD5_CTX *ctx);
#ifdef __cplusplus
}
#endif

#endif
