// Vendored L. Peter Deutsch / Aladdin Enterprises MD5 (1999, zlib-style license), used by Ghostscript, libmicrohttpd,
// many game engines. libmd exposes the same API under LIBMD_MD5_ALADDIN. Declarations only.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_md5.cpp)
// Expected NOT detected:
//   md5_init / md5_append / md5_finish declarations | prototypes, not calls

#ifndef VENDORED_DEUTSCH_MD5_H
#define VENDORED_DEUTSCH_MD5_H

typedef unsigned char md5_byte_t;
typedef unsigned int md5_word_t;

typedef struct md5_state_s {
    md5_word_t count[2];
    md5_word_t abcd[4];
    md5_byte_t buf[64];
} md5_state_t;

#ifdef __cplusplus
extern "C" {
#endif
void md5_init(md5_state_t *pms);
void md5_append(md5_state_t *pms, const md5_byte_t *data, int nbytes);
void md5_finish(md5_state_t *pms, md5_byte_t digest[16]);
#ifdef __cplusplus
}
#endif

#endif
