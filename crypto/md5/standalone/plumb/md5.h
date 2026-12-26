// Vendored Colin Plumb public-domain MD5 (1993), as copied into many projects (OSSEC, Kamailio, OpenVAS, NuttX ...).
// Declarations only.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_md5.cpp)
// Expected NOT detected:
//   MD5Init / MD5Update / MD5Final / MD5Transform declarations | prototypes, not calls

#ifndef VENDORED_PLUMB_MD5_H
#define VENDORED_PLUMB_MD5_H

#include <stdint.h>

typedef uint32_t uint32;

struct MD5Context {
    uint32 buf[4];
    uint32 bits[2];
    unsigned char in[64];
};

void MD5Init(struct MD5Context *context);
void MD5Update(struct MD5Context *context, unsigned char const *buf, unsigned len);
void MD5Final(unsigned char digest[16], struct MD5Context *context);
void MD5Transform(uint32 buf[4], uint32 const in[16]);

typedef struct MD5Context MD5_CTX;

#endif
