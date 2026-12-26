// Vendored Steve Reid public-domain SHA-1 ("SHA-1 in C", 1990s), the most copied SHA-1 implementation: clibs/sha1,
// Redis, Mosquitto, uWebSockets-era code, many WebSocket servers. OpenBSD/FreeBSD/NetBSD <sha1.h> and libbsd/libmd
// derive from it and keep the same names (plus SHA1End / SHA1File / SHA1Data). Declarations copied from
// https://github.com/clibs/sha1/blob/master/sha1.h.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_sha1.cpp)
// Expected NOT detected:
//   SHA1Init / SHA1Update / SHA1Final / SHA1Transform / SHA1 declarations | prototypes, not calls

#ifndef VENDORED_REID_SHA1_H
#define VENDORED_REID_SHA1_H

#include <stdint.h>

#if defined(__cplusplus)
extern "C" {
#endif

typedef struct {
    uint32_t state[5];
    uint32_t count[2];
    unsigned char buffer[64];
} SHA1_CTX;

void SHA1Transform(uint32_t state[5], const unsigned char buffer[64]);

void SHA1Init(SHA1_CTX *context);

void SHA1Update(SHA1_CTX *context, const unsigned char *data, uint32_t len);

void SHA1Final(unsigned char digest[20], SHA1_CTX *context);

void SHA1(char *hash_out, const char *str, uint32_t len);

#if defined(__cplusplus)
}
#endif

#endif
