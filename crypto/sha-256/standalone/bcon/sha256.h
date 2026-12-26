/*********************************************************************
* Brad Conte crypto-algorithms sha256.h (B-Con/crypto-algorithms, public domain) - the most copied C SHA-256 snippet.
* Declarations copied from upstream master (2026-12-26).
*
* Expected EncryptionAlgorithm usages:
*   (none - declarations only; uses are in use_sha256.cpp)
* Expected NOT detected:
*   sha256_init / sha256_update / sha256_final declarations | declarations, not uses
*********************************************************************/

#ifndef SHA256_H
#define SHA256_H

#include <stddef.h>

#define SHA256_BLOCK_SIZE 32            // SHA256 outputs a 32 byte digest

typedef unsigned char BYTE;             // 8-bit byte
typedef unsigned int  WORD;             // 32-bit word, change to "long" for 16-bit machines

typedef struct {
	BYTE data[64];
	WORD datalen;
	unsigned long long bitlen;
	WORD state[8];
} SHA256_CTX;

void sha256_init(SHA256_CTX *ctx);
void sha256_update(SHA256_CTX *ctx, const BYTE data[], size_t len);
void sha256_final(SHA256_CTX *ctx, BYTE hash[]);

#endif   // SHA256_H
