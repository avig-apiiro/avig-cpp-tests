/* Declaration-only copy of XKCP lib/high/Keccak/FIPS202/SimpleFIPS202.h (master, CC0). The upstream header includes
   "config.h" and is wrapped in #ifdef XKCP_has_KeccakP1600; both dropped here so the samples compile standalone. */
#ifndef _SimpleFIPS202_h_
#define _SimpleFIPS202_h_

#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif
int SHAKE128(unsigned char *output, size_t outputByteLen, const unsigned char *input, size_t inputByteLen);
int SHAKE256(unsigned char *output, size_t outputByteLen, const unsigned char *input, size_t inputByteLen);
int SHA3_224(unsigned char *output, const unsigned char *input, size_t inputByteLen);
int SHA3_256(unsigned char *output, const unsigned char *input, size_t inputByteLen);
int SHA3_384(unsigned char *output, const unsigned char *input, size_t inputByteLen);
int SHA3_512(unsigned char *output, const unsigned char *input, size_t inputByteLen);
#ifdef __cplusplus
}
#endif

#endif
