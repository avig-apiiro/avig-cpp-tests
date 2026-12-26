/* Declaration-only copy of XKCP lib/high/TurboSHAKE/TurboSHAKE.h (master 79847d2, CC0). "align.h" / "config.h" /
   "KeccakSponge.h" replaced by an opaque stand-in for TurboSHAKE_SpongeInstance; prototypes and macros are verbatim. */
#ifndef _TurboSHAKE_h_
#define _TurboSHAKE_h_

#include <string.h>

typedef struct { unsigned char state[200]; unsigned int rate; unsigned int byteIOIndex; int squeezing; } TurboSHAKE_SpongeInstance;
typedef TurboSHAKE_SpongeInstance TurboSHAKE_Instance;

#ifdef __cplusplus
extern "C" {
#endif
int TurboSHAKE(unsigned int capacity, const unsigned char *input, size_t inputByteLen, unsigned char domain, unsigned char *output, size_t outputByteLen);
int TurboSHAKE_Initialize(TurboSHAKE_Instance *instance, unsigned int capacity);
#define TurboSHAKE128_Initialize(instance) \
    TurboSHAKE_Initialize((instance), 256)
#define TurboSHAKE256_Initialize(instance) \
    TurboSHAKE_Initialize((instance), 512)
int TurboSHAKE_Absorb(TurboSHAKE_Instance *instance, const unsigned char *data, size_t dataByteLen);
int TurboSHAKE_AbsorbDomainSeparationByte(TurboSHAKE_Instance *instance, unsigned char domain);
int TurboSHAKE_Squeeze(TurboSHAKE_Instance *instance, unsigned char *data, size_t dataByteLen);
#ifdef __cplusplus
}
#endif

#endif
