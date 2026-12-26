/* Declaration-only copy of XKCP lib/high/KangarooTwelve/KangarooTwelve.h (master 79847d2, CC0), one-shot functions
   only. "config.h" / "align.h" / "Phases.h" dropped; prototypes are verbatim. */
#ifndef _KangarooTwelve_h_
#define _KangarooTwelve_h_

#include <stddef.h>
#include "TurboSHAKE.h"

#ifdef __cplusplus
extern "C" {
#endif
int KangarooTwelve(int securityLevel, const unsigned char *input, size_t inputByteLen, unsigned char *output, size_t outputByteLen, const unsigned char *customization, size_t customByteLen);
int KT128(const unsigned char *input, size_t inputByteLen, unsigned char *output, size_t outputByteLen, const unsigned char *customization, size_t customByteLen);
#ifdef __cplusplus
}
#endif

#endif
