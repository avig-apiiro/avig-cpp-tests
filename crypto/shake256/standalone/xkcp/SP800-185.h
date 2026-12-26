/* Declaration-only copy of XKCP lib/high/Keccak/SP800-185/SP800-185.h (master 79847d2, CC0), cSHAKE and KMAC parts.
   "config.h" / "align.h" / "KeccakSponge.h" / "Phases.h" are replaced by opaque stand-ins; prototypes are verbatim.
   TupleHash / ParallelHash prototypes are omitted. */
#ifndef _SP800_185_h_
#define _SP800_185_h_

#include <stddef.h>
#include <stdint.h>

#ifndef _KECCAK_SPONGE_STANDIN_
#define _KECCAK_SPONGE_STANDIN_
typedef struct { unsigned char state[200]; unsigned int rate; unsigned int byteIOIndex; int squeezing; } KeccakWidth1600_SpongeInstance;
#endif
typedef enum { NOT_INITIALIZED, ABSORBING, FINAL, SQUEEZING } KCP_Phases;

#ifndef _Keccak_BitTypes_
#define _Keccak_BitTypes_
typedef uint8_t BitSequence;
typedef size_t BitLength;
#endif

typedef struct {
    KeccakWidth1600_SpongeInstance  sponge;
    BitLength                       fixedOutputLength;
    unsigned int                    lastByteBitLen;
    BitSequence                     lastByteValue;
    int                             emptyNameCustom;
    KCP_Phases                      phase;
} cSHAKE_Instance;

#ifdef __cplusplus
extern "C" {
#endif
int cSHAKE128( const BitSequence *input, BitLength inputBitLen, BitSequence *output, BitLength outputBitLen, const BitSequence *name, BitLength nameBitLen, const BitSequence *customization, BitLength customBitLen );
int cSHAKE128_Initialize(cSHAKE_Instance *cskInstance, BitLength outputBitLen, const BitSequence *name, BitLength nameBitLen, const BitSequence *customization, BitLength customBitLen);
int cSHAKE128_Update(cSHAKE_Instance *cskInstance, const BitSequence *input, BitLength inputBitLen);
int cSHAKE128_Final(cSHAKE_Instance *cskInstance, BitSequence *output);
int cSHAKE128_Squeeze(cSHAKE_Instance *cskInstance, BitSequence *output, BitLength outputBitLen);
int cSHAKE256( const BitSequence *input, BitLength inputBitLen, BitSequence *output, BitLength outputBitLen, const BitSequence *name, BitLength nameBitLen, const BitSequence *customization, BitLength customBitLen );
int cSHAKE256_Initialize(cSHAKE_Instance *cskInstance, BitLength outputBitLen, const BitSequence *name, BitLength nameBitLen, const BitSequence *customization, BitLength customBitLen);
int cSHAKE256_Update(cSHAKE_Instance *cskInstance, const BitSequence *input, BitLength inputBitLen);
int cSHAKE256_Final(cSHAKE_Instance *cskInstance, BitSequence *output);
int cSHAKE256_Squeeze(cSHAKE_Instance *cskInstance, BitSequence *output, BitLength outputBitLen);
#ifdef __cplusplus
}
#endif

typedef struct {
    cSHAKE_Instance csi;
    BitLength outputBitLen;
} KMAC_Instance;

#ifdef __cplusplus
extern "C" {
#endif
int KMAC128(const BitSequence *key, BitLength keyBitLen, const BitSequence *input, BitLength inputBitLen,
        BitSequence *output, BitLength outputBitLen, const BitSequence *customization, BitLength customBitLen);
int KMAC128_Initialize(KMAC_Instance *kmkInstance, const BitSequence *key, BitLength keyBitLen, BitLength outputBitLen,
        const BitSequence *customization, BitLength customBitLen);
int KMAC128_Update(KMAC_Instance *kmkInstance, const BitSequence *input, BitLength inputBitLen);
int KMAC128_Final(KMAC_Instance *kmkInstance, BitSequence *output);
int KMAC256(const BitSequence *key, BitLength keyBitLen, const BitSequence *input, BitLength inputBitLen,
        BitSequence *output, BitLength outputBitLen, const BitSequence *customization, BitLength customBitLen);
int KMAC256_Initialize(KMAC_Instance *kmkInstance, const BitSequence *key, BitLength keyBitLen, BitLength outputBitLen,
        const BitSequence *customization, BitLength customBitLen);
int KMAC256_Update(KMAC_Instance *kmkInstance, const BitSequence *input, BitLength inputBitLen);
int KMAC256_Final(KMAC_Instance *kmkInstance, BitSequence *output);
#ifdef __cplusplus
}
#endif

#endif
