// NSS PK11 wrapper API (pk11pub.h) with PKCS#11 RC5 mechanisms (pkcs11t.h, also pulled in by pk11pub.h).
// RC5 is named only by constants: mechanism CKM_RC5_*, key type CKK_RC5, parameter structs CK_RC5_*_PARAMS, OID tag
// SEC_OID_RC5_CBC_PAD (1.2.840.113549.3.9), S/MIME policy constants SMIME_RC5PAD_64_16_{40,64,128} (ciferfam.h;
// <block bits>_<rounds>_<key bits>; NSS's smimeutil.c cipher map has no RC5 entry, so enabling one fails at runtime).
// Note: NSS softoken compiles RC5 out (#if NSS_SOFTOKEN_DOES_RC5), so these calls work only against a third-party
// PKCS#11 token - but the code still states an RC5 use.
// Word size / rounds live in the parameter struct: ulWordsize is in BYTES (4 = RC5-32, 8 = RC5-64; the NSS header
// comment "in bits" is wrong - NSS computes block size as ulWordsize * 2), ulRounds is the round count.
//
// Expected EncryptionAlgorithm usages:
//   RC5 | generate_rc5_key        | PK11_GetBestSlot(CKM_RC5_CBC_PAD, ...) + PK11_KeyGen(slot, CKM_RC5_KEY_GEN, ..., 16, ...) | KeyLength=128
//   RC5 | encrypt_rc5_32_12_cbc   | CK_RC5_CBC_PARAMS{4, 12, ...} + PK11_CreateContextBySymKey(CKM_RC5_CBC, ...) | Mode=CBC WordSize=32 Rounds=12
//   RC5 | encrypt_rc5_64_16_ecb   | CK_RC5_PARAMS{8, 16} + PK11_CreateContextBySymKey(CKM_RC5_ECB, ...) | Mode=ECB WordSize=64 Rounds=16
//   RC5 | import_rc5_key          | PK11_ImportSymKey(slot, CKM_RC5_CBC_PAD, ...)                | Mode=CBC Padding=PKCS
//   RC5 | mechanism_from_oid      | PK11_AlgtagToMechanism(SEC_OID_RC5_CBC_PAD)                  | Mode=CBC Padding=PKCS
//   RC5 | rc5_block_size          | PK11_GetBlockSize(CKM_RC5_CBC, &params)                      | Mode=CBC
//   RC5 | enable_smime_rc5        | NSS_SMIMEUtil_EnableCipher(SMIME_RC5PAD_64_16_128, PR_TRUE)  | Mode=CBC Padding=PKCS WordSize=32 Rounds=16 KeyLength=128 (policy)
//   RC5 | slot_supports_rc5       | PK11_DoesMechanism(slot, CKM_RC5_CBC)                        | capability probe (identifier rule fires; acceptable)
// Expected NOT detected:
//   (none in this file; see not_rc5.cpp)

#include <nss.h>
#include <ciferfam.h>
#include <pk11pub.h>
#include <secoid.h>
#include <smime.h>

#include <vector>

PK11SymKey *generate_rc5_key()
{
    PK11SlotInfo *slot = PK11_GetBestSlot(CKM_RC5_CBC_PAD, nullptr);
    PK11SymKey *key = PK11_KeyGen(slot, CKM_RC5_KEY_GEN, nullptr, 16, nullptr);
    PK11_FreeSlot(slot);
    return key;
}

std::vector<unsigned char> encrypt_rc5_32_12_cbc(PK11SymKey *key, unsigned char iv[8],
                                                 const std::vector<unsigned char> &padded)
{
    CK_RC5_CBC_PARAMS rc5Params = {4, 12, iv, 8};
    SECItem param = {siBuffer, reinterpret_cast<unsigned char *>(&rc5Params), sizeof(rc5Params)};
    PK11Context *ctx = PK11_CreateContextBySymKey(CKM_RC5_CBC, CKA_ENCRYPT, key, &param);
    std::vector<unsigned char> out(padded.size());
    int outLen = 0;
    PK11_CipherOp(ctx, out.data(), &outLen, static_cast<int>(out.size()), padded.data(),
                  static_cast<int>(padded.size()));
    PK11_DestroyContext(ctx, PR_TRUE);
    return out;
}

std::vector<unsigned char> encrypt_rc5_64_16_ecb(PK11SymKey *key, const std::vector<unsigned char> &blocks)
{
    CK_RC5_PARAMS rc5Params;
    rc5Params.ulWordsize = 8;
    rc5Params.ulRounds = 16;
    SECItem param = {siBuffer, reinterpret_cast<unsigned char *>(&rc5Params), sizeof(rc5Params)};
    PK11Context *ctx = PK11_CreateContextBySymKey(CKM_RC5_ECB, CKA_ENCRYPT, key, &param);
    std::vector<unsigned char> out(blocks.size());
    int outLen = 0;
    PK11_CipherOp(ctx, out.data(), &outLen, static_cast<int>(out.size()), blocks.data(),
                  static_cast<int>(blocks.size()));
    PK11_DestroyContext(ctx, PR_TRUE);
    return out;
}

PK11SymKey *import_rc5_key(PK11SlotInfo *slot, std::vector<unsigned char> &raw)
{
    SECItem keyItem = {siBuffer, raw.data(), static_cast<unsigned int>(raw.size())};
    return PK11_ImportSymKey(slot, CKM_RC5_CBC_PAD, PK11_OriginUnwrap, CKA_ENCRYPT, &keyItem, nullptr);
}

CK_MECHANISM_TYPE mechanism_from_oid()
{
    return PK11_AlgtagToMechanism(SEC_OID_RC5_CBC_PAD);
}

int rc5_block_size(unsigned char iv[8])
{
    CK_RC5_CBC_PARAMS rc5Params = {4, 12, iv, 8};
    SECItem param = {siBuffer, reinterpret_cast<unsigned char *>(&rc5Params), sizeof(rc5Params)};
    return PK11_GetBlockSize(CKM_RC5_CBC, &param);
}

SECStatus enable_smime_rc5()
{
    return NSS_SMIMEUtil_EnableCipher(SMIME_RC5PAD_64_16_128, PR_TRUE);
}

bool slot_supports_rc5(PK11SlotInfo *slot)
{
    return PK11_DoesMechanism(slot, CKM_RC5_CBC) == PR_TRUE;
}
