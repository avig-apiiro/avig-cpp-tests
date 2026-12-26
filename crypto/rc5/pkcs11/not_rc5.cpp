// False-positive traps for RC5 detection in PKCS#11 / NSS code: RC2/RC4 mechanisms share the "CKM_RC" prefix and the
// RC2 OID tag sits next to SEC_OID_RC5_CBC_PAD; module default-mechanism flags mention RC5 without using it.
// Expected EncryptionAlgorithm usages:
//   (none for RC5 in this file)
// Expected NOT detected:
//   CKM_RC2_CBC_PAD / CK_RC2_CBC_PARAMS / CKK_RC2 | RC2, different algorithm (own LIM label "RC2")
//   CKM_RC4 / CKM_RC4_KEY_GEN                  | RC4 (own LIM label "RC4")
//   SEC_OID_RC2_CBC / SEC_OID_RC4              | RC2/RC4 OID tags
//   SMIME_RC2_CBC_128                          | RC2 S/MIME policy constant
//   SECMOD_AddNewModule(..., PUBLIC_MECH_RC5_FLAG, ...) | "this module is the default provider for RC5" - a module
//                                              | registration flag, not a use (match CKM_RC5_*/CKK_RC5/CK_RC5_*, not *_RC5_FLAG)

#include <ciferfam.h>
#include <pk11pub.h>
#include <secmod.h>
#include <secoid.h>
#include <smime.h>

PK11Context *rc2_cbc(PK11SymKey *key, unsigned char iv[8])
{
    CK_RC2_CBC_PARAMS rc2 = {128, {0}};
    for (int i = 0; i < 8; ++i) {
        rc2.iv[i] = iv[i];
    }
    SECItem param = {siBuffer, reinterpret_cast<unsigned char *>(&rc2), sizeof(rc2)};
    return PK11_CreateContextBySymKey(CKM_RC2_CBC_PAD, CKA_ENCRYPT, key, &param);
}

PK11SymKey *rc4_key()
{
    PK11SlotInfo *slot = PK11_GetBestSlot(CKM_RC4, nullptr);
    return PK11_KeyGen(slot, CKM_RC4_KEY_GEN, nullptr, 16, nullptr);
}

CK_KEY_TYPE rc2_key_type()
{
    return CKK_RC2;
}

CK_MECHANISM_TYPE rc_oids(bool rc4)
{
    return PK11_AlgtagToMechanism(rc4 ? SEC_OID_RC4 : SEC_OID_RC2_CBC);
}

SECStatus enable_smime_rc2()
{
    return NSS_SMIMEUtil_EnableCipher(SMIME_RC2_CBC_128, PR_TRUE);
}

SECStatus add_module(const char *dll)
{
    return SECMOD_AddNewModule("token", dll, PUBLIC_MECH_RC5_FLAG, 0);
}
