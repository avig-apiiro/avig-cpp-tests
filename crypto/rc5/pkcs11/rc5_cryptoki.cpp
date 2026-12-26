// Raw PKCS#11 / Cryptoki (pkcs11.h from OASIS, NSS, SoftHSM, OpenSC; p11-kit ships it as p11-kit/pkcs11.h) through a
// CK_FUNCTION_LIST. RC5 is named only by constants, and they usually sit in an aggregate initializer
// (CK_MECHANISM{CKM_RC5_CBC_PAD, ...}) or an attribute template value, never as a direct argument of the C_* call.
// Word size (ulWordsize, BYTES) and rounds (ulRounds) are fields of CK_RC5_PARAMS / CK_RC5_CBC_PARAMS /
// CK_RC5_MAC_GENERAL_PARAMS; key length is CKA_VALUE_LEN (bytes) in the key template.
//
// Expected EncryptionAlgorithm usages:
//   RC5 | generate_key       | CK_MECHANISM{CKM_RC5_KEY_GEN} + CKK_RC5 in template + CKA_VALUE_LEN 16 | KeyLength=128
//   RC5 | encrypt_cbc_pad    | CK_RC5_CBC_PARAMS{4, 12, iv, 8} + CK_MECHANISM{CKM_RC5_CBC_PAD, ...} | Mode=CBC Padding=PKCS WordSize=32 Rounds=12
//   RC5 | encrypt_ecb        | CK_RC5_PARAMS{4, 16} + CK_MECHANISM{CKM_RC5_ECB, ...}           | Mode=ECB WordSize=32 Rounds=16
//   RC5 | mac_general        | CK_RC5_MAC_GENERAL_PARAMS{4, 12, 4} + CK_MECHANISM{CKM_RC5_MAC_GENERAL} | MAC over RC5
//   RC5 | mac_full           | CK_MECHANISM mech; mech.mechanism = CKM_RC5_MAC (assignment)     | MAC over RC5
//   RC5 | kMechanisms table  | CKM_RC5_CBC in a static table                                   | Mode=CBC
//   RC5 | probe_mechanism    | C_GetMechanismInfo(slot, CKM_RC5_CBC, ...)                      | capability probe (direct call argument)
// Expected NOT detected:
//   (none in this file; see not_rc5.cpp)

#include <pkcs11.h>

#include <vector>

CK_OBJECT_HANDLE generate_key(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE session)
{
    CK_MECHANISM mech = {CKM_RC5_KEY_GEN, nullptr, 0};
    CK_OBJECT_CLASS cls = CKO_SECRET_KEY;
    CK_KEY_TYPE keyType = CKK_RC5;
    CK_ULONG len = 16;
    CK_BBOOL yes = CK_TRUE;
    CK_ATTRIBUTE tmpl[] = {
        {CKA_CLASS, &cls, sizeof(cls)},
        {CKA_KEY_TYPE, &keyType, sizeof(keyType)},
        {CKA_VALUE_LEN, &len, sizeof(len)},
        {CKA_ENCRYPT, &yes, sizeof(yes)},
    };
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    p11->C_GenerateKey(session, &mech, tmpl, sizeof(tmpl) / sizeof(tmpl[0]), &key);
    return key;
}

std::vector<CK_BYTE> encrypt_cbc_pad(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key,
                                     CK_BYTE iv[8], std::vector<CK_BYTE> &plain)
{
    CK_RC5_CBC_PARAMS params = {4, 12, iv, 8};
    CK_MECHANISM mech = {CKM_RC5_CBC_PAD, &params, sizeof(params)};
    p11->C_EncryptInit(session, &mech, key);
    std::vector<CK_BYTE> out(plain.size() + 8);
    CK_ULONG outLen = out.size();
    p11->C_Encrypt(session, plain.data(), plain.size(), out.data(), &outLen);
    out.resize(outLen);
    return out;
}

std::vector<CK_BYTE> encrypt_ecb(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key,
                                 std::vector<CK_BYTE> &blocks)
{
    CK_RC5_PARAMS params = {4, 16};
    CK_MECHANISM mech = {CKM_RC5_ECB, &params, sizeof(params)};
    p11->C_EncryptInit(session, &mech, key);
    std::vector<CK_BYTE> out(blocks.size());
    CK_ULONG outLen = out.size();
    p11->C_Encrypt(session, blocks.data(), blocks.size(), out.data(), &outLen);
    return out;
}

void mac_general(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
    CK_RC5_MAC_GENERAL_PARAMS params = {4, 12, 4};
    CK_MECHANISM mech = {CKM_RC5_MAC_GENERAL, &params, sizeof(params)};
    p11->C_SignInit(session, &mech, key);
}

void mac_full(CK_FUNCTION_LIST_PTR p11, CK_SESSION_HANDLE session, CK_OBJECT_HANDLE key)
{
    CK_RC5_PARAMS params = {4, 12};
    CK_MECHANISM mech;
    mech.mechanism = CKM_RC5_MAC;
    mech.pParameter = &params;
    mech.ulParameterLen = sizeof(params);
    p11->C_SignInit(session, &mech, key);
}

static const CK_MECHANISM_TYPE kMechanisms[] = {
    CKM_RC5_CBC,
};

bool probe_mechanism(CK_FUNCTION_LIST_PTR p11, CK_SLOT_ID slot)
{
    CK_MECHANISM_INFO info;
    return p11->C_GetMechanismInfo(slot, CKM_RC5_CBC, &info) == CKR_OK && kMechanisms[0] != 0;
}
