// NSS (Firefox/Thunderbird, RHEL system crypto) and any PKCS#11 caller. Headers: nss/pk11pub.h, nss/secoidt.h,
// nss/pkcs11t.h (PKCS#11 constants are standard: same names in OASIS pkcs11t.h, Botan's PKCS11 wrapper, SoftHSM, etc.).
// Expected EncryptionAlgorithm usages:
//   RC2 | pkcs11_mechanisms      | CKM_RC2_CBC / CKM_RC2_ECB / CKM_RC2_CBC_PAD / CKM_RC2_KEY_GEN    | Mode=CBC / ECB / CBC Padding=PKCS7
//   RC2 | pkcs11_mechanisms      | CKM_RC2_MAC / CKM_RC2_MAC_GENERAL                              | (RC2 CBC-MAC)
//   RC2 | pkcs11_mechanisms      | CK_RC2_CBC_PARAMS.ulEffectiveBits = 64                          | KeyLength=64 (effective bits)
//   RC2 | pkcs11_key_type        | CKK_RC2                                                         | -
//   RC2 | pkcs11_pbe             | CKM_PBE_SHA1_RC2_40_CBC / CKM_PBE_SHA1_RC2_128_CBC              | KeyLength=40 / 128 Mode=CBC (PKCS#12 PBE)
//   RC2 | nss_oid_tags           | SEC_OID_RC2_CBC                                                 | Mode=CBC
//   RC2 | nss_oid_tags           | SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_40_BIT_RC2_CBC              | KeyLength=40 Mode=CBC (PKCS#12 PBE)
//   RC2 | nss_smime_policy       | SMIME_RC2_CBC_40 / SMIME_RC2_CBC_128 / PKCS12_RC2_CBC_40         | KeyLength=40 / 128 Mode=CBC
// Expected NOT detected:
//   CKM_RC4 / CKM_RC5_CBC / SEC_OID_RC4 / SEC_OID_RC5_CBC_PAD | RC4 / RC5
//   TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5 / SSL_CK_RC2_128_CBC_WITH_MD5 | TLS cipher-suite ids (TLS config, not a direct cipher use; separate CBOM type)

#include <nss/pkcs11t.h>
#include <nss/secoidt.h>
#include <nss/ciferfam.h>

#include <cstring>

CK_MECHANISM_TYPE pkcs11_mechanisms(int which, CK_RC2_CBC_PARAMS* params, const CK_BYTE iv[8])
{
    params->ulEffectiveBits = 64;
    std::memcpy(params->iv, iv, 8);
    switch (which) {
    case 0:
        return CKM_RC2_CBC;
    case 1:
        return CKM_RC2_ECB;
    case 2:
        return CKM_RC2_CBC_PAD;
    case 3:
        return CKM_RC2_MAC;
    case 4:
        return CKM_RC2_MAC_GENERAL;
    default:
        return CKM_RC2_KEY_GEN;
    }
}

CK_KEY_TYPE pkcs11_key_type()
{
    return CKK_RC2;
}

CK_MECHANISM_TYPE pkcs11_pbe(bool strong)
{
    return strong ? CKM_PBE_SHA1_RC2_128_CBC : CKM_PBE_SHA1_RC2_40_CBC;
}

SECOidTag nss_oid_tags(bool pkcs12)
{
    return pkcs12 ? SEC_OID_PKCS12_V2_PBE_WITH_SHA1_AND_40_BIT_RC2_CBC : SEC_OID_RC2_CBC;
}

long nss_smime_policy(int which)
{
    if (which == 0) {
        return SMIME_RC2_CBC_40;
    }
    if (which == 1) {
        return SMIME_RC2_CBC_128;
    }
    return PKCS12_RC2_CBC_40;
}

CK_MECHANISM_TYPE not_rc2(int which)
{
    SECOidTag tag = which ? SEC_OID_RC4 : SEC_OID_RC5_CBC_PAD;
    (void)tag;
    return which ? CKM_RC4 : CKM_RC5_CBC;
}
