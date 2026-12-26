// Expected EncryptionAlgorithm usages:
//   RC2 | generate_session_key       | CALG_RC2 (CryptGenKey, key length in upper 16 bits of dwFlags = 128) | KeyLength=128
//   RC2 | derive_from_password       | CALG_RC2 (CryptDeriveKey, dwFlags 0x00280000 = 40 bits)               | KeyLength=40
//   RC2 | raise_effective_key_length | KP_EFFECTIVE_KEYLEN (CryptSetKeyParam, 128)                          | KeyLength=128 (effective bits)
//   RC2 | import_plaintext_key       | CALG_RC2 (BLOBHEADER.aiKeyAlg for CryptImportKey)                     | -
//   RC2 | encrypt_message_rc2_40     | szOID_RSA_RC2CBC (CRYPT_ENCRYPT_MESSAGE_PARA) + CMSG_RC2_AUX_INFO 40   | KeyLength=40 Mode=CBC
//   RC2 | encode_rc2_cbc_params      | PKCS_RC2_CBC_PARAMETERS / CRYPT_RC2_CBC_PARAMETERS / CRYPT_RC2_64BIT_VERSION | KeyLength=64 Mode=CBC
//   RC2 | oid_to_alg_id              | CertOIDToAlgId(szOID_RSA_RC2CBC)                                       | Mode=CBC
//   RC2 | pkcs12_pbe_oid             | szOID_PKCS_12_pbeWithSHA1And40BitRC2 / szOID_PKCS_12_pbeWithSHA1And128BitRC2 | KeyLength=40 / 128 (PKCS#12 PBE)
//   RC2 | RC2_OID_LITERAL            | "1.2.840.113549.3.2" (raw OID string)                                   | Mode=CBC (stretch)
// Expected NOT detected:
//   CryptAcquireContext / CryptEncrypt / CryptDestroyKey | algorithm-agnostic plumbing
//   ALG_SID_RC2 | only a building block of CALG_RC2; matching CALG_RC2 is enough
//
// The CryptoAPI is deprecated; RC2 keys from the Base provider default to 40 effective bits, Enhanced to 40 as well
// unless KP_EFFECTIVE_KEYLEN is set (learn.microsoft.com CryptSetKeyParam).

#include <windows.h>
#include <wincrypt.h>

#include <cstring>
#include <vector>

#define RC2_OID_LITERAL "1.2.840.113549.3.2"

HCRYPTKEY generate_session_key(HCRYPTPROV prov)
{
    HCRYPTKEY key = 0;
    CryptGenKey(prov, CALG_RC2, (128 << 16) | CRYPT_EXPORTABLE, &key);
    return key;
}

HCRYPTKEY derive_from_password(HCRYPTPROV prov, const BYTE* password, DWORD passwordLen)
{
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash);
    CryptHashData(hash, password, passwordLen, 0);
    CryptDeriveKey(prov, CALG_RC2, hash, 0x00280000, &key);
    CryptDestroyHash(hash);
    return key;
}

BOOL raise_effective_key_length(HCRYPTKEY key)
{
    DWORD effectiveBits = 128;
    return CryptSetKeyParam(key, KP_EFFECTIVE_KEYLEN, reinterpret_cast<BYTE*>(&effectiveBits), 0);
}

struct PlainTextKeyBlob {
    BLOBHEADER header;
    DWORD keySize;
    BYTE key[16];
};

HCRYPTKEY import_plaintext_key(HCRYPTPROV prov, const BYTE rawKey[16])
{
    PlainTextKeyBlob blob{};
    blob.header.bType = PLAINTEXTKEYBLOB;
    blob.header.bVersion = CUR_BLOB_VERSION;
    blob.header.reserved = 0;
    blob.header.aiKeyAlg = CALG_RC2;
    blob.keySize = 16;
    std::memcpy(blob.key, rawKey, 16);
    HCRYPTKEY key = 0;
    CryptImportKey(prov, reinterpret_cast<BYTE*>(&blob), sizeof(blob), 0, 0, &key);
    return key;
}

BOOL encrypt_message_rc2_40(HCRYPTPROV prov, PCCERT_CONTEXT recipient, const BYTE* data, DWORD dataLen,
                            std::vector<BYTE>& out)
{
    CMSG_RC2_AUX_INFO aux{};
    aux.cbSize = sizeof(aux);
    aux.dwBitLen = 40;

    CRYPT_ENCRYPT_MESSAGE_PARA para{};
    para.cbSize = sizeof(para);
    para.dwMsgEncodingType = PKCS_7_ASN_ENCODING | X509_ASN_ENCODING;
    para.hCryptProv = prov;
    para.ContentEncryptionAlgorithm.pszObjId = const_cast<LPSTR>(szOID_RSA_RC2CBC);
    para.pvEncryptionAuxInfo = &aux;

    DWORD outLen = 0;
    CryptEncryptMessage(&para, 1, &recipient, data, dataLen, nullptr, &outLen);
    out.resize(outLen);
    return CryptEncryptMessage(&para, 1, &recipient, data, dataLen, out.data(), &outLen);
}

std::vector<BYTE> encode_rc2_cbc_params(const BYTE iv[8])
{
    CRYPT_RC2_CBC_PARAMETERS params{};
    params.dwVersion = CRYPT_RC2_64BIT_VERSION;
    params.fIV = TRUE;
    std::memcpy(params.rgbIV, iv, 8);
    DWORD len = 0;
    CryptEncodeObject(X509_ASN_ENCODING, PKCS_RC2_CBC_PARAMETERS, &params, nullptr, &len);
    std::vector<BYTE> encoded(len);
    CryptEncodeObject(X509_ASN_ENCODING, PKCS_RC2_CBC_PARAMETERS, &params, encoded.data(), &len);
    return encoded;
}

ALG_ID oid_to_alg_id()
{
    return CertOIDToAlgId(szOID_RSA_RC2CBC);
}

LPCSTR pkcs12_pbe_oid(bool strong)
{
    return strong ? szOID_PKCS_12_pbeWithSHA1And128BitRC2 : szOID_PKCS_12_pbeWithSHA1And40BitRC2;
}

ALG_ID raw_oid_literal()
{
    return CertOIDToAlgId(RC2_OID_LITERAL);
}
