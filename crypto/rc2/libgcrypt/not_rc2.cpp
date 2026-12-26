// Expected EncryptionAlgorithm usages:
//   (none for RC2)
// Expected NOT detected:
//   GCRY_CIPHER_ARCFOUR / gcry_cipher_map_name("ARCFOUR") | RC4 (libgcrypt's name for it)
//   GCRY_MD_CRC24_RFC2440                                 | CRC-24 checksum; shares the "RFC2" prefix with RFC2268 - match the full symbol
//   gcry_cipher_map_name("1.2.840.113549.3.2")            | rc2-cbc OID is commented out in libgcrypt (returns 0); generic OID string
//                                                         | rules may still flag it - acceptable either way, listed to document it
//   GCRY_CIPHER_SEED                                      | header comment mentions "RFC4269", not RC2

#include <gcrypt.h>

gcry_cipher_hd_t arcfour()
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_cipher_open(&handle, GCRY_CIPHER_ARCFOUR, GCRY_CIPHER_MODE_STREAM, 0);
    gcry_cipher_map_name("ARCFOUR");
    return handle;
}

gcry_md_hd_t crc24()
{
    gcry_md_hd_t md = nullptr;
    gcry_md_open(&md, GCRY_MD_CRC24_RFC2440, 0);
    return md;
}

int rc2_cbc_oid_is_unmapped()
{
    return gcry_cipher_map_name("1.2.840.113549.3.2");
}

gcry_cipher_hd_t seed()
{
    gcry_cipher_hd_t handle = nullptr;
    gcry_cipher_open(&handle, GCRY_CIPHER_SEED, GCRY_CIPHER_MODE_CBC, 0);
    return handle;
}
