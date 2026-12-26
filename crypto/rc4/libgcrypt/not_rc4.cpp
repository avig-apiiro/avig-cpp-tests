// False-positive traps for libgcrypt RC4 detection.
//
// Expected EncryptionAlgorithm usages:
//   (none with label RC4)
// Expected NOT detected:
//   GCRY_CIPHER_RFC2268_40 / GCRY_CIPHER_RFC2268_128   | RC2 (RFC 2268), not RC4
//   gcry_cipher_map_name("RFC2268_128")                | RC2 by name
//   GCRY_CIPHER_SALSA20 + GCRY_CIPHER_MODE_STREAM      | other stream cipher with the same mode
//   GCRY_CIPHER_CHACHA20 + GCRY_CIPHER_MODE_STREAM     | other stream cipher with the same mode
//   GCRY_MD_MD5                                        | digest

#include <gcrypt.h>

gcry_error_t open_rc2(gcry_cipher_hd_t *handle, bool export_grade)
{
    int algo = export_grade ? GCRY_CIPHER_RFC2268_40 : GCRY_CIPHER_RFC2268_128;
    return gcry_cipher_open(handle, algo, GCRY_CIPHER_MODE_CBC, 0);
}

int rc2_by_name()
{
    return gcry_cipher_map_name("RFC2268_128");
}

gcry_error_t open_salsa20(gcry_cipher_hd_t *handle)
{
    return gcry_cipher_open(handle, GCRY_CIPHER_SALSA20, GCRY_CIPHER_MODE_STREAM, 0);
}

gcry_error_t open_chacha20(gcry_cipher_hd_t *handle)
{
    return gcry_cipher_open(handle, GCRY_CIPHER_CHACHA20, GCRY_CIPHER_MODE_STREAM, 0);
}

gcry_error_t open_md5(gcry_md_hd_t *handle)
{
    return gcry_md_open(handle, GCRY_MD_MD5, 0);
}
