// False-positive traps for CAST detection in libgcrypt code.
//
// Expected EncryptionAlgorithm usages:
//   (none for CAST in this file)
// Expected NOT detected:
//   GCRY_CIPHER_BLOWFISH / GCRY_CIPHER_IDEA / GCRY_CIPHER_3DES       | other OpenPGP 64-bit ciphers in the same API
//   GCRY_CIPHER_CAMELLIA128 / gcry_cipher_map_name("CAMELLIA128")   | starts with "CA"
//   gcry_mac_open(.., GCRY_MAC_CMAC_CAMELLIA, ..)                   | CMAC over Camellia, not CAST
//   gcry_cipher_map_name("CAST-128") / ("CAST128")                  | not a libgcrypt name (returns 0); judgement call, see RESEARCH.md
//   static_cast<int> / reinterpret_cast                             | C++ cast operators

#include <gcrypt.h>

int other_openpgp_ciphers(gcry_cipher_hd_t h[4])
{
    gcry_cipher_open(&h[0], GCRY_CIPHER_BLOWFISH, GCRY_CIPHER_MODE_CFB, 0);
    gcry_cipher_open(&h[1], GCRY_CIPHER_IDEA, GCRY_CIPHER_MODE_CFB, 0);
    gcry_cipher_open(&h[2], GCRY_CIPHER_3DES, GCRY_CIPHER_MODE_CFB, 0);
    gcry_cipher_open(&h[3], GCRY_CIPHER_CAMELLIA128, GCRY_CIPHER_MODE_CFB, 0);
    return gcry_cipher_map_name("CAMELLIA128");
}

gcry_error_t camellia_cmac(gcry_mac_hd_t *m)
{
    return gcry_mac_open(m, GCRY_MAC_CMAC_CAMELLIA, 0, nullptr);
}

int unknown_names(const char *buf)
{
    int a = gcry_cipher_map_name("CAST-128");
    int b = gcry_cipher_map_name("CAST128");
    const auto *bytes = reinterpret_cast<const unsigned char *>(buf);
    return a + b + static_cast<int>(bytes[0]);
}
