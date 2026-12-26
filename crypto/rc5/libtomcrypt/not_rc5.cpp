// False-positive traps for RC5 detection in LibTomCrypt code: RC2/RC6 sit next to RC5 in tomcrypt_cipher.h, the mode
// functions and registries are cipher-agnostic, and RC4 appears both as a stream cipher and as a PRNG.
// Expected EncryptionAlgorithm usages:
//   (none for RC5 in this file)
// Expected NOT detected:
//   register_cipher(&rc6_desc) / find_cipher("rc6") / rc6_setup | RC6, different algorithm
//   register_cipher(&rc2_desc) / rc2_setup_ex       | RC2, different algorithm (own LIM label "RC2")
//   rc4_stream_setup / register_prng(&rc4_desc)     | RC4 stream cipher / RC4-based PRNG (own LIM label "RC4")
//   cbc_start(find_cipher("aes"), ...)              | cipher-agnostic mode with another cipher
//   register_all_ciphers()                          | registers every cipher incl. RC5, but is not an RC5 use
//   find_cipher("RC5")                              | uppercase: LibTomCrypt uses strcmp, returns -1 - judgement call; see RESEARCH.md

#include <tomcrypt.h>

void rc6_usage(const unsigned char *key, unsigned char block[16])
{
    register_cipher(&rc6_desc);
    int idx = find_cipher("rc6");
    symmetric_key skey;
    rc6_setup(key, 16, 0, &skey);
    rc6_ecb_encrypt(block, block, &skey);
    (void)idx;
}

void rc2_usage(const unsigned char *key, unsigned char block[8])
{
    register_cipher(&rc2_desc);
    symmetric_key skey;
    rc2_setup_ex(key, 16, 128, 0, &skey);
    rc2_ecb_encrypt(block, block, &skey);
}

void rc4_usage(const unsigned char *key, unsigned char *buf, unsigned long len)
{
    rc4_state st;
    rc4_stream_setup(&st, key, 16);
    rc4_stream_crypt(&st, buf, len, buf);
    rc4_stream_done(&st);
    register_prng(&rc4_desc);
}

void aes_cbc(const unsigned char *key, const unsigned char *iv, unsigned char *buf, unsigned long len)
{
    symmetric_CBC cbc;
    cbc_start(find_cipher("aes"), iv, key, 16, 0, &cbc);
    cbc_encrypt(buf, buf, len, &cbc);
}

int register_everything()
{
    return register_all_ciphers();
}

int uppercase_lookup()
{
    return find_cipher("RC5");
}
