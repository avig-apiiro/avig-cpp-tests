// False-positive traps for RC5 detection in Botan 1.10 code: RC2/RC6/ARC4 share the "RC" prefix and the lookup
// functions are algorithm-agnostic.
// Expected EncryptionAlgorithm usages:
//   (none for RC5 in this file)
// Expected NOT detected:
//   Botan::RC6 / get_cipher("RC6/CBC/PKCS7", ...) | RC6, different algorithm ("RC6" must not match an "RC5" regex)
//   Botan::RC2 / get_block_cipher("RC2")         | RC2 (own LIM label "RC2")
//   Botan::ARC4 / get_stream_cipher("ARC4")      | RC4 (own LIM label "RC4")
//   get_cipher("RC56/CBC", ...)                  | unanchored-prefix trap (not a Botan name)
//   get_block_cipher("rc5")                      | lowercase: unknown to Botan (exact match) - judgement call; see RESEARCH.md

#include <botan/arc4.h>
#include <botan/botan.h>
#include <botan/lookup.h>
#include <botan/rc2.h>
#include <botan/rc6.h>

void rc6_and_rc2(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv)
{
    Botan::RC6 rc6;
    rc6.set_key(key);
    Botan::Pipe pipe(Botan::get_cipher("RC6/CBC/PKCS7", key, iv, Botan::ENCRYPTION));
    Botan::RC2 rc2;
    Botan::BlockCipher *rc2_lookup = Botan::get_block_cipher("RC2");
    (void)rc2_lookup;
}

void arc4(const Botan::SymmetricKey &key)
{
    Botan::ARC4 rc4;
    rc4.set_key(key);
    Botan::StreamCipher *looked_up = Botan::get_stream_cipher("ARC4");
    (void)looked_up;
}

void prefix_trap(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv)
{
    Botan::Pipe pipe(Botan::get_cipher("RC56/CBC", key, iv, Botan::ENCRYPTION));
}

Botan::BlockCipher *lowercase_lookup()
{
    return Botan::get_block_cipher("rc5");
}
