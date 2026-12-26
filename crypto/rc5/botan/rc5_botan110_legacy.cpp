// Botan 1.10 (legacy, EOL 2015) RC5. RC5 was deprecated in Botan 1.11.26 and REMOVED in 1.11.32 (GH #580), so
// Botan 2.x / 3.x code never contains RC5; this file is 1.10-only. RC5-32 only (64-bit block), key 1..32 bytes.
// Named by the class Botan::RC5 (botan/rc5.h; constructor argument = rounds, 8..32 in steps of 4) or by the
// algorithm-spec string "RC5" / "RC5(<rounds>)" (default 12 rounds), optionally with "/<mode>[/<padding>]":
// modes ECB (default padding NoPadding), CBC (default PKCS7; also /CTS, /NoPadding, /OneAndZeros, /X9.23), CTR-BE,
// OFB, CFB, CFB(<bits>), EAX, EAX(<tagbits>). Matching is exact and case-sensitive ("rc5" is unknown).
//
// Expected EncryptionAlgorithm usages:
//   RC5 | raw_block               | Botan::RC5 rc5(12)                                        | Rounds=12 Mode=ECB (raw block)
//   RC5 | owned_block             | std::unique_ptr<Botan::BlockCipher>(new Botan::RC5(16))   | Rounds=16
//   RC5 | lookup_block            | Botan::get_block_cipher("RC5(12)")                        | Rounds=12
//   RC5 | lookup_block_default    | Botan::get_block_cipher("RC5")                            | Rounds=12 (default)
//   RC5 | cbc_pipe                | Botan::get_cipher("RC5(16)/CBC/PKCS7", key, iv, ENCRYPTION) | Mode=CBC Padding=PKCS7 Rounds=16
//   RC5 | ecb_no_padding          | Botan::get_cipher("RC5/ECB/NoPadding", key, DECRYPTION)   | Mode=ECB Padding=None Rounds=12
//   RC5 | other_modes             | get_cipher("RC5(20)/CTR-BE" | "RC5/OFB" | "RC5/CFB" | "RC5(16)/EAX" | "RC5/CBC/CTS", ...) | Mode=CTR/OFB/CFB/EAX/CBC-CTS
//   RC5 | explicit_cbc_filter     | Botan::CBC_Encryption(new Botan::RC5(12), new Botan::PKCS7_Padding, ...) | Mode=CBC Padding=PKCS7 Rounds=12
//   RC5 | cmac_over_rc5           | Botan::CMAC(new Botan::RC5(12)) and get_mac("CMAC(RC5(12))") | MAC over RC5
//   RC5 | spec_from_constant      | const std::string kSpec = "RC5(16)/CBC/PKCS7" passed to get_cipher | Mode=CBC Rounds=16 (stretch: constant propagation)
// Expected NOT detected:
//   Botan::LibraryInitializer / Botan::Pipe / Botan::SymmetricKey | algorithm-agnostic plumbing

#include <botan/botan.h>
#include <botan/cbc.h>
#include <botan/cmac.h>
#include <botan/lookup.h>
#include <botan/mode_pad.h>
#include <botan/rc5.h>

#include <memory>
#include <string>

void raw_block(const Botan::byte key[16], Botan::byte block[8])
{
    Botan::RC5 rc5(12);
    rc5.set_key(key, 16);
    rc5.encrypt(block);
}

std::unique_ptr<Botan::BlockCipher> owned_block(const Botan::SymmetricKey &key)
{
    std::unique_ptr<Botan::BlockCipher> bc(new Botan::RC5(16));
    bc->set_key(key);
    return bc;
}

Botan::BlockCipher *lookup_block()
{
    return Botan::get_block_cipher("RC5(12)");
}

Botan::BlockCipher *lookup_block_default()
{
    return Botan::get_block_cipher("RC5");
}

std::string cbc_pipe(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv, const std::string &plain)
{
    Botan::Pipe pipe(Botan::get_cipher("RC5(16)/CBC/PKCS7", key, iv, Botan::ENCRYPTION));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}

std::string ecb_no_padding(const Botan::SymmetricKey &key, const std::string &blocks)
{
    Botan::Pipe pipe(Botan::get_cipher("RC5/ECB/NoPadding", key, Botan::DECRYPTION));
    pipe.process_msg(blocks);
    return pipe.read_all_as_string();
}

void other_modes(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv)
{
    Botan::Pipe ctr(Botan::get_cipher("RC5(20)/CTR-BE", key, iv, Botan::ENCRYPTION));
    Botan::Pipe ofb(Botan::get_cipher("RC5/OFB", key, iv, Botan::ENCRYPTION));
    Botan::Pipe cfb(Botan::get_cipher("RC5/CFB", key, iv, Botan::DECRYPTION));
    Botan::Pipe eax(Botan::get_cipher("RC5(16)/EAX", key, iv, Botan::ENCRYPTION));
    Botan::Pipe cts(Botan::get_cipher("RC5/CBC/CTS", key, iv, Botan::ENCRYPTION));
}

std::string explicit_cbc_filter(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv,
                                const std::string &plain)
{
    Botan::Pipe pipe(new Botan::CBC_Encryption(new Botan::RC5(12), new Botan::PKCS7_Padding, key, iv));
    pipe.process_msg(plain);
    return pipe.read_all_as_string();
}

void cmac_over_rc5(const Botan::SymmetricKey &key)
{
    Botan::CMAC direct(new Botan::RC5(12));
    direct.set_key(key);
    std::unique_ptr<Botan::MessageAuthenticationCode> looked_up(Botan::get_mac("CMAC(RC5(12))"));
}

static const std::string kSpec = "RC5(16)/CBC/PKCS7";

Botan::Keyed_Filter *spec_from_constant(const Botan::SymmetricKey &key, const Botan::InitializationVector &iv)
{
    Botan::LibraryInitializer init;
    return Botan::get_cipher(kSpec, key, iv, Botan::ENCRYPTION);
}
