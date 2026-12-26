// LibTomCrypt RC5 (tomcrypt.h, C library with extern "C" guards). RC5-32 only (64-bit block). Rounds 12..24, default
// 12 (pass 0 for the default); key 8..128 bytes. Two shapes name RC5:
//   1. direct functions rc5_setup / rc5_ecb_encrypt / rc5_ecb_decrypt / rc5_done / rc5_keysize / rc5_test;
//   2. the descriptor rc5_desc (register_cipher(&rc5_desc)) and the registry name "rc5" (find_cipher("rc5"), exact
//      strcmp, lowercase only). Mode functions (cbc_start, ctr_start, omac_init, eax_*) are cipher-agnostic: they take
//      the integer index returned by find_cipher, so the mode is a property of the call that consumes the index.
//
// Expected EncryptionAlgorithm usages:
//   RC5 | register_rc5          | register_cipher(&rc5_desc) (descriptor identifier)                | -
//   RC5 | cbc_encrypt_rc5       | find_cipher("rc5") + cbc_start(idx, iv, key, 16, 0, ...)          | Mode=CBC KeyLength=128 Rounds=12 (0 = default)
//   RC5 | ctr_inline_lookup     | ctr_start(find_cipher("rc5"), ..., 32, 20, ...)                   | Mode=CTR KeyLength=256 Rounds=20
//   RC5 | ecb_block_direct      | rc5_setup(key, 16, 16, &skey) + rc5_ecb_encrypt + rc5_ecb_decrypt + rc5_done | Mode=ECB KeyLength=128 Rounds=16
//   RC5 | descriptor_vtable     | rc5_desc.setup / rc5_desc.ecb_encrypt (member access on descriptor) | Mode=ECB Rounds=12 (default_rounds)
//   RC5 | descriptor_by_index   | cipher_descriptor[find_cipher("rc5")].block_length                | -
//   RC5 | omac_rc5              | omac_init(&st, find_cipher("rc5"), key, 16)                       | OMAC/CMAC over RC5
//   RC5 | eax_rc5               | eax_encrypt_authenticate_memory(find_cipher("rc5"), ...)          | Mode=EAX
//   RC5 | Rc5Cipher (RAII)      | rc5_setup in ctor, rc5_done in dtor, std::unique_ptr<symmetric_key> | Rounds=12
//   RC5 | keysize_probe         | rc5_keysize                                                       | (probe; still names RC5)
// Expected NOT detected:
//   (none in this file; see not_rc5.cpp)

#include <tomcrypt.h>

#include <memory>
#include <vector>

int register_rc5()
{
    return register_cipher(&rc5_desc);
}

std::vector<unsigned char> cbc_encrypt_rc5(const unsigned char *key, const unsigned char *iv,
                                           const std::vector<unsigned char> &padded)
{
    std::vector<unsigned char> out(padded.size());
    int idx = find_cipher("rc5");
    symmetric_CBC cbc;
    cbc_start(idx, iv, key, 16, 0, &cbc);
    cbc_encrypt(padded.data(), out.data(), padded.size(), &cbc);
    cbc_done(&cbc);
    return out;
}

void ctr_inline_lookup(const unsigned char *key32, const unsigned char *iv, unsigned char *buf, unsigned long len)
{
    symmetric_CTR ctr;
    ctr_start(find_cipher("rc5"), iv, key32, 32, 20, CTR_COUNTER_BIG_ENDIAN, &ctr);
    ctr_encrypt(buf, buf, len, &ctr);
    ctr_done(&ctr);
}

void ecb_block_direct(const unsigned char *key, unsigned char block[8])
{
    symmetric_key skey;
    rc5_setup(key, 16, 16, &skey);
    rc5_ecb_encrypt(block, block, &skey);
    rc5_ecb_decrypt(block, block, &skey);
    rc5_done(&skey);
}

void descriptor_vtable(const unsigned char *key, unsigned char block[8])
{
    symmetric_key skey;
    rc5_desc.setup(key, 16, rc5_desc.default_rounds, &skey);
    rc5_desc.ecb_encrypt(block, block, &skey);
}

int descriptor_by_index()
{
    return cipher_descriptor[find_cipher("rc5")].block_length;
}

void omac_rc5(const unsigned char *key, const unsigned char *msg, unsigned long len, unsigned char *tag,
              unsigned long *tagLen)
{
    omac_state st;
    omac_init(&st, find_cipher("rc5"), key, 16);
    omac_process(&st, msg, len);
    omac_done(&st, tag, tagLen);
}

int eax_rc5(const unsigned char *key, const unsigned char *nonce, const unsigned char *pt, unsigned long len,
            unsigned char *ct, unsigned char *tag, unsigned long *tagLen)
{
    return eax_encrypt_authenticate_memory(find_cipher("rc5"), key, 16, nonce, 8, nullptr, 0, pt, len, ct, tag,
                                           tagLen);
}

class Rc5Cipher {
public:
    explicit Rc5Cipher(const unsigned char *key) : skey_(std::make_unique<symmetric_key>())
    {
        rc5_setup(key, 16, 12, skey_.get());
    }

    ~Rc5Cipher()
    {
        rc5_done(skey_.get());
    }

    void encrypt(unsigned char block[8]) const
    {
        rc5_ecb_encrypt(block, block, skey_.get());
    }

private:
    std::unique_ptr<symmetric_key> skey_;
};

int keysize_probe(int wanted)
{
    int ks = wanted;
    rc5_keysize(&ks);
    return ks;
}
