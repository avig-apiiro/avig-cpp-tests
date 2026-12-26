// Vendored Frank Thilo C++ MD5 class (bzflag; popularised by zedwood.com "C++ md5 function"), a C++ wrapper of the
// RFC 1321 reference code. Global namespace class `MD5` plus free function `std::string md5(const std::string)`.
// Declarations only (private helpers trimmed).
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_md5.cpp)
// Expected NOT detected:
//   class MD5 / md5() declarations      | declarations, not uses

#ifndef BZF_MD5_H
#define BZF_MD5_H

#include <iostream>
#include <string>

class MD5 {
public:
    typedef unsigned int size_type;

    MD5();
    MD5(const std::string &text);
    void update(const unsigned char *buf, size_type length);
    void update(const char *buf, size_type length);
    MD5 &finalize();
    std::string hexdigest() const;
    friend std::ostream &operator<<(std::ostream &, MD5 md5);

private:
    void init();
    enum { blocksize = 64 };
    bool finalized;
    unsigned char buffer[blocksize];
    unsigned int count[2];
    unsigned int state[4];
    unsigned char digest[16];
};

std::string md5(const std::string str);

#endif
