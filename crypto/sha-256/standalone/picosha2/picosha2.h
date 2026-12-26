// PicoSHA2 (okdshin/PicoSHA2, MIT) - header-only C++ SHA-256, the most-used single-header SHA-256 on GitHub.
// Namespace picosha2. Public API declarations copied from upstream picosha2.h (master, 2026-12-26); bodies trimmed.
//
// Expected EncryptionAlgorithm usages:
//   (none - declarations only; uses are in use_sha256.cpp)
// Expected NOT detected:
//   picosha2 declarations      | declarations, not uses

#ifndef PICO_SHA2_H
#define PICO_SHA2_H

#include <cstddef>
#include <fstream>
#include <string>

namespace picosha2 {
typedef unsigned long word_t;
typedef unsigned char byte_t;

static const size_t k_digest_size = 32;

class hash256_one_by_one {
public:
    hash256_one_by_one();
    void init();
    template <typename RaIter>
    void process(RaIter first, RaIter last);
    void finish();
    template <typename OutIter>
    void get_hash_bytes(OutIter first, OutIter last) const;
};

void get_hash_hex_string(const hash256_one_by_one& hasher, std::string& hex_str);
std::string get_hash_hex_string(const hash256_one_by_one& hasher);

template <typename InIter, typename OutIter>
void hash256(InIter first, InIter last, OutIter first2, OutIter last2, int buffer_size = 1048576);
template <typename InIter, typename OutContainer>
void hash256(InIter first, InIter last, OutContainer& dst);
template <typename InContainer, typename OutIter>
void hash256(const InContainer& src, OutIter first, OutIter last);
template <typename InContainer, typename OutContainer>
void hash256(const InContainer& src, OutContainer& dst);

template <typename InIter>
void hash256_hex_string(InIter first, InIter last, std::string& hex_str);
template <typename InIter>
std::string hash256_hex_string(InIter first, InIter last);
void hash256_hex_string(const std::string& src, std::string& hex_str);
template <typename InContainer>
void hash256_hex_string(const InContainer& src, std::string& hex_str);
template <typename InContainer>
std::string hash256_hex_string(const InContainer& src);

template <typename InIter>
std::string bytes_to_hex_string(InIter first, InIter last);
template <typename InContainer>
std::string bytes_to_hex_string(const InContainer& bytes);
}  // namespace picosha2

#endif  // PICO_SHA2_H
