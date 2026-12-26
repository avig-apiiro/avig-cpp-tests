// The main false-positive trap for the CAST cipher in C++: the word "cast" is a core language keyword family and a
// very common identifier fragment. None of the code below uses the CAST-128 / CAST-256 cipher. A CAST rule must
// match only exact crypto-library symbols (EVP_cast5_*, CAST_set_key & co. from openssl/cast, CryptoPP::CAST128 /
// CAST256, cast5_set_key / cast128_* from nettle/cast128, GCRY_CIPHER_CAST5, kCCAlgorithmCAST) or anchored cipher-name
// strings passed to crypto lookup functions - never a "cast" substring, a case-insensitive /cast/ identifier regex, a
// bare method name "cast", or an Import-less Name match.
//
// Expected EncryptionAlgorithm usages:
//   (none for CAST in this file)
// Expected NOT detected:
//   static_cast / dynamic_cast / reinterpret_cast / const_cast          | C++ cast operators (keywords; may surface as calls or template-ids)
//   std::bit_cast (bit) / std::any_cast (any)                           | standard library casts
//   std::static_pointer_cast / dynamic_pointer_cast / const_pointer_cast / reinterpret_pointer_cast (memory) | shared_ptr casts
//   absl::bit_cast / absl::implicit_cast (absl/base/casts)              | Abseil casts; include path itself contains "casts"
//   boost::lexical_cast / boost::numeric_cast / boost::polymorphic_downcast (boost/lexical_cast, boost/numeric/conversion/cast, boost/cast) | Boost casts; boost/cast and boost/numeric/conversion/cast are include paths ending in "cast"
//   gsl::narrow_cast (gsl/gsl)                                          | GSL cast
//   qobject_cast / qvariant_cast (QObject, QVariant)                    | Qt casts
//   pybind11::cast / py::cast / obj.cast<T>() (pybind11/pybind11)       | pybind11 conversions - a method literally named "cast"
//   llvm::cast / llvm::dyn_cast / llvm::cast_or_null (llvm/Support/Casting) | LLVM RTTI casts - functions literally named "cast"
//   base::checked_cast / base::saturated_cast / base::strict_cast       | Chromium numeric casts
//   _mm_castsi128_ps / _mm_castps_si128 (immintrin.h, x86 only)          | SIMD reinterpretation intrinsics
//   CAST(T, x) / CAST_PTR / CAST_SUCCESS                                | user macros and enum values that start with CAST
//   Cast / CastMember / Podcast / BroadcastReceiver / ForecastService / MulticastSocket / CastSession | user identifiers ("cast" of a movie, Google Cast, networking)
//   "broadcast" / "cast" (log tag) / "CAST" (column name)               | strings not passed to a crypto lookup function

#include <absl/base/casts.h>

#include <any>
#include <bit>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#if __has_include(<boost/lexical_cast.hpp>)
#include <boost/cast.hpp>
#include <boost/lexical_cast.hpp>
#include <boost/numeric/conversion/cast.hpp>
#define HAVE_BOOST_CASTS 1
#endif

#if __has_include(<gsl/gsl>)
#include <gsl/gsl>
#define HAVE_GSL 1
#endif

#if __has_include(<QObject>)
#include <QObject>
#include <QVariant>
#define HAVE_QT 1
#endif

#if __has_include(<pybind11/pybind11.h>)
#include <pybind11/pybind11.h>
#define HAVE_PYBIND11 1
#endif

#if __has_include(<llvm/Support/Casting.h>)
#include <llvm/IR/Instructions.h>
#include <llvm/Support/Casting.h>
#define HAVE_LLVM 1
#endif

#if __has_include("base/numerics/safe_conversions.h")
#include "base/numerics/safe_conversions.h"
#define HAVE_CHROMIUM_BASE 1
#endif

#if defined(__x86_64__) && __has_include(<immintrin.h>)
#include <immintrin.h>
#define HAVE_SSE_CASTS 1
#endif

#define CAST(T, x) ((T)(x))
#define CAST_PTR(p) reinterpret_cast<const std::uint8_t *>(p)

enum class CastResult { CAST_SUCCESS, CAST_FAILURE };

struct CastMember {
    std::string actor;
    std::string role;
};

struct Cast {
    std::vector<CastMember> members;
};

struct Shape {
    virtual ~Shape() = default;
};

struct Circle : Shape {
    double radius = 1.0;
};

class BroadcastReceiver {
public:
    virtual ~BroadcastReceiver() = default;
    virtual void on_broadcast(const std::string &msg) = 0;
};

class ForecastService {
public:
    double forecast(int day) const { return static_cast<double>(day) * 0.5; }
};

struct MulticastSocket {
    int fd = -1;
};

struct CastSession {
    std::string receiver_app_id;
};

struct Podcast {
    std::string feed_url;
};

double language_casts(const Shape &shape, const std::string &text, std::any value)
{
    const auto *circle = dynamic_cast<const Circle *>(&shape);
    const auto *bytes = reinterpret_cast<const std::uint8_t *>(text.data());
    auto *mutable_text = const_cast<char *>(text.c_str());
    float f = 1.5f;
    auto bits = std::bit_cast<std::uint32_t>(f);
    int from_any = std::any_cast<int>(value);
    double radius = circle != nullptr ? circle->radius : 0.0;
    return radius + static_cast<double>(bytes[0]) + mutable_text[0] + static_cast<double>(bits) + from_any;
}

std::shared_ptr<Circle> pointer_casts(const std::shared_ptr<Shape> &shape)
{
    auto c = std::dynamic_pointer_cast<Circle>(shape);
    auto s = std::static_pointer_cast<Shape>(c);
    auto k = std::const_pointer_cast<const Shape>(s);
    auto r = std::reinterpret_pointer_cast<Circle>(std::const_pointer_cast<Shape>(k));
    return r;
}

std::uint32_t abseil_casts(float f)
{
    auto bits = absl::bit_cast<std::uint32_t>(f);
    return absl::implicit_cast<std::uint32_t>(bits);
}

int user_macros_and_enums(const char *raw)
{
    const std::uint8_t *p = CAST_PTR(raw);
    CastResult result = p != nullptr ? CastResult::CAST_SUCCESS : CastResult::CAST_FAILURE;
    return CAST(int, result);
}

std::size_t user_types(const Cast &cast, const Podcast &podcast, const MulticastSocket &sock, const CastSession &session,
                       const ForecastService &forecast)
{
    std::string column = "CAST";
    std::string tag = "cast";
    std::string event = "broadcast";
    return cast.members.size() + podcast.feed_url.size() + static_cast<std::size_t>(sock.fd) +
           session.receiver_app_id.size() + static_cast<std::size_t>(forecast.forecast(1)) + column.size() +
           tag.size() + event.size();
}

#ifdef HAVE_BOOST_CASTS
int boost_casts(const std::string &s, long big, Shape *shape)
{
    int n = boost::lexical_cast<int>(s);
    short small = boost::numeric_cast<short>(big);
    Circle *c = boost::polymorphic_downcast<Circle *>(shape);
    return n + small + (c != nullptr ? 1 : 0);
}
#endif

#ifdef HAVE_GSL
int gsl_casts(std::size_t n)
{
    return gsl::narrow_cast<int>(n);
}
#endif

#ifdef HAVE_QT
QObject *qt_casts(QObject *obj, const QVariant &v)
{
    auto *same = qobject_cast<QObject *>(obj);
    int i = qvariant_cast<int>(v);
    return i > 0 ? same : nullptr;
}
#endif

#ifdef HAVE_PYBIND11
namespace py = pybind11;

int pybind_casts(py::object obj)
{
    int a = obj.cast<int>();
    int b = py::cast<int>(obj);
    py::object back = pybind11::cast(a + b);
    return back.cast<int>();
}
#endif

#ifdef HAVE_LLVM
bool llvm_casts(llvm::Value *v)
{
    if (auto *load = llvm::dyn_cast<llvm::LoadInst>(v)) {
        return load->isVolatile();
    }
    auto *maybe = llvm::cast_or_null<llvm::StoreInst>(v);
    return maybe != nullptr && llvm::cast<llvm::StoreInst>(v)->isVolatile();
}
#endif

#ifdef HAVE_CHROMIUM_BASE
int chromium_casts(std::int64_t big, double d)
{
    int a = base::checked_cast<int>(big);
    int b = base::saturated_cast<int>(d);
    std::int64_t c = base::strict_cast<std::int64_t>(a);
    return a + b + static_cast<int>(c);
}
#endif

#ifdef HAVE_SSE_CASTS
__m128 simd_casts(__m128i v)
{
    __m128 f = _mm_castsi128_ps(v);
    return _mm_castsi128_ps(_mm_castps_si128(f));
}
#endif
