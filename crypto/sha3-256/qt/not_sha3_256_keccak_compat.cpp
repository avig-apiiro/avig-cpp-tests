// QT_SHA3_KECCAK_COMPAT: with this macro defined before <QCryptographicHash> is included (or passed by the build:
// qmake `DEFINES += QT_SHA3_KECCAK_COMPAT`, CMake `add_compile_definitions(QT_SHA3_KECCAK_COMPAT)` /
// `target_compile_definitions(... QT_SHA3_KECCAK_COMPAT)`), QCryptographicHash::Sha3_256 is an alias of Keccak_256
// and computes Keccak-256, NOT SHA3-256. Qt documents it as the source-compatibility switch for code written against
// Qt < 5.9.2. RealSha3_256 is unaffected.
//
// Expected EncryptionAlgorithm usages:
//   SHA3-256 | real_sha3_still_sha3         | QCryptographicHash::RealSha3_256 (unaffected by the macro) | CryptoFunction=digest
// Expected NOT detected:
//   QCryptographicHash::Sha3_256 in legacy_sha3_is_keccak | Keccak-256 because of #define QT_SHA3_KECCAK_COMPAT above the
//                                             include. When the define is only in the build files, source alone cannot
//                                             tell; then reporting SHA3-256 is the accepted outcome.

#define QT_SHA3_KECCAK_COMPAT

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>

static_assert(QCryptographicHash::Sha3_256 == QCryptographicHash::Keccak_256, "compat alias");

QByteArray legacy_sha3_is_keccak(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha3_256);
}

QByteArray real_sha3_still_sha3(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_256);
}
