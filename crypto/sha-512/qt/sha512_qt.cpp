// Qt (QtCore QCryptographicHash / QMessageAuthenticationCode, QtNetwork QPasswordDigestor / QSslCertificate). The
// algorithm is ALWAYS named by the enumerator QCryptographicHash::Sha512 (value 6) passed as an argument; there is no
// SHA-512-specific class or function, and no SHA-512/224 or SHA-512/256 enumerator. Same enum in Qt 5.x and 6.x.
// Includes are usually the extension-less forwarding headers (<QCryptographicHash>, <QtCore/QCryptographicHash>) or
// the lowercase real header <qcryptographichash.h>. Qt 6-only calls are #if-guarded so the file also builds on 5.15.
//
// Expected EncryptionAlgorithm usages:
//   SHA-512 | sha512_hex                   | QCryptographicHash::hash(data, QCryptographicHash::Sha512)       | CryptoFunction=digest
//   SHA-512 | sha512_of_file               | QCryptographicHash(QCryptographicHash::Sha512) (ctor arg)        | CryptoFunction=digest
//   SHA-512 | sha512_incremental_alias     | Hash::Sha512 via `using Hash = QCryptographicHash`               | CryptoFunction=digest
//   SHA-512 | sha512_from_constant         | kPasswordAlgorithm = QCryptographicHash::Sha512 (constexpr), ctor arg | CryptoFunction=digest
//   SHA-512 | sha512_heap_hasher           | std::make_unique<QCryptographicHash>(QCryptographicHash::Sha512) | CryptoFunction=digest
//   SHA-512 | sha512_using_enum            | bare Sha512 after C++20 `using enum QCryptographicHash::Algorithm` | CryptoFunction=digest
//   SHA-512 | sha512_into_buffer           | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Sha512) (Qt 6.8+) | CryptoFunction=digest
//   SHA-512 | ChecksumCache member init    | QCryptographicHash hasher_{QCryptographicHash::Sha512}           | CryptoFunction=digest
//   SHA-512 | hmac_sha512                  | QMessageAuthenticationCode(QCryptographicHash::Sha512, key)      | CryptoFunction=mac
//   SHA-512 | hmac_sha512_oneshot          | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha512) | CryptoFunction=mac
//   SHA-512 | pbkdf2_sha512                | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha512, ...) | CryptoFunction unset (KDF)
//   SHA-512 | pbkdf1_sha512                | QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha512, ...) | CryptoFunction unset (KDF; rare)
//   SHA-512 | certificate_sha512_fingerprint | QSslCertificate::digest(QCryptographicHash::Sha512)            | CryptoFunction=digest
// Expected NOT detected:
//   QCryptographicHash::addData / result / reset | generic; the algorithm is fixed at construction
//   QByteArray::toHex / toBase64                 | encoding only

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QFile>
#include <QtCore/QList>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>
#include <QtNetwork/QSslCertificate>

#include <array>
#include <memory>

using Hash = QCryptographicHash;

namespace {
constexpr QCryptographicHash::Algorithm kPasswordAlgorithm = QCryptographicHash::Sha512;
}

QString sha512_hex(const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha512).toHex());
}

QByteArray sha512_of_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::Sha512);
    hasher.addData(&file);
    return hasher.result();
}

QByteArray sha512_incremental_alias(const QList<QByteArray> &parts)
{
    Hash hasher(Hash::Sha512);
    for (const QByteArray &part : parts) {
        hasher.addData(part);
    }
    return hasher.result();
}

QByteArray sha512_from_constant(const QByteArray &salt, const QByteArray &password)
{
    QCryptographicHash hasher(kPasswordAlgorithm);
    hasher.addData(salt);
    hasher.addData(password);
    return hasher.result().toBase64();
}

std::unique_ptr<QCryptographicHash> sha512_heap_hasher()
{
    return std::make_unique<QCryptographicHash>(QCryptographicHash::Sha512);
}

QByteArray sha512_using_enum(const QByteArray &data)
{
    using enum QCryptographicHash::Algorithm;
    return QCryptographicHash::hash(data, Sha512);
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
QByteArrayView sha512_into_buffer(std::array<char, 64> &buffer, QByteArrayView data)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Sha512);
}
#endif

class ChecksumCache {
public:
    void add(const QByteArray &chunk)
    {
        hasher_.addData(chunk);
    }

    QByteArray digest() const
    {
        return hasher_.result();
    }

private:
    QCryptographicHash hasher_{QCryptographicHash::Sha512};
};

QByteArray hmac_sha512(const QByteArray &key, const QByteArray &message)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha512, key);
    mac.addData(message);
    return mac.result();
}

QByteArray hmac_sha512_oneshot(const QByteArray &key, const QByteArray &message)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha512);
}

QByteArray pbkdf2_sha512(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha512, password, salt, 210000, 64);
}

QByteArray pbkdf1_sha512(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha512, password, salt, 1000, 32);
}

QByteArray certificate_sha512_fingerprint(const QSslCertificate &certificate)
{
    return certificate.digest(QCryptographicHash::Sha512);
}
