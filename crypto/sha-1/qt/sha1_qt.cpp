// Qt (QtCore QCryptographicHash / QMessageAuthenticationCode, QtNetwork QPasswordDigestor / QSslCertificate). The
// algorithm is ALWAYS named by the enumerator QCryptographicHash::Sha1 (value 2) passed as an argument; there is no
// SHA-1-specific class or function. Same enum in Qt 5.x and 6.x (Qt's bootstrap build even has a
// QT_CRYPTOGRAPHICHASH_ONLY_SHA1 mode). Includes are usually the extension-less forwarding headers
// (<QCryptographicHash>, <QtCore/QCryptographicHash>) or the lowercase real header <qcryptographichash.h>.
//
// Expected EncryptionAlgorithm usages:
//   SHA-1 | sha1_hex                      | QCryptographicHash::hash(data, QCryptographicHash::Sha1)       | CryptoFunction=digest
//   SHA-1 | sha1_of_file                  | QCryptographicHash(QCryptographicHash::Sha1) (ctor arg)        | CryptoFunction=digest
//   SHA-1 | sha1_incremental_alias        | Hash::Sha1 via `using Hash = QCryptographicHash`               | CryptoFunction=digest
//   SHA-1 | sha1_from_constant            | kChecksumAlgorithm = QCryptographicHash::Sha1 (constexpr), ctor arg | CryptoFunction=digest
//   SHA-1 | sha1_using_enum               | bare Sha1 after C++20 `using enum QCryptographicHash::Algorithm` | CryptoFunction=digest
//   SHA-1 | sha1_heap_hasher              | std::make_unique<QCryptographicHash>(QCryptographicHash::Sha1) | CryptoFunction=digest
//   SHA-1 | sha1_into_buffer              | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Sha1) (Qt 6.8+) | CryptoFunction=digest
//   SHA-1 | ChecksumCache member init     | QCryptographicHash hasher_{QCryptographicHash::Sha1}           | CryptoFunction=digest
//   SHA-1 | certificate_sha1_fingerprint  | QSslCertificate::digest(QCryptographicHash::Sha1)              | CryptoFunction=digest
//   SHA-1 | websocket_accept_key          | QCryptographicHash::hash(key + GUID, QCryptographicHash::Sha1) | CryptoFunction=digest
//   SHA-1 | hmac_sha1                     | QMessageAuthenticationCode(QCryptographicHash::Sha1, key)      | CryptoFunction=mac
//   SHA-1 | hmac_sha1_oneshot             | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha1) | CryptoFunction=mac
//   SHA-1 | totp_hmac                     | QMessageAuthenticationCode::hash(counter, secret, QCryptographicHash::Sha1) | CryptoFunction=mac
//   SHA-1 | pbkdf2_sha1                   | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha1, ...) | CryptoFunction unset (KDF)
//   SHA-1 | pbkdf1_sha1                   | QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha1, ...) | CryptoFunction unset (KDF)
// Expected NOT detected:
//   QCryptographicHash::addData / result / reset | generic; the algorithm is fixed at construction
//   QByteArray::toHex / toBase64                 | encoding only

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QFile>
#include <QtCore/QList>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtCore/QtGlobal>
#include <QtNetwork/QPasswordDigestor>
#include <QtNetwork/QSslCertificate>

#include <array>
#include <memory>

using Hash = QCryptographicHash;

namespace {
constexpr QCryptographicHash::Algorithm kChecksumAlgorithm = QCryptographicHash::Sha1;
}

QString sha1_hex(const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha1).toHex());
}

QByteArray sha1_of_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::Sha1);
    hasher.addData(&file);
    return hasher.result();
}

QByteArray sha1_incremental_alias(const QList<QByteArray> &parts)
{
    Hash hasher(Hash::Sha1);
    for (const QByteArray &part : parts) {
        hasher.addData(part);
    }
    return hasher.result();
}

QByteArray sha1_from_constant(const QByteArray &data)
{
    QCryptographicHash hasher(kChecksumAlgorithm);
    hasher.addData(data);
    return hasher.result();
}

QByteArray sha1_using_enum(const QByteArray &data)
{
    using enum QCryptographicHash::Algorithm;
    return QCryptographicHash::hash(data, Sha1);
}

std::unique_ptr<QCryptographicHash> sha1_heap_hasher()
{
    return std::make_unique<QCryptographicHash>(QCryptographicHash::Sha1);
}

#if QT_VERSION >= QT_VERSION_CHECK(6, 8, 0)
QByteArrayView sha1_into_buffer(std::array<char, 20> &buffer, QByteArrayView data)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Sha1);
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
    QCryptographicHash hasher_{QCryptographicHash::Sha1};
};

QString certificate_sha1_fingerprint(const QSslCertificate &cert)
{
    return QString::fromLatin1(cert.digest(QCryptographicHash::Sha1).toHex(':'));
}

QByteArray websocket_accept_key(const QByteArray &clientKey)
{
    const QByteArray guid = QByteArrayLiteral("258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
    return QCryptographicHash::hash(clientKey + guid, QCryptographicHash::Sha1).toBase64();
}

QByteArray hmac_sha1(const QByteArray &key, const QByteArray &message)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha1, key);
    mac.addData(message);
    return mac.result();
}

QByteArray hmac_sha1_oneshot(const QByteArray &key, const QByteArray &message)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha1);
}

QByteArray totp_hmac(const QByteArray &secret, quint64 counter)
{
    QByteArray message(8, '\0');
    for (int i = 7; i >= 0; --i) {
        message[i] = static_cast<char>(counter & 0xff);
        counter >>= 8;
    }
    return QMessageAuthenticationCode::hash(message, secret, QCryptographicHash::Sha1);
}

QByteArray pbkdf2_sha1(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha1, password, salt, 10000, 20);
}

QByteArray pbkdf1_sha1(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha1, password, salt, 1000, 20);
}
