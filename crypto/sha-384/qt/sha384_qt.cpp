// Qt (QtCore QCryptographicHash / QMessageAuthenticationCode, QtNetwork QPasswordDigestor / QSslCertificate). The
// algorithm is ALWAYS named by the enumerator QCryptographicHash::Sha384 (value 5) passed as an argument; there is no
// SHA-384-specific class or function. Same enum in Qt 5.x and 6.x. Includes are usually the extension-less forwarding
// headers (<QCryptographicHash>, <QtCore/QCryptographicHash>) or the lowercase real header <qcryptographichash.h>.
//
// Expected EncryptionAlgorithm usages:
//   SHA-384 | sha384_hex                   | QCryptographicHash::hash(data, QCryptographicHash::Sha384)       | CryptoFunction=digest
//   SHA-384 | sha384_of_file               | QCryptographicHash(QCryptographicHash::Sha384) (ctor arg)        | CryptoFunction=digest
//   SHA-384 | sha384_incremental_alias     | Hash::Sha384 via `using Hash = QCryptographicHash`               | CryptoFunction=digest
//   SHA-384 | sha384_from_constant         | kIntegrityAlgorithm = QCryptographicHash::Sha384 (constexpr), ctor arg | CryptoFunction=digest
//   SHA-384 | sha384_heap_hasher           | std::make_unique<QCryptographicHash>(QCryptographicHash::Sha384) | CryptoFunction=digest
//   SHA-384 | sha384_into_buffer           | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Sha384) (Qt 6.8+) | CryptoFunction=digest
//   SHA-384 | IntegrityCache member init   | QCryptographicHash hasher_{QCryptographicHash::Sha384}           | CryptoFunction=digest
//   SHA-384 | hmac_sha384                  | QMessageAuthenticationCode(QCryptographicHash::Sha384, key)      | CryptoFunction=mac
//   SHA-384 | hmac_sha384_oneshot          | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha384) | CryptoFunction=mac
//   SHA-384 | pbkdf2_sha384                | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha384, ...) | CryptoFunction unset (KDF)
//   SHA-384 | certificate_sha384_fingerprint | QSslCertificate::digest(QCryptographicHash::Sha384)            | CryptoFunction=digest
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
constexpr QCryptographicHash::Algorithm kIntegrityAlgorithm = QCryptographicHash::Sha384;
}

QString sha384_hex(const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Sha384).toHex());
}

QByteArray sha384_of_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::Sha384);
    hasher.addData(&file);
    return hasher.result();
}

QByteArray sha384_incremental_alias(const QList<QByteArray> &parts)
{
    Hash hasher(Hash::Sha384);
    for (const QByteArray &part : parts) {
        hasher.addData(part);
    }
    return hasher.result();
}

QByteArray sha384_from_constant(const QByteArray &data)
{
    QCryptographicHash hasher(kIntegrityAlgorithm);
    hasher.addData(data);
    return "sha384-" + hasher.result().toBase64();
}

std::unique_ptr<QCryptographicHash> sha384_heap_hasher()
{
    return std::make_unique<QCryptographicHash>(QCryptographicHash::Sha384);
}

QByteArrayView sha384_into_buffer(std::array<char, 48> &buffer, QByteArrayView data)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Sha384);
}

class IntegrityCache {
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
    QCryptographicHash hasher_{QCryptographicHash::Sha384};
};

QByteArray hmac_sha384(const QByteArray &key, const QByteArray &message)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha384, key);
    mac.addData(message);
    return mac.result();
}

QByteArray hmac_sha384_oneshot(const QByteArray &key, const QByteArray &message)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha384);
}

QByteArray pbkdf2_sha384(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha384, password, salt, 210000, 48);
}

QByteArray certificate_sha384_fingerprint(const QSslCertificate &certificate)
{
    return certificate.digest(QCryptographicHash::Sha384);
}
