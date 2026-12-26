// Qt (QtCore QCryptographicHash / QMessageAuthenticationCode, QtNetwork QPasswordDigestor). The algorithm is ALWAYS
// named by the enumerator QCryptographicHash::Md5 (value 1) passed as an argument; there is no MD5-specific class or
// function. Same enum in Qt 5.x and 6.x. Includes are usually the extension-less forwarding headers
// (<QCryptographicHash>, <QtCore/QCryptographicHash>) or the lowercase real header <qcryptographichash.h>.
//
// Expected EncryptionAlgorithm usages:
//   MD5 | md5_hex                       | QCryptographicHash::hash(data, QCryptographicHash::Md5)       | CryptoFunction=digest
//   MD5 | md5_of_file                   | QCryptographicHash(QCryptographicHash::Md5) (ctor arg)        | CryptoFunction=digest
//   MD5 | md5_incremental_alias         | Hash::Md5 via `using Hash = QCryptographicHash`               | CryptoFunction=digest
//   MD5 | md5_from_constant             | kChecksumAlgorithm = QCryptographicHash::Md5 (constexpr), ctor arg | CryptoFunction=digest
//   MD5 | md5_heap_hasher               | std::make_unique<QCryptographicHash>(QCryptographicHash::Md5) | CryptoFunction=digest
//   MD5 | md5_into_buffer               | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Md5) (Qt 6.8+) | CryptoFunction=digest
//   MD5 | ChecksumCache member init     | QCryptographicHash hasher_{QCryptographicHash::Md5}           | CryptoFunction=digest
//   MD5 | hmac_md5                      | QMessageAuthenticationCode(QCryptographicHash::Md5, key)      | CryptoFunction=mac
//   MD5 | hmac_md5_oneshot              | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Md5) | CryptoFunction=mac
//   MD5 | pbkdf2_md5                    | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Md5, ...) | CryptoFunction unset (KDF)
//   MD5 | pbkdf1_md5                    | QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Md5, ...) | CryptoFunction unset (KDF)
// Expected NOT detected:
//   QCryptographicHash::addData / result / reset | generic; the algorithm is fixed at construction
//   QByteArray::toHex                            | encoding only

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QFile>
#include <QtCore/QList>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>

#include <array>
#include <memory>

using Hash = QCryptographicHash;

namespace {
constexpr QCryptographicHash::Algorithm kChecksumAlgorithm = QCryptographicHash::Md5;
}

QString md5_hex(const QByteArray &data)
{
    return QString::fromLatin1(QCryptographicHash::hash(data, QCryptographicHash::Md5).toHex());
}

QByteArray md5_of_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::Md5);
    hasher.addData(&file);
    return hasher.result();
}

QByteArray md5_incremental_alias(const QList<QByteArray> &parts)
{
    Hash hasher(Hash::Md5);
    for (const QByteArray &part : parts) {
        hasher.addData(part);
    }
    return hasher.result();
}

QByteArray md5_from_constant(const QByteArray &data)
{
    QCryptographicHash hasher(kChecksumAlgorithm);
    hasher.addData(data);
    return hasher.result();
}

std::unique_ptr<QCryptographicHash> md5_heap_hasher()
{
    return std::make_unique<QCryptographicHash>(QCryptographicHash::Md5);
}

QByteArrayView md5_into_buffer(std::array<char, 16> &buffer, QByteArrayView data)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Md5);
}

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
    QCryptographicHash hasher_{QCryptographicHash::Md5};
};

QByteArray hmac_md5(const QByteArray &key, const QByteArray &message)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Md5, key);
    mac.addData(message);
    return mac.result();
}

QByteArray hmac_md5_oneshot(const QByteArray &key, const QByteArray &message)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Md5);
}

QByteArray pbkdf2_md5(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Md5, password, salt, 10000, 16);
}

QByteArray pbkdf1_md5(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Md5, password, salt, 1000, 16);
}
