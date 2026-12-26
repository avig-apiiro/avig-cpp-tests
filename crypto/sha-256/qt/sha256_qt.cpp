// Qt 5.15 / 6.x. SHA-256 is only ever named by the enumerator QCryptographicHash::Sha256 (enum
// QCryptographicHash::Algorithm, value 4), passed to the hashing, HMAC, PBKDF and certificate-digest APIs below.
// Includes come in three spellings: <QCryptographicHash>, <QtCore/QCryptographicHash>, <qcryptographichash.h>.
//
// Expected EncryptionAlgorithm usages:
//   SHA-256 | sha256_hex_oneshot            | QCryptographicHash::hash(data, QCryptographicHash::Sha256)    | CryptoFunction=digest
//   SHA-256 | sha256_streaming              | QCryptographicHash hasher(QCryptographicHash::Sha256)         | CryptoFunction=digest
//   SHA-256 | sha256_file                   | QCryptographicHash(QCryptographicHash::Sha256) temporary + addData(QIODevice*) | CryptoFunction=digest
//   SHA-256 | sha256_into_buffer            | QCryptographicHash::hashInto(buf, data, QCryptographicHash::Sha256) (Qt 6.8+) | CryptoFunction=digest
//   SHA-256 | sha256_via_alias              | Hash::Sha256 (using Hash = QCryptographicHash)                | CryptoFunction=digest
//   SHA-256 | sha256_from_constant (kDigestAlgorithm) | constexpr QCryptographicHash::Algorithm = QCryptographicHash::Sha256 | CryptoFunction=digest
//   SHA-256 | sha256_heap                   | std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256) | CryptoFunction=digest
//   SHA-256 | ContentHasher member init     | hash_{QCryptographicHash::Sha256}                             | CryptoFunction=digest
//   SHA-256 | certificate_pin               | QSslCertificate::digest(QCryptographicHash::Sha256)           | CryptoFunction=digest
//   SHA-256 | hmac_sha256_oneshot           | QMessageAuthenticationCode::hash(msg, key, QCryptographicHash::Sha256) | CryptoFunction=mac
//   SHA-256 | hmac_sha256_streaming         | QMessageAuthenticationCode mac(QCryptographicHash::Sha256, key) | CryptoFunction=mac
//   SHA-256 | pbkdf2_sha256                 | QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha256, ...) | CryptoFunction unset (KDF)
// Expected NOT detected:
//   QCryptographicHash::addData / result / reset  | plumbing; the constructor argument decides
//   QByteArray::toHex                             | encoding

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QFile>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>
#include <QtNetwork/QSslCertificate>

#include <array>
#include <memory>

QByteArray sha256_hex_oneshot(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha256).toHex();
}

QByteArray sha256_streaming(const QList<QByteArray> &chunks)
{
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    for (const QByteArray &chunk : chunks) {
        hasher.addData(chunk);
    }
    return hasher.result();
}

QByteArray sha256_file(const QString &path)
{
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly)) {
        return {};
    }
    QCryptographicHash hasher(QCryptographicHash::Sha256);
    hasher.addData(&file);
    return hasher.result().toHex();
}

QByteArrayView sha256_into_buffer(QByteArrayView data, std::array<char, 32> &buffer)
{
    return QCryptographicHash::hashInto(buffer, data, QCryptographicHash::Sha256);
}

using Hash = QCryptographicHash;

QByteArray sha256_via_alias(const QByteArray &data)
{
    Hash hasher(Hash::Sha256);
    hasher.addData(data);
    return hasher.result();
}

constexpr QCryptographicHash::Algorithm kDigestAlgorithm = QCryptographicHash::Sha256;

QByteArray sha256_from_constant(const QByteArray &data)
{
    return QCryptographicHash::hash(data, kDigestAlgorithm);
}

QByteArray sha256_heap(const QByteArray &data)
{
    auto hasher = std::make_unique<QCryptographicHash>(QCryptographicHash::Sha256);
    hasher->addData(data);
    return hasher->result();
}

class ContentHasher
{
public:
    void feed(const QByteArray &data) { hash_.addData(data); }
    QByteArray digest() const { return hash_.result(); }

private:
    QCryptographicHash hash_{QCryptographicHash::Sha256};
};

bool certificate_pin(const QSslCertificate &cert, const QByteArray &expected)
{
    return cert.digest(QCryptographicHash::Sha256) == expected;
}

QByteArray hmac_sha256_oneshot(const QByteArray &message, const QByteArray &key)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha256).toHex();
}

QByteArray hmac_sha256_streaming(const QByteArray &key, const QList<QByteArray> &parts)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Sha256, key);
    for (const QByteArray &part : parts) {
        mac.addData(part);
    }
    return mac.result();
}

QByteArray pbkdf2_sha256(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf2(QCryptographicHash::Sha256, password, salt, 600000, 32);
}
