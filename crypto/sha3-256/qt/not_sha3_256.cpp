// False-positive traps for SHA3-256 in Qt. Nothing here should produce an EncryptionAlgorithm usage with algorithm
// "SHA3-256".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-256)
// Expected NOT detected:
//   QCryptographicHash::Keccak_256          | Keccak-256 (Ethereum / pre-Qt-5.9.2 "SHA3"), not FIPS 202 (no LIM label)
//   QMessageAuthenticationCode(Keccak_256)  | HMAC over Keccak-256
//   QCryptographicHash::Sha256              | SHA-256 (label SHA-256)
//   QCryptographicHash::Sha3_384 / RealSha3_512 | other SHA3 sizes (labels SHA3-384 / SHA3-512)
//   QCryptographicHash::Blake2s_256 / Blake2b_256 | BLAKE2 (own labels)
//   QCryptographicHash::hashLength(Sha3_256) | size query, not a use
//   QCryptographicHash::supportsAlgorithm(Sha3_256) | capability check (Qt 6.5+)
//   hasher.algorithm() == Sha3_256          | comparison (Qt 6.5+)
//   QPasswordDigestor::deriveKeyPbkdf1(Sha3_256, ...) | Qt rejects anything but Sha1/Md5 for PBKDF1 at runtime
//                                             (qWarning + empty result) - optional: may be reported, never computes SHA3
//   QStringLiteral("sha3-256")              | user string, not an API argument

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>

QByteArray ethereum_keccak256(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Keccak_256);
}

QByteArray hmac_keccak256(const QByteArray &message, const QByteArray &key)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Keccak_256, key);
    mac.addData(message);
    return mac.result();
}

QByteArray other_algorithms(const QByteArray &data, int which)
{
    switch (which) {
    case 0:
        return QCryptographicHash::hash(data, QCryptographicHash::Sha256);
    case 1:
        return QCryptographicHash::hash(data, QCryptographicHash::Sha3_384);
    case 2:
        return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_512);
    case 3:
        return QCryptographicHash::hash(data, QCryptographicHash::Blake2s_256);
    default:
        return QCryptographicHash::hash(data, QCryptographicHash::Blake2b_256);
    }
}

int sha3_256_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha3_256);
}

bool sha3_256_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha3_256);
}

bool is_sha3_256(const QCryptographicHash &hasher)
{
    return hasher.algorithm() == QCryptographicHash::Sha3_256;
}

QByteArray pbkdf1_rejected(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha3_256, password, salt, 1000, 16);
}

QString algorithm_label()
{
    return QStringLiteral("sha3-256");
}
