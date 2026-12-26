// False-positive traps for SHA3-384 in Qt. Nothing here should produce an EncryptionAlgorithm usage with algorithm
// "SHA3-384".
//
// Expected EncryptionAlgorithm usages:
//   (none with label SHA3-384)
// Expected NOT detected:
//   QCryptographicHash::Sha384              | SHA-384 (SHA-2; label SHA-384) - "Sha384" vs "Sha3_384"
//   QMessageAuthenticationCode(Sha384)      | HMAC-SHA-384 (label SHA-384)
//   QCryptographicHash::Keccak_384          | Keccak-384 (pre-Qt-5.9.2 "SHA3"), not FIPS 202 (no LIM label)
//   QMessageAuthenticationCode(Keccak_384)  | HMAC over Keccak-384
//   QCryptographicHash::Blake2b_384         | BLAKE2b-384 (own label)
//   QCryptographicHash::Sha3_256 / RealSha3_512 | other SHA3 sizes (labels SHA3-256 / SHA3-512)
//   QCryptographicHash::hashLength(Sha3_384) | size query, not a use
//   QCryptographicHash::supportsAlgorithm(Sha3_384) | capability check (Qt 6.5+)
//   hasher.algorithm() == Sha3_384          | comparison (Qt 6.5+)
//   QPasswordDigestor::deriveKeyPbkdf1(Sha3_384, ...) | Qt rejects anything but Sha1/Md5 for PBKDF1 at runtime
//                                             (qWarning + empty result) - optional: may be reported, never computes SHA3
//   QStringLiteral("sha3-384")              | user string, not an API argument

#include <QtCore/QByteArray>
#include <QtCore/QCryptographicHash>
#include <QtCore/QMessageAuthenticationCode>
#include <QtCore/QString>
#include <QtNetwork/QPasswordDigestor>

QByteArray sha2_384(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Sha384);
}

QByteArray hmac_sha2_384(const QByteArray &message, const QByteArray &key)
{
    return QMessageAuthenticationCode::hash(message, key, QCryptographicHash::Sha384);
}

QByteArray keccak384(const QByteArray &data)
{
    return QCryptographicHash::hash(data, QCryptographicHash::Keccak_384);
}

QByteArray hmac_keccak384(const QByteArray &message, const QByteArray &key)
{
    QMessageAuthenticationCode mac(QCryptographicHash::Keccak_384, key);
    mac.addData(message);
    return mac.result();
}

QByteArray other_algorithms(const QByteArray &data, int which)
{
    switch (which) {
    case 0:
        return QCryptographicHash::hash(data, QCryptographicHash::Blake2b_384);
    case 1:
        return QCryptographicHash::hash(data, QCryptographicHash::Sha3_256);
    default:
        return QCryptographicHash::hash(data, QCryptographicHash::RealSha3_512);
    }
}

int sha3_384_length()
{
    return QCryptographicHash::hashLength(QCryptographicHash::Sha3_384);
}

bool sha3_384_available()
{
    return QCryptographicHash::supportsAlgorithm(QCryptographicHash::Sha3_384);
}

bool is_sha3_384(const QCryptographicHash &hasher)
{
    return hasher.algorithm() == QCryptographicHash::Sha3_384;
}

QByteArray pbkdf1_rejected(const QByteArray &password, const QByteArray &salt)
{
    return QPasswordDigestor::deriveKeyPbkdf1(QCryptographicHash::Sha3_384, password, salt, 1000, 16);
}

QString algorithm_label()
{
    return QStringLiteral("sha3-384");
}
