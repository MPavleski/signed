#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QPainter>

#include <algorithm>
#include <QPdfWriter>
#include <QProcess>
#include <QProcessEnvironment>
#include <QSettings>
#include <QSignalSpy>
#include <QStandardPaths>
#include <QTemporaryDir>
#include <QtTest>

#include <poppler-form.h>
#include <poppler-qt6.h>

#include "backend.h"
#include "items.h"
#include "signatures.h"
#include "signer.h"
#include "stamper.h"

namespace {

void writeBasePdf(const QString &path) {
    QPdfWriter writer(path);
    writer.setResolution(72);
    writer.setPageMargins(QMarginsF(0, 0, 0, 0));
    writer.setPageSize(QPageSize(QPageSize::Letter));
    QPainter painter(&writer);
    painter.drawText(QPointF(60, 120), QStringLiteral("Original text"));
    painter.end();
}

bool writeFile(const QString &path, const QByteArray &data) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
}

}

class PasswordTests : public QObject {
    Q_OBJECT

    QTemporaryDir m_tempData;
    QTemporaryDir m_tempConfig;
    QString m_dataHome;
    QString m_configHome;

private slots:
    void initTestCase() {
        const QByteArray inheritedData = qgetenv("SIGNED_TEST_DATA_HOME");
        const QByteArray inheritedConfig = qgetenv("SIGNED_TEST_CONFIG_HOME");
        if (!inheritedData.isEmpty() && !inheritedConfig.isEmpty()) {
            m_dataHome = QString::fromLocal8Bit(inheritedData);
            m_configHome = QString::fromLocal8Bit(inheritedConfig);
            QVERIFY(QFileInfo(m_dataHome).isDir());
            QVERIFY(QFileInfo(m_configHome).isDir());
        } else {
            QVERIFY(m_tempData.isValid());
            QVERIFY(m_tempConfig.isValid());
            m_dataHome = QDir(m_tempData.path()).filePath("data");
            m_configHome = m_tempConfig.path();
            QVERIFY(QDir().mkpath(m_dataHome));
        }
        qputenv("XDG_DATA_HOME", m_dataHome.toLocal8Bit());
        qputenv("XDG_CONFIG_HOME", m_configHome.toLocal8Bit());

        QSettings settings;
        if (!settings.contains("certificateStore/passwordProtected"))
            settings.setValue("certificateStore/passwordProtected", true);
    }

    void protectedStoreSignsWithPassword() {
        QCOMPARE(Signer::storeState(), Signer::StoreState::Absent);

        const QString password = QStringLiteral("a long enough password");
        QString nickname;
        const QString error = Signer::createCertificate(QStringLiteral("Protected User"), QString(), &nickname, password);
        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(!nickname.isEmpty());
        QCOMPARE(Signer::storeState(), Signer::StoreState::Protected);

        const QList<Signer::Certificate> certificates = Signer::certificates();
        QCOMPARE(certificates.size(), 1);
        QCOMPARE(certificates.at(0).commonName, QStringLiteral("Protected User"));

        QTemporaryDir dir;
        const QString source = dir.filePath("lease.pdf");
        const QString target = dir.filePath("signed.pdf");
        writeBasePdf(source);
        QVERIFY(Stamper::stamp(source, target, {}).error.isEmpty());

        QVERIFY(!Signer::sign(target, nickname).ok);
        QCOMPARE(Signer::unlock(QStringLiteral("wrong password")), Signer::UnlockResult::WrongPassword);
        Signer::lock();
        QCOMPARE(Signer::unlock(password), Signer::UnlockResult::Ok);
        const Signer::Result result = Signer::sign(target, nickname);
        Signer::lock();
        QVERIFY2(result.ok, qPrintable(result.error));

        std::unique_ptr<Poppler::Document> document = Poppler::Document::load(target);
        QVERIFY(document);
        QCOMPARE(document->signatures().size(), 1);
        const auto signatures = document->signatures();
        QCOMPARE(signatures.at(0)->validateAsync(Poppler::FormFieldSignature::ValidateOptions()).first.signatureStatus(),
                 Poppler::SignatureValidationInfo::SignatureValid);
        signatures.at(0)->validateResult();
    }

    void importingIntoProtectedStore() {
        if (QStandardPaths::findExecutable("openssl").isEmpty())
            QSKIP("openssl is needed for the import test");

        QTemporaryDir dir;
        const QString key = dir.filePath("key.pem");
        const QString certificate = dir.filePath("cert.pem");
        const QString bundle = dir.filePath("bundle.p12");
        QCOMPARE(QProcess::execute("openssl", {"req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                               "-keyout", key, "-out", certificate, "-days", "900",
                                               "-subj", "/CN=Protected Import/O=Tests"}), 0);
        QCOMPARE(QProcess::execute("openssl", {"pkcs12", "-export", "-in", certificate, "-inkey", key,
                                               "-out", bundle, "-passout", "pass:filepass"}), 0);

        const QString storePassword = QStringLiteral("a long enough password");
        bool needsPassword = false;
        QString nickname;
        QVERIFY(!Signer::importCertificate(bundle, QStringLiteral("wrong"), &needsPassword, &nickname,
                                           storePassword).isEmpty());
        QVERIFY(!needsPassword);
        QCOMPARE(Signer::importCertificate(bundle, QStringLiteral("filepass"), &needsPassword, &nickname,
                                           storePassword), QString());
        QVERIFY(!nickname.isEmpty());
        const QList<Signer::Certificate> certificates = Signer::certificates();
        QVERIFY(std::any_of(certificates.cbegin(), certificates.cend(),
                            [&](const Signer::Certificate &cert) { return cert.nickname == nickname; }));
    }

    void importingAChainIntoProtectedStoreKeepsIntermediates() {
        if (QStandardPaths::findExecutable("openssl").isEmpty())
            QSKIP("openssl is needed for the import test");

        QTemporaryDir dir;
        const QString rootKey = dir.filePath("root.key"), rootCert = dir.filePath("root.crt");
        const QString intermediateKey = dir.filePath("intermediate.key");
        const QString intermediateCsr = dir.filePath("intermediate.csr");
        const QString intermediateCert = dir.filePath("intermediate.crt");
        const QString leafKey = dir.filePath("leaf.key"), leafCsr = dir.filePath("leaf.csr");
        const QString leafCert = dir.filePath("leaf.crt"), chainPem = dir.filePath("chain.pem");
        const QString chainP12 = dir.filePath("chain.p12"), leafP12 = dir.filePath("leaf.p12");

        QCOMPARE(QProcess::execute("openssl", {"req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                               "-keyout", rootKey, "-out", rootCert, "-days", "3650",
                                               "-subj", "/CN=Protected Root/O=Tests",
                                               "-addext", "basicConstraints=critical,CA:TRUE",
                                               "-addext", "keyUsage=critical,keyCertSign,cRLSign"}), 0);
        QCOMPARE(QProcess::execute("openssl", {"req", "-newkey", "rsa:2048", "-nodes",
                                               "-keyout", intermediateKey, "-out", intermediateCsr,
                                               "-subj", "/CN=Protected Intermediate/O=Tests"}), 0);
        QVERIFY(writeFile(dir.filePath("intermediate.ext"),
                          "basicConstraints=critical,CA:TRUE,pathlen:0\n"
                          "keyUsage=critical,keyCertSign,cRLSign\n"
                          "subjectKeyIdentifier=hash\n"
                          "authorityKeyIdentifier=keyid,issuer\n"));
        QCOMPARE(QProcess::execute("openssl", {"x509", "-req", "-in", intermediateCsr, "-CA", rootCert,
                                               "-CAkey", rootKey, "-CAcreateserial", "-out", intermediateCert,
                                               "-days", "2000", "-extfile", dir.filePath("intermediate.ext")}), 0);
        QCOMPARE(QProcess::execute("openssl", {"req", "-newkey", "rsa:2048", "-nodes",
                                               "-keyout", leafKey, "-out", leafCsr,
                                               "-subj", "/CN=Protected Leaf/O=Tests"}), 0);
        QVERIFY(writeFile(dir.filePath("leaf.ext"),
                          "basicConstraints=critical,CA:FALSE\n"
                          "keyUsage=critical,digitalSignature,nonRepudiation\n"
                          "subjectKeyIdentifier=hash\n"
                          "authorityKeyIdentifier=keyid,issuer\n"
                          "extendedKeyUsage=emailProtection\n"));
        QCOMPARE(QProcess::execute("openssl", {"x509", "-req", "-in", leafCsr, "-CA", intermediateCert,
                                               "-CAkey", intermediateKey, "-CAcreateserial", "-out", leafCert,
                                               "-days", "1000", "-extfile", dir.filePath("leaf.ext")}), 0);

        QFile chain(chainPem);
        QVERIFY(chain.open(QIODevice::WriteOnly));
        for (const QString &part : {leafCert, intermediateCert, rootCert}) {
            QFile file(part);
            QVERIFY(file.open(QIODevice::ReadOnly));
            chain.write(file.readAll());
        }
        chain.close();
        QCOMPARE(QProcess::execute("openssl", {"pkcs12", "-export", "-out", chainP12, "-inkey", leafKey,
                                               "-in", leafCert, "-certfile", chainPem,
                                               "-passout", "pass:filepass"}), 0);
        QCOMPARE(QProcess::execute("openssl", {"pkcs12", "-export", "-out", leafP12, "-inkey", leafKey,
                                               "-in", leafCert, "-passout", "pass:filepass"}), 0);

        // Make pk12util import only the leaf, so the app has to add the
        // intermediate itself, into a store that needs its password.
        const QString wrapperDir = dir.filePath("bin");
        QVERIFY(QDir().mkpath(wrapperDir));
        const QString realPk12util = QStandardPaths::findExecutable("pk12util");
        QVERIFY(!realPk12util.isEmpty());
        QVERIFY(writeFile(QDir(wrapperDir).filePath("pk12util"),
                          "#!/usr/bin/env python3\n"
                          "import os, sys\n"
                          "open(os.environ['SIGNED_TEST_WRAPPER_MARK'], 'w').write('used')\n"
                          "args = sys.argv[1:]\n"
                          "out = []\n"
                          "i = 0\n"
                          "while i < len(args):\n"
                          "    if args[i] == '-i':\n"
                          "        out += ['-i', os.environ['SIGNED_TEST_LEAF_P12']]\n"
                          "        i += 2\n"
                          "    else:\n"
                          "        out.append(args[i])\n"
                          "        i += 1\n"
                          "os.execv(os.environ['SIGNED_TEST_REAL_PK12UTIL'], ['pk12util'] + out)\n"));
        QVERIFY(QFile::setPermissions(QDir(wrapperDir).filePath("pk12util"),
                                      QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner));

        const QString database =
            QStringLiteral("sql:") + QStandardPaths::writableLocation(QStandardPaths::GenericDataLocation)
            + QStringLiteral("/signed/certificates");
        auto nicknames = [&] {
            QStringList names;
            QProcess process;
            process.start("certutil", {"-L", "-d", database});
            if (!process.waitForFinished(30000) || process.exitStatus() != QProcess::NormalExit
                || process.exitCode() != 0)
                return names;
            for (const QByteArray &line : process.readAllStandardOutput().split('\n')) {
                const QString text = QString::fromLocal8Bit(line).trimmed();
                if (text.isEmpty())
                    continue;
                const int gap = text.indexOf(QStringLiteral("  "));
                const QString name = gap > 0 ? text.left(gap) : text;
                if (name != QStringLiteral("Certificate Nickname") && name != QStringLiteral("SSL,S/MIME,JAR/XPI"))
                    names.append(name);
            }
            return names;
        };
        const QStringList before = nicknames();

        const QString wrapperMark = dir.filePath("wrapper-used");
        const QByteArray oldPath = qgetenv("PATH");
        const QByteArray oldLeaf = qgetenv("SIGNED_TEST_LEAF_P12");
        const QByteArray oldReal = qgetenv("SIGNED_TEST_REAL_PK12UTIL");
        const QByteArray oldMark = qgetenv("SIGNED_TEST_WRAPPER_MARK");
        qputenv("PATH", wrapperDir.toLocal8Bit() + ":" + oldPath);
        qputenv("SIGNED_TEST_LEAF_P12", leafP12.toLocal8Bit());
        qputenv("SIGNED_TEST_REAL_PK12UTIL", realPk12util.toLocal8Bit());
        qputenv("SIGNED_TEST_WRAPPER_MARK", wrapperMark.toLocal8Bit());
        bool needsPassword = false;
        QString nickname;
        const QString error = Signer::importCertificate(chainP12, QStringLiteral("filepass"), &needsPassword,
                                                        &nickname, QStringLiteral("a long enough password"));
        qputenv("PATH", oldPath);
        if (oldLeaf.isEmpty())
            qunsetenv("SIGNED_TEST_LEAF_P12");
        else
            qputenv("SIGNED_TEST_LEAF_P12", oldLeaf);
        if (oldReal.isEmpty())
            qunsetenv("SIGNED_TEST_REAL_PK12UTIL");
        else
            qputenv("SIGNED_TEST_REAL_PK12UTIL", oldReal);
        if (oldMark.isEmpty())
            qunsetenv("SIGNED_TEST_WRAPPER_MARK");
        else
            qputenv("SIGNED_TEST_WRAPPER_MARK", oldMark);

        QVERIFY2(error.isEmpty(), qPrintable(error));
        QVERIFY(!nickname.isEmpty());
        QVERIFY(!needsPassword);
        QVERIFY2(QFile::exists(wrapperMark), "the test's pk12util wrapper wasn't used");

        const QStringList after = nicknames();
        QStringList added;
        for (const QString &name : after)
            if (!before.contains(name))
                added.append(name);
        QCOMPARE(added.size(), 2);
        QVERIFY(added.contains(nickname));
        QVERIFY(std::any_of(added.cbegin(), added.cend(),
                            [](const QString &name) { return name.startsWith(QStringLiteral("signed-chain-")); }));

        for (const QString &name : added)
            QVERIFY(Signer::removeCertificate(name, QStringLiteral("a long enough password")));
    }

    void savingAsksForTheStorePassword() {
        QSettings settings;
        settings.setValue("certificateStore/passwordProtected", true);

        const QString password = QStringLiteral("a long enough password");
        QString nickname;
        QCOMPARE(Signer::createCertificate(QStringLiteral("Second Protected User"), QString(), &nickname, password), QString());

        QTemporaryDir dir;
        const QString source = dir.filePath("lease.pdf");
        writeBasePdf(source);

        SignatureLibrary library(dir.filePath("signatures"));
        QImage image(60, 30, QImage::Format_ARGB32);
        image.fill(Qt::red);
        QCOMPARE(library.add("David", image), QString());

        Backend backend(nullptr, nullptr, &library, &settings);
        QVERIFY(backend.openUrl(QUrl::fromLocalFile(source)));
        QVERIFY(backend.placeSignature("David", 0, 300, 400) >= 0);
        settings.setValue("signatureKey/David", nickname);

        QSignalSpy required(&backend, &Backend::certificatePasswordRequired);
        QSignalSpy rejected(&backend, &Backend::certificatePasswordRejected);
        const QString target = dir.filePath("needs-password.pdf");
        QVERIFY(!backend.saveTo(target));
        QCOMPARE(required.count(), 1);
        QVERIFY(!QFile::exists(target));

        backend.saveWithPassword(QStringLiteral("wrong password"));
        QCOMPARE(rejected.count(), 1);
        QVERIFY(!QFile::exists(target));

        backend.saveWithPassword(password);
        std::unique_ptr<Poppler::Document> document = Poppler::Document::load(target);
        QVERIFY(document);
        QCOMPARE(document->signatures().size(), 1);
    }

    void reopeningInANewProcess() {
        if (!qgetenv("SIGNED_TEST_REOPEN").isEmpty())
            QSKIP("this is the child process");
        if (Signer::storeState() != Signer::StoreState::Protected)
            QSKIP("requires the protected store from the earlier tests");

        // A new process must be able to rebuild a missing public index once
        // the store password is entered.
        const QString index = QDir(m_dataHome).filePath(QStringLiteral("signed/certificates.json"));
        QFile::remove(index);
        QVERIFY(!QFileInfo::exists(index));

        QProcess child;
        QProcessEnvironment environment = QProcessEnvironment::systemEnvironment();
        environment.insert(QStringLiteral("SIGNED_TEST_REOPEN"), QStringLiteral("1"));
        environment.insert(QStringLiteral("SIGNED_TEST_DATA_HOME"), m_dataHome);
        environment.insert(QStringLiteral("SIGNED_TEST_CONFIG_HOME"), m_configHome);
        environment.insert(QStringLiteral("SIGNED_TEST_PASSWORD"), QStringLiteral("a long enough password"));
        child.setProcessEnvironment(environment);
        child.start(QCoreApplication::applicationFilePath(), {QStringLiteral("reopenProtectedStore")});
        QVERIFY(child.waitForFinished(30000));
        const QByteArray output = child.readAllStandardOutput() + child.readAllStandardError();
        QVERIFY2(child.exitStatus() == QProcess::NormalExit && child.exitCode() == 0, output.constData());
    }

    void reopenProtectedStore() {
        if (qgetenv("SIGNED_TEST_REOPEN").isEmpty())
            QSKIP("only runs in the reopened process");

        const QString password = QString::fromLocal8Bit(qgetenv("SIGNED_TEST_PASSWORD"));
        QCOMPARE(Signer::storeState(), Signer::StoreState::Protected);
        QCOMPARE(Signer::unlock(password), Signer::UnlockResult::Ok);

        const QList<Signer::Certificate> certificates = Signer::certificates();
        QVERIFY(!certificates.isEmpty());
        const QString nickname = certificates.first().nickname;

        QTemporaryDir dir;
        const QString source = dir.filePath("lease.pdf");
        const QString target = dir.filePath("signed.pdf");
        writeBasePdf(source);
        QVERIFY(Stamper::stamp(source, target, {}).error.isEmpty());
        const Signer::Result result = Signer::sign(target, nickname);
        Signer::lock();
        QVERIFY2(result.ok, qPrintable(result.error));

        std::unique_ptr<Poppler::Document> document = Poppler::Document::load(target);
        QVERIFY(document);
        QCOMPARE(document->signatures().size(), 1);

        // The store is locked again for the next operation.
        const QString secondTarget = dir.filePath("second.pdf");
        QVERIFY(Stamper::stamp(source, secondTarget, {}).error.isEmpty());
        QVERIFY(!Signer::sign(secondTarget, nickname).ok);

        // Disabling the setting does not turn off protection for an existing
        // store.
        QSettings settings;
        settings.setValue("certificateStore/passwordProtected", false);
        Backend backend(nullptr, nullptr, nullptr, &settings);
        QVERIFY(!backend.passwordProtectionEnabled());
        QCOMPARE(Signer::storeState(), Signer::StoreState::Protected);
        QCOMPARE(backend.certificateStoreState(), QStringLiteral("protected"));
    }
};

QTEST_MAIN(PasswordTests)
#include "password_tests.moc"
