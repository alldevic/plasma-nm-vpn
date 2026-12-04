// SPDX-License-Identifier: MIT
// pnv-notify-sink FILE: the session's notification server (org.freedesktop.Notifications), as a desktop has one; each
// notification goes to FILE as a JSON line {app, summary, body} (10.2).
#include <QCoreApplication>
#include <QDBusConnection>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QVariantMap>

#include <cstdio>

class Sink : public QObject
{
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "org.freedesktop.Notifications")
public:
    explicit Sink(const QString &path)
        : m_path(path)
    {
    }

public Q_SLOTS:
    Q_SCRIPTABLE QStringList GetCapabilities()
    {
        return {QStringLiteral("body"), QStringLiteral("persistence")};
    }
    Q_SCRIPTABLE QString GetServerInformation(QString &vendor, QString &version, QString &specVersion)
    {
        vendor = QStringLiteral("plasma-nm-vpn");
        version = QStringLiteral("1");
        specVersion = QStringLiteral("1.2");
        return QStringLiteral("pnv-notify-sink");
    }
    Q_SCRIPTABLE uint Notify(const QString &app, uint, const QString &, const QString &summary, const QString &body,
                             const QStringList &, const QVariantMap &, int)
    {
        QFile f(m_path);
        if (f.open(QIODevice::Append)) {
            const QJsonObject o{{QStringLiteral("app"), app}, {QStringLiteral("summary"), summary}, {QStringLiteral("body"), body}};
            f.write(QJsonDocument(o).toJson(QJsonDocument::Compact) + '\n');
        }
        return ++m_id;
    }
    Q_SCRIPTABLE void CloseNotification(uint)
    {
    }

private:
    QString m_path;
    uint m_id = 0;
};

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    if (argc != 2) {
        fprintf(stderr, "usage: pnv-notify-sink FILE\n");
        return 2;
    }
    Sink sink(QString::fromLocal8Bit(argv[1]));
    QDBusConnection bus = QDBusConnection::sessionBus();
    if (!bus.registerObject(QStringLiteral("/org/freedesktop/Notifications"), &sink, QDBusConnection::ExportScriptableSlots)
        || !bus.registerService(QStringLiteral("org.freedesktop.Notifications"))) {
        fprintf(stderr, "cannot own org.freedesktop.Notifications\n");
        return 1;
    }
    return app.exec();
}

#include "notify-sink.moc"
