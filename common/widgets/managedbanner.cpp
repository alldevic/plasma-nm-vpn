// SPDX-License-Identifier: MIT
#include "managedbanner.h"

#include <KLocalizedString>
#include <QAction>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusPendingCallWatcher>
#include <QDBusPendingReply>
#include <QJsonDocument>
#include <QJsonObject>

static QDBusMessage call(const QString &method, const QVariantList &args)
{
    QDBusMessage m = QDBusMessage::createMethodCall(QStringLiteral("io.github.alldevic.PlasmaNmVpn"), QStringLiteral("/Subscriptions"),
                                                    QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"), method);
    m.setArguments(args);
    return m;
}

PnvManagedBanner::PnvManagedBanner(QWidget *parent)
    : KMessageWidget(parent)
{
    setObjectName(QStringLiteral("managedBy"));
    setMessageType(KMessageWidget::Information);
    setWordWrap(true);
    setCloseButtonVisible(false);
    hide();
    auto *detach = new QAction(i18nc("@action:button", "Detach"), this);
    detach->setObjectName(QStringLiteral("detach"));
    connect(detach, &QAction::triggered, this, [this] {
        QDBusConnection::sessionBus().call(call(QStringLiteral("Detach"), {m_service, m_server, m_port}), QDBus::Block, 5000);
        animatedHide();
    });
    addAction(detach);
}

void PnvManagedBanner::check(const QString &service, const NMStringMap &data)
{
    m_service = service;
    m_server = data.value(QStringLiteral("server"));
    m_port = data.value(QStringLiteral("port"), data.value(QStringLiteral("ports")));
    if (m_server.isEmpty())
        return;
    auto *watcher = new QDBusPendingCallWatcher(
        QDBusConnection::sessionBus().asyncCall(call(QStringLiteral("ManagedBy"), {m_service, m_server, m_port}), 3000), this);
    connect(watcher, &QDBusPendingCallWatcher::finished, this, [this](QDBusPendingCallWatcher *w) {
        w->deleteLater();
        QDBusPendingReply<QString> reply = *w;
        const QJsonObject o = reply.isValid() ? QJsonDocument::fromJson(reply.value().toUtf8()).object() : QJsonObject();
        if (o.isEmpty())
            return;
        setText(i18nc("@info", "Managed by the subscription “%1”: its updates change the server's address, port, "
                               "credentials and TLS settings. Your name, mode, lists, protection and DNS stay as you set them.",
                      o.value(QStringLiteral("title")).toString()));
        animatedShow();
    });
}
