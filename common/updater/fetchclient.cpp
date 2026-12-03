// SPDX-License-Identifier: MIT
#include "fetchclient.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTimer>

// The service's own limit is 5 MB and two minutes.
static constexpr qsizetype MaxAnswer = 6 * 1024 * 1024;

PnvFetchClient::PnvFetchClient(QObject *parent)
    : QObject(parent)
    , m_socket(new QLocalSocket(this))
    , m_timeout(new QTimer(this))
{
    m_timeout->setSingleShot(true);
    m_timeout->setInterval(150 * 1000);
    connect(m_timeout, &QTimer::timeout, this, [this] {
        m_socket->abort();
        finish();
    });
    connect(m_socket, &QLocalSocket::readyRead, this, [this] {
        m_data += m_socket->readAll();
        if (m_data.size() > MaxAnswer)
            m_socket->abort();
    });
    connect(m_socket, &QLocalSocket::disconnected, this, &PnvFetchClient::finish);
    connect(m_socket, &QLocalSocket::errorOccurred, this, [this](QLocalSocket::LocalSocketError e) {
        if (e != QLocalSocket::PeerClosedError)
            finish();
    });
}

QString PnvFetchClient::socketPath()
{
    const QByteArray custom = qgetenv("PNV_FETCH_SOCKET");
    return custom.isEmpty() ? QStringLiteral("/run/plasma-nm-vpn-fetch.sock") : QString::fromLocal8Bit(custom);
}

PnvFetchAnswer PnvFetchClient::parse(const QByteArray &data)
{
    PnvFetchAnswer a;
    const qsizetype eol = data.indexOf('\n');
    const QJsonObject line = QJsonDocument::fromJson(data.left(eol < 0 ? data.size() : eol)).object();

    if (line.isEmpty()) {
        a.reason = QStringLiteral("socket");
        a.error = QStringLiteral("no answer from plasma-nm-vpn-fetch");
        return a;
    }
    a.reason = line.value(QStringLiteral("reason")).toString();
    a.error = line.value(QStringLiteral("error")).toString();
    a.status = line.value(QStringLiteral("status")).toInt();
    a.path = line.value(QStringLiteral("path")).toString();
    const QJsonObject headers = line.value(QStringLiteral("headers")).toObject();
    for (auto it = headers.begin(); it != headers.end(); ++it)
        a.headers.insert(it.key(), it.value().toString());
    if (a.reason.isEmpty()) {
        a.body = data.mid(eol + 1);
        if (a.body.size() != line.value(QStringLiteral("length")).toInteger()) {
            a.reason = QStringLiteral("socket");
            a.error = QStringLiteral("the answer was cut short");
        }
    }
    return a;
}

void PnvFetchClient::fetch(const QString &url, const QList<QPair<QString, QString>> &headers)
{
    QJsonArray list;
    for (const auto &[name, value] : headers)
        list.append(QJsonArray{name, value});
    const QByteArray request = QJsonDocument(QJsonObject{{QStringLiteral("url"), url}, {QStringLiteral("headers"), list}})
                                   .toJson(QJsonDocument::Compact)
        + '\n';
    m_timeout->start();
    m_socket->connectToServer(socketPath());
    if (!m_socket->waitForConnected(5000)) {
        finish();
        return;
    }
    m_socket->write(request);
}

void PnvFetchClient::finish()
{
    if (m_finished)
        return;
    m_finished = true;
    m_timeout->stop();
    m_data += m_socket->readAll();
    Q_EMIT done(parse(m_data));
}
