// SPDX-License-Identifier: MIT
#include "fetchclient.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalSocket>
#include <QTimer>

// The service's own limit is 5 MB and two minutes.
static constexpr qsizetype MaxAnswer = 6 * 1024 * 1024;
// systemd drops a user's connections past the socket's limit (MaxConnectionsPerSource) without a word: tried again
// each second for this long.
static constexpr qint64 RetryForMs = 30 * 1000;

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
    m_request = QJsonDocument(QJsonObject{{QStringLiteral("url"), url}, {QStringLiteral("headers"), list}})
                    .toJson(QJsonDocument::Compact)
        + '\n';
    m_timeout->start();
    m_since.start();
    start();
}

void PnvFetchClient::start()
{
    m_retrying = false;
    m_connected = false;
    m_socket->connectToServer(socketPath());
    if (m_retrying || m_finished)
        return;
    if (!m_socket->waitForConnected(5000)) {
        finish();
        return;
    }
    m_connected = true;
    m_socket->write(m_request);
}

void PnvFetchClient::finish()
{
    if (m_finished || m_retrying)
        return;
    m_data += m_socket->readAll();
    if (m_connected && m_data.isEmpty() && m_since.elapsed() < RetryForMs) {
        m_retrying = true;
        m_socket->abort();
        QTimer::singleShot(1000, this, &PnvFetchClient::start);
        return;
    }
    m_finished = true;
    m_timeout->stop();
    Q_EMIT done(parse(m_data));
}
