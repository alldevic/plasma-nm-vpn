// SPDX-License-Identifier: MIT
// A fetch through plasma-nm-vpn-fetch (9.18): one request per connection of its socket.
#pragma once

#include <QByteArray>
#include <QElapsedTimer>
#include <QList>
#include <QMap>
#include <QObject>
#include <QPair>
#include <QString>

class QLocalSocket;
class QTimer;

struct PnvFetchAnswer {
    // reason: empty when the panel answered (status); else request, refused, blocked, too-large, transport, internal,
    // or socket (the service did not answer).
    QString reason, error;
    int status = 0;
    QString path; // tunnel or direct
    QMap<QString, QString> headers;
    QByteArray body;
};

class PnvFetchClient : public QObject
{
    Q_OBJECT
public:
    explicit PnvFetchClient(QObject *parent = nullptr);
    static QString socketPath();
    // Parses an answer as the service sends it: one JSON line, then the body.
    static PnvFetchAnswer parse(const QByteArray &data);

    void fetch(const QString &url, const QList<QPair<QString, QString>> &headers);

Q_SIGNALS:
    void done(const PnvFetchAnswer &answer);

private:
    void start();
    void finish();

    QLocalSocket *m_socket;
    QTimer *m_timeout;
    QByteArray m_request, m_data;
    QElapsedTimer m_since;
    bool m_connected = false, m_retrying = false, m_finished = false;
};
