// SPDX-License-Identifier: MIT
#pragma once

#include <QHostAddress>
#include <QString>

// Cloudflare's cdn-cgi/trace: the address it saw and its country's code; empty without them.
inline QPair<QString, QString> pnvTraceOf(const QByteArray &body)
{
    QPair<QString, QString> out;
    for (const QByteArray &line : body.split('\n')) {
        if (line.startsWith("ip=") && !QHostAddress(QString::fromLatin1(line.mid(3).trimmed())).isNull())
            out.first = QString::fromLatin1(line.mid(3).trimmed());
        else if (line.startsWith("loc=") && line.trimmed().size() == 6)
            out.second = QString::fromLatin1(line.mid(4).trimmed());
    }
    return out;
}
