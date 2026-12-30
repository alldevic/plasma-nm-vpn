// SPDX-License-Identifier: MIT
// Which way a connection of ours that routes by a mode sends an address, and by which rule (0.9.0): the rules in the order the
// daemons have them. sing-box and Xray decide by names and addresses alike (backends/*/daemon/config.c); AmneziaWG by addresses,
// with those of the names it saw in DNS answers (common/daemon/direct.c, resrules.c).
#pragma once

#include <NetworkManagerQt/GenericTypes>
#include <QHostAddress>
#include <QString>

struct PnvWay {
    enum Direction { Through, Past, Refused };
    enum Rule { All, PublicDns, NoIpv6, Yours, RussianName, Russian, NotRussian, Blocked, NotBlocked };
    Direction direction;
    Rule rule;
    QString entry; // of the user's lists
};

// What the lists hold: the mode's list the name and the address, the list of blocked sites the name.
struct PnvListed {
    bool name = false, address = false, blockedName = false;
};

// The list a mode uses, "ru" or "blocked"; empty without a mode.
QString pnvListOf(const NMStringMap &data);
// data: the profile's vpn.data; name empty: the address alone was given, or the session sees no DNS queries. ipv6: the session
// carries it.
PnvWay pnvWay(const NMStringMap &data, bool amneziaWg, const QString &name, const QHostAddress &address, bool ipv6, const PnvListed &listed);

// What the user typed, a link too: the host, in ASCII, without a trailing dot; empty when there is none.
QString pnvHostOf(const QString &typed);
// Cloudflare's cdn-cgi/trace: the address it saw and its country's code; empty without them.
QPair<QString, QString> pnvTraceOf(const QByteArray &body);
