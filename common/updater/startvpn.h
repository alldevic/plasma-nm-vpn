// SPDX-License-Identifier: MIT
// The VPN at system start (0.6.1): NM brings a VPN up by itself only as a secondary of the connection it rides on, so
// the chosen one goes into the secondaries of every wired, Wi-Fi and mobile connection, before login too (9.8).
#pragma once

#include <QList>
#include <QSet>
#include <QStringList>

#include <NetworkManagerQt/GenericTypes>

// A base connection's secondaries with `ours` (the ones the updater placed) taken out but `target`, which is added last
// when missing, from its settings as NM gives them; nothing for a connection that takes no VPN at start: not wired,
// Wi-Fi or mobile, a port, a hotspot.
std::optional<QStringList> pnvStartSecondaries(const NMVariantMapMap &settings, const QString &target, const QSet<QString> &ours);

// A network that is up: its connection, the secondaries that has, whether it leads to the internet.
struct PnvBase {
    QString uuid;
    QStringList secondaries;
    bool gateway;
};

// Whether a VPN that came up by itself goes: every network with a gateway is one without the VPN, and none brings it up
// by its own setting. Without any network yet, not.
bool pnvLeftWithoutVpn(const QList<PnvBase> &up, const QStringList &without, const QString &vpn);

// A secret that waits for the user's session (kept in the wallet, or asked for): as a secondary such a VPN would fail before
// the login, and the network with it.
bool pnvNeedsLogin(const NMStringMap &data);
