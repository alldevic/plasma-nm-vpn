// SPDX-License-Identifier: MIT
// The VPN at system start (0.6.1): NM brings a VPN up by itself only as a secondary of the connection it rides on, so
// the chosen one goes into the secondaries of every wired, Wi-Fi and mobile connection, before login too (9.8).
#pragma once

#include <QSet>
#include <QStringList>

#include <NetworkManagerQt/GenericTypes>

// A base connection's secondaries with `ours` (the ones the updater placed) taken out but `target`, which is added last
// when missing, from its settings as NM gives them; nothing for a connection that takes no VPN at start: not wired,
// Wi-Fi or mobile, a port, a hotspot.
std::optional<QStringList> pnvStartSecondaries(const NMVariantMapMap &settings, const QString &target, const QSet<QString> &ours);
