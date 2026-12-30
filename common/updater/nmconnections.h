// SPDX-License-Identifier: MIT
// The merge's connections in NetworkManager (9.19): user-owned (permissions user:<name>), their secrets stored with
// the profile (flags 0, 9.8), autoconnect off.
#pragma once

#include "merge.h"

class PnvNmConnections : public PnvConnections
{
public:
    std::optional<Connection> find(const QString &uuid) override;
    QString create(const QString &service, const QString &name, const NMStringMap &data, const NMStringMap &secrets,
                   QString *error, const QString &userName = QString()) override;
    bool update(const QString &uuid, const QString &name, const NMStringMap &data, const NMStringMap &secrets,
                QString *error, const QString &userName = QString()) override;
    void remove(const QString &uuid) override;
    // vpn.persistent: whether it outlives a change of network. False: it could not be set.
    bool setPersistent(const QString &uuid, bool on);
    // NM has no such connection: false; it could not be asked: nothing.
    std::optional<bool> exists(const QString &uuid);
    // A VPN connection the user can see to the same server (pnvSameServer): its UUID and name, asked of NM itself, so
    // that one made a moment ago counts.
    std::optional<QPair<QString, QString>> findServer(const QString &service, const NMStringMap &data);
};
