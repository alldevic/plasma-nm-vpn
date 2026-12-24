// SPDX-License-Identifier: MIT
// One link into a connection's keys (0.6.2, ImportLink for a device without the editors): the editors' import with the
// lists of the service's installed package, the defaults of SetDefaults, the name from the link.
#pragma once

#include <QJsonObject>
#include <QString>
#include <QStringList>

#include <NetworkManagerQt/GenericTypes>

struct PnvImportedLink {
    QString service, name;
    NMStringMap data, secrets;
    QStringList warnings; // as the editor shows them
    // On failure: a stable code (pnv_code_name, or "not-installed" / "bad-defaults") and a sentence.
    QString error, detail;
};

// name: empty takes the link's own (its #fragment, a vmess link's "ps"), else "<protocol> <server>". defaults: the
// JSON of SetDefaults; empty keeps what the import gives, as a new profile in the editor.
PnvImportedLink pnvImportLink(const QString &text, const QString &name, const QString &defaults,
                              const QString &shareDir = QStringLiteral(PNV_SHARE_DIR));
// The same server for a duplicate: the service, the server and its port (port, or ports for Hysteria2).
bool pnvSameServer(const QString &service, const NMStringMap &data, const QString &otherService, const NMStringMap &other);
