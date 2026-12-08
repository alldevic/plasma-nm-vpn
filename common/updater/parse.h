// SPDX-License-Identifier: MIT
// A provider's response into the subscription's state (9.16, 9.18): its servers by the import rules, the skipped
// ones with their reason, the headers' cleaned values. The lists of each service come from its installed package.
#pragma once

#include <QByteArray>
#include <QMap>
#include <QString>

#include <NetworkManagerQt/GenericTypes>

struct PnvSubscriptionState;

// headers: lower-case names. False with the reason when the response is refused as a whole; the state is then
// unchanged: a failed or empty fetch never wipes the servers (9.19).
bool pnvApplyResponse(PnvSubscriptionState &s, const QByteArray &body, const QMap<QString, QString> &headers,
                      QString *error, const QString &shareDir = QStringLiteral(PNV_SHARE_DIR));
// A connection's keys and secrets through the validators the editors and the daemon use, as one set.
bool pnvCheckSet(const QString &service, const NMStringMap &data, const NMStringMap &secrets, QString *error,
                 const QString &shareDir = QStringLiteral(PNV_SHARE_DIR));
