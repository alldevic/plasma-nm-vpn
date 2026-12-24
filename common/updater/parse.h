// SPDX-License-Identifier: MIT
// A provider's response into the subscription's state (9.16, 9.18): its servers by the import rules, the skipped
// ones with their reason, the headers' cleaned values. The lists of each service come from its installed package.
#pragma once

#include <QByteArray>
#include <QList>
#include <QMap>
#include <QString>

#include <NetworkManagerQt/GenericTypes>

#include "pnv-profile.h"

struct PnvSubscriptionState;

// headers: lower-case names. False with the reason when the response is refused as a whole; the state is then
// unchanged: a failed or empty fetch never wipes the servers (9.19).
bool pnvApplyResponse(PnvSubscriptionState &s, const QByteArray &body, const QMap<QString, QString> &headers,
                      QString *error, const QString &shareDir = QStringLiteral(PNV_SHARE_DIR));
// One fetch's parsed responses, a state per format in agents()' order, into s: the provider's values of the first,
// the servers of all once each by identity (at most PNV_SUB_MAX_SERVERS), the skipped ones under a name no response
// imported.
void pnvCombine(PnvSubscriptionState &s, const QList<PnvSubscriptionState> &parsed);
// A service's list files as its daemon loads them, merged under their prefixes (for PNV_IMPORT_AMNEZIA those of both
// services a vpn:// key may become); null when its package is not installed. The caller frees it.
PnvList *pnvServiceLists(const char *service, const QString &shareDir = QStringLiteral(PNV_SHARE_DIR));
// The package of a service, plasma-nm-vpn-<core>.
QString pnvServicePackage(const QString &service);
// A connection's keys and secrets through the validators the editors and the daemon use, as one set.
bool pnvCheckSet(const QString &service, const NMStringMap &data, const NMStringMap &secrets, QString *error,
                 const QString &shareDir = QStringLiteral(PNV_SHARE_DIR));
