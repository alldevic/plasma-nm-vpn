// SPDX-License-Identifier: MIT
// The user's named lists (9.15): ~/.config/plasma-nm-vpn/routing-lists.json, 0600, read and written by the user's own
// processes only (the editors, the updater): root never opens it. A list is direct or through the VPN by itself; a
// profile names the lists it uses in routing-lists and holds their entries, expanded at save.
#pragma once

#include <NetworkManagerQt/GenericTypes>
#include <QList>
#include <QString>
#include <QStringList>

#include "pnv_widgets_export.h"

struct PNV_WIDGETS_EXPORT PnvRoutingList {
    QString name;
    bool direct = true;
    QStringList domains;
    QStringList subnets;
    QStringList apps; /* desktop ids, direct lists only (10.21) */

    bool operator==(const PnvRoutingList &o) const
    {
        return name == o.name && direct == o.direct && domains == o.domains && subnets == o.subnets && apps == o.apps;
    }
};

namespace PnvRoutingLists
{
PNV_WIDGETS_EXPORT QString path();
// An absent file is no lists; a file that does not parse is an error, and nothing is offered.
PNV_WIDGETS_EXPORT QList<PnvRoutingList> load(QString *error = nullptr);
PNV_WIDGETS_EXPORT bool save(const QList<PnvRoutingList> &lists, QString *error = nullptr);
// The file's JSON, which an export writes too (10.13).
PNV_WIDGETS_EXPORT QByteArray toJson(const QList<PnvRoutingList> &lists);
// An exported file, parsed strictly (pnv_user_lists_parse): false with a sentence when it is refused.
PNV_WIDGETS_EXPORT bool parse(const QByteArray &text, QList<PnvRoutingList> *lists, QString *error);
// The lists after an import. Replacing takes the file's lists as they are. Merging adds a list of a new name, adds
// the entries of a list of the same name and purpose, and never changes a list's purpose: a list of the same name
// that goes the other way is added under a free name, in renamed as (the file's name, the new one).
PNV_WIDGETS_EXPORT QList<PnvRoutingList> merge(const QList<PnvRoutingList> &current, const QList<PnvRoutingList> &imported,
                                               bool replace, QList<QPair<QString, QString>> *renamed = nullptr);
// The entry keys: subnets, the domains where asked (every protocol from 10.18), and the applications.
PNV_WIDGETS_EXPORT QStringList entryKeys(bool domains);
// The entries of the named lists, by key, each once, in list order.
PNV_WIDGETS_EXPORT NMStringMap expand(const QList<PnvRoutingList> &lists, const QStringList &names, bool domains);
// A profile's list names (routing-lists).
PNV_WIDGETS_EXPORT QStringList names(const NMStringMap &data);
// The value the validators split: entries joined by ", ".
PNV_WIDGETS_EXPORT QStringList split(const QString &value);
// The profiles in NM that use any of the named lists: their names, or updated from the lists. A profile that also
// names a list this user does not have is skipped (its entries cannot be told apart); returns the names updated.
PNV_WIDGETS_EXPORT QStringList profilesUsing(const QStringList &names);
PNV_WIDGETS_EXPORT QStringList updateProfiles(const QList<PnvRoutingList> &lists, const QStringList &names,
                                              QStringList *skipped = nullptr);
}
