// SPDX-License-Identifier: MIT
// The installed applications the lists dialog offers (10.21): the .desktop files of the XDG applications
// directories, the first of a desktop id winning, as the menus show them; hidden ones and ids the profile key does
// not take are left out.
#pragma once

#include <QList>
#include <QString>
#include <QStringList>

#include "pnv_widgets_export.h"

struct PNV_WIDGETS_EXPORT PnvApplication {
    QString id;   // the desktop id: the file's path below its directory, '/' as '-', without ".desktop"
    QString name; // in the user's language where the file has it
    QString icon;
    bool browser = false; // Categories has WebBrowser
    bool flatpak = false; // X-Flatpak: it runs in a unit no list can match (11.20)
};

namespace PnvApplications
{
// Sorted by name; dirs for tests, the XDG applications directories by default.
PNV_WIDGETS_EXPORT QList<PnvApplication> installed(const QStringList &dirs = {});
// One .desktop file's entry, false when it is not an application to offer.
PNV_WIDGETS_EXPORT bool parse(const QByteArray &text, const QString &id, PnvApplication *app);
}
