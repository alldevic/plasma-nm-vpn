// SPDX-License-Identifier: MIT
#include "applications.h"

#include <QCollator>
#include <QDirIterator>
#include <QFile>
#include <QHash>
#include <QLocale>
#include <QStandardPaths>

#include "pnv-profile.h"

bool PnvApplications::parse(const QByteArray &text, const QString &id, PnvApplication *app)
{
    const QLocale locale;
    const QStringList languages{locale.name(), locale.name().section(QLatin1Char('_'), 0, 0)};
    QHash<QString, QString> entry;
    bool inEntry = false;

    for (const QByteArray &raw : text.split('\n')) {
        const QString line = QString::fromUtf8(raw).trimmed();
        if (line.startsWith(QLatin1Char('['))) {
            inEntry = line == QLatin1String("[Desktop Entry]");
            continue;
        }
        const qsizetype eq = line.indexOf(QLatin1Char('='));
        if (inEntry && eq > 0 && !line.startsWith(QLatin1Char('#')))
            entry.insert(line.left(eq).trimmed(), line.mid(eq + 1).trimmed());
    }
    if (entry.value(QStringLiteral("Type")) != QLatin1String("Application")
        || entry.value(QStringLiteral("NoDisplay")) == QLatin1String("true")
        || entry.value(QStringLiteral("Hidden")) == QLatin1String("true") || entry.value(QStringLiteral("Name")).isEmpty())
        return false;
    // The id goes into direct-apps: only what the key takes.
    if (!pnv_check_field(PNV_SERVICE_HYSTERIA2, "direct-apps", id.toUtf8().constData(), nullptr, nullptr))
        return false;
    app->id = id;
    app->name = entry.value(QStringLiteral("Name"));
    for (const QString &l : languages)
        if (!entry.value(QStringLiteral("Name[%1]").arg(l)).isEmpty()) {
            app->name = entry.value(QStringLiteral("Name[%1]").arg(l));
            break;
        }
    app->icon = entry.value(QStringLiteral("Icon"));
    app->browser = entry.value(QStringLiteral("Categories")).split(QLatin1Char(';')).contains(QLatin1String("WebBrowser"));
    app->flatpak = entry.contains(QStringLiteral("X-Flatpak"));
    return true;
}

QList<PnvApplication> PnvApplications::installed(const QStringList &dirs)
{
    const QStringList roots = dirs.isEmpty() ? QStandardPaths::standardLocations(QStandardPaths::ApplicationsLocation) : dirs;
    QHash<QString, bool> seen;
    QList<PnvApplication> out;

    for (const QString &root : roots) {
        QDirIterator it(root, {QStringLiteral("*.desktop")}, QDir::Files, QDirIterator::Subdirectories);
        while (it.hasNext()) {
            const QString path = it.next();
            QString id = path.mid(root.size() + 1);
            id.chop(8);
            id.replace(QLatin1Char('/'), QLatin1Char('-'));
            // The first directory's file of an id hides the later ones', offered or not.
            if (seen.contains(id))
                continue;
            seen.insert(id, true);
            QFile file(path);
            PnvApplication app;
            if (file.size() < 1024 * 1024 && file.open(QIODevice::ReadOnly) && parse(file.readAll(), id, &app))
                out.append(app);
        }
    }
    QCollator collator;
    std::sort(out.begin(), out.end(), [&](const PnvApplication &a, const PnvApplication &b) {
        return collator.compare(a.name, b.name) < 0;
    });
    return out;
}
