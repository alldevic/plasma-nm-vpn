// SPDX-License-Identifier: MIT
#include "routingblock.h"

#include <KLocalizedString>
#include <QCheckBox>
#include <QComboBox>
#include <QDateTime>
#include <QFile>
#include <QFormLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLabel>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QSettings>
#include <QToolButton>

#include "formstyle.h"
#include "pnv-profile.h"
#include "routinglistsdialog.h"
#include "util.h"

static const QString Routing = QStringLiteral("routing");
static const QString Lists = QStringLiteral("routing-lists");
static const QString ProxiedUdp = QStringLiteral("proxied-udp");
static const QString RunApps = QStringLiteral("run-apps");
static const char Manifest[] = "/var/cache/plasma-nm-vpn/lists/manifest.json";

static QLabel *buddy(const QString &text, QWidget *field)
{
    auto *label = new QLabel(text, field->parentWidget());
    label->setBuddy(field);
    return label;
}

static QLabel *hint(QWidget *parent, const QString &name, const QString &text = QString())
{
    auto *label = new QLabel(text, parent);
    label->setObjectName(name);
    label->setWordWrap(true);
    label->setTextFormat(Qt::PlainText);
    return label;
}

PnvRoutingBlock::PnvRoutingBlock(const QString &service, QWidget *parent)
    : PnvBlock(service, parent)
    , m_awg(service == QLatin1String(PNV_SERVICE_AMNEZIAWG))
    , m_mode(new QComboBox(this))
    , m_modeHint(hint(this, QStringLiteral("routingHint")))
    , m_listState(hint(this, QStringLiteral("routingListState")))
    , m_own(hint(this, QStringLiteral("routingOwnEntries")))
    , m_lists(new QListWidget(this))
    , m_edit(new QPushButton(i18nc("@action:button", "Edit Lists…"), this))
{
    m_mode->setObjectName(Routing);
    m_mode->addItem(i18nc("@item:inlistbox routing mode", "All traffic through the VPN"), QString());
    m_mode->addItem(i18nc("@item:inlistbox routing mode", "All except Russian sites"), QStringLiteral("except-ru"));
    m_mode->addItem(i18nc("@item:inlistbox routing mode", "Only blocked sites"), QStringLiteral("blocked"));
    m_lists->setObjectName(Lists);
    m_lists->setMaximumHeight(m_lists->sizeHintForRow(0) * 6 + 2 * m_lists->frameWidth() + 60);
    m_lists->setAccessibleName(i18nc("@info accessible name", "Your lists used by this connection"));
    m_edit->setObjectName(QStringLiteral("editLists"));

    // The permanent explanations behind help buttons (12.16): the plugin cannot see the General and IPv4 tabs.
    QString modeHelp = i18nc("@info", "The mode applies only while this connection carries all traffic: with “Use "
                                      "only for resources on this connection” on the IPv4 tab it is ignored.");
    // AmneziaWG's domain rules (10.18): its session resolver sees only what applications ask the system's DNS.
    if (m_awg)
        modeHelp += QStringLiteral("\n\n")
            + i18nc("@info", "AmneziaWG learns which addresses a domain has from the system's DNS: a "
                             "browser with its own DNS over HTTPS reaches sites by their addresses only.");
    const QString listsHelp = i18nc("@info", "Applications in your lists work only on a connection for you alone: on the "
                                             "General tab, uncheck “All users may connect”. A connection for all users "
                                             "ignores the direct ones and refuses those that go through the VPN, as does one "
                                             "used only for resources on it.");
    auto *form = new QFormLayout(this);
    form->addRow(buddy(i18nc("@label:listbox", "Mode:"), m_mode),
                 pnvRow({m_mode, pnvHelpButton(QStringLiteral("routingModeHelp"), modeHelp, this)}, this));
    form->addRow(QString(), m_modeHint);
    form->addRow(QString(), m_listState);
    // Only blocked sites (0.8.0).
    m_proxiedUdp = new QCheckBox(i18nc("@option:check", "Send all UDP through the VPN (calls, games)"), this);
    m_proxiedUdp->setObjectName(QStringLiteral("proxiedUdp"));
    m_udpRow = pnvRow({m_proxiedUdp, pnvHelpButton(QStringLiteral("proxiedUdpHelp"),
                                    i18nc("@info", "Calls and games then do not show your address to the other side, and no UDP goes past the VPN by mistake. Sites that are "
                                        "not blocked still open directly, over TCP: HTTP/3 to them is refused."),
                                    this)}, this);
    form->addRow(QString(), m_udpRow);
    form->addRow(buddy(i18nc("@label:listbox", "Your lists:"), m_lists), m_lists);
    form->addRow(QString(), pnvRow({m_edit, pnvHelpButton(QStringLiteral("routingListsHelp"), listsHelp, this)}, this));
    form->addRow(QString(), m_own);
    // In every mode (0.9.0).
    m_runApps = new QCheckBox(i18nc("@option:check", "Let nmvpn send programs through the VPN or past it"), this);
    m_runApps->setObjectName(QStringLiteral("runApps"));
    form->addRow(QString(), pnvRow({m_runApps, pnvHelpButton(QStringLiteral("runAppsHelp"),
                                    i18nc("@info", "The command nmvpn then starts a program from a terminal through the VPN, and nmvpn --direct past it, whatever "
                                          "the mode. It works on a connection for you alone. In the modes with lists, your programs that Plasma did not "
                                          "start, such as those of a login over ssh, then go through the VPN too."),
                                    this)}, this));
    // A warning, so shown (12.18).
    form->addRow(QString(), hint(this, QStringLiteral("routingShared"),
                                 i18nc("@info", "If this connection is available to all users, they can read the "
                                                "entries of your lists it holds.")));
    auto *problems = new QLabel(this);
    problems->setObjectName(QStringLiteral("problems"));
    form->addRow(problems);

    connect(m_mode, &QComboBox::currentIndexChanged, this, [this] {
        updateMode();
        fieldChanged();
    });
    connect(m_proxiedUdp, &QCheckBox::toggled, this, &PnvRoutingBlock::fieldChanged);
    connect(m_runApps, &QCheckBox::toggled, this, &PnvRoutingBlock::fieldChanged);
    connect(m_lists, &QListWidget::itemChanged, this, [this] {
        updateMode();
        fieldChanged();
    });
    connect(m_edit, &QPushButton::clicked, this, &PnvRoutingBlock::editLists);
    m_user = PnvRoutingLists::load();
    fillLists({});
    updateMode();
    setProblemLabel(problems);
}

PnvRoutingBlock::~PnvRoutingBlock() = default;

QString PnvRoutingBlock::listState(const QString &mode, const QString &manifest, const QString &conf, qint64 now)
{
    if (mode.isEmpty())
        return i18nc("@info", "Everything goes through the VPN: your provider sees only the connection to the VPN "
                              "server. Your lists are not used in this mode.");
    const QString list = mode == QLatin1String("except-ru") ? QStringLiteral("ru") : QStringLiteral("blocked");
    QSettings caps(conf, QSettings::IniFormat);
    caps.beginGroup(list);
    const QString source = caps.value(QStringLiteral("source")).toString();
    const QString license = caps.value(QStringLiteral("license")).toString();
    const int maxDays = caps.value(QStringLiteral("age-max-days"), 30).toInt();
    QFile file(manifest);
    const QJsonObject entry = file.open(QIODevice::ReadOnly)
        ? QJsonDocument::fromJson(file.readAll()).object().value(QStringLiteral("lists")).toObject().value(list).toObject()
        : QJsonObject();
    const QString origin = source.isEmpty() ? QString()
                                            : i18nc("@info source and license of a list", "Source: %1, license %2.",
                                                    source, license);
    if (entry.isEmpty())
        return i18nc("@info", "The list is not downloaded yet: the first connection goes entirely through the VPN, "
                              "downloads it through the tunnel and then applies it.")
            + QLatin1Char(' ') + origin;
    const qint64 published = entry.value(QStringLiteral("published")).toInteger();
    const QJsonArray counts = entry.value(QStringLiteral("counts")).toArray();
    const QString date = QLocale().toString(QDateTime::fromSecsSinceEpoch(published).date(), QLocale::ShortFormat);
    if (now - published > qint64(maxDays) * 86400)
        return i18nc("@info", "The list of %1 is older than %2 days: connections go entirely through the VPN until "
                              "a newer one is downloaded.",
                     date, maxDays)
            + QLatin1Char(' ') + origin;
    const qint64 domains = counts.at(0).toInteger(), addresses = counts.at(1).toInteger() + counts.at(2).toInteger();
    const QString size = domains ? i18ncp("@info list size", "%1 domain", "%1 domains", domains) + QStringLiteral(", ")
                                       + i18ncp("@info list size", "%1 address range", "%1 address ranges", addresses)
                                 : i18ncp("@info list size", "%1 address range", "%1 address ranges", addresses);
    return i18nc("@info list date and size", "List of %1: %2.", date, size) + QLatin1Char(' ') + origin;
}

// A checked list sends applications through the VPN.
bool PnvRoutingBlock::forcedChecked() const
{
    const QStringList checked = checkedNames();
    for (const PnvRoutingList &l : std::as_const(m_user))
        if (!l.direct && !l.apps.isEmpty() && checked.contains(l.name))
            return true;
    return false;
}

void PnvRoutingBlock::updateMode()
{
    const QString mode = m_mode->currentData().toString();
    if (mode == QLatin1String("except-ru"))
        m_modeHint->setText(i18nc("@info", "Russian sites and your direct lists go directly, everything else through "
                                           "the VPN. Your provider sees which Russian sites you open."));
    else if (mode == QLatin1String("blocked"))
        m_modeHint->setText(i18nc("@info", "Sites blocked in Russia and your VPN lists go through the VPN, everything "
                                           "else directly. Your provider sees the sites you open, except the blocked "
                                           "ones."));
    else
        m_modeHint->setText(forcedChecked() ? i18nc("@info", "Everything goes through the VPN in this mode anyway: "
                                                             "applications in lists through the VPN change nothing.")
                                            : QString());
    m_modeHint->setVisible(!m_modeHint->text().isEmpty());
    m_udpRow->setVisible(mode == QLatin1String("blocked"));
    m_listState->setText(listState(mode, QLatin1String(Manifest), QStringLiteral(PNV_SHARE_DIR "/lists.conf"),
                                   QDateTime::currentSecsSinceEpoch()));
}

void PnvRoutingBlock::fillLists(const QStringList &checked)
{
    const QSignalBlocker block(m_lists);
    m_lists->clear();
    for (const PnvRoutingList &l : std::as_const(m_user)) {
        auto *item = new QListWidgetItem(l.direct ? i18nc("@item list name and purpose", "%1 (directly)", l.name)
                                                  : i18nc("@item list name and purpose", "%1 (through the VPN)", l.name),
                                         m_lists);
        item->setData(Qt::UserRole, l.name);
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(checked.contains(l.name) ? Qt::Checked : Qt::Unchecked);
    }
    // A list this user does not have: its entries are in the profile and stay; it cannot be changed here.
    for (const QString &name : std::as_const(m_unknown)) {
        auto *item = new QListWidgetItem(i18nc("@item list name", "%1 (not in your lists)", name), m_lists);
        item->setData(Qt::UserRole, name);
        item->setFlags(Qt::ItemIsUserCheckable);
        item->setCheckState(Qt::Checked);
    }
    if (!m_lists->count())
        new QListWidgetItem(i18nc("@item", "No lists yet: add them with Edit Lists…"), m_lists);
}

QStringList PnvRoutingBlock::checkedNames() const
{
    QStringList names;
    for (int i = 0; i < m_lists->count(); i++)
        if (m_lists->item(i)->checkState() == Qt::Checked)
            names.append(m_lists->item(i)->data(Qt::UserRole).toString());
    return names;
}

void PnvRoutingBlock::load(const NMStringMap &data)
{
    int index = m_mode->findData(data.value(Routing));
    if (index < 0) {
        m_mode->addItem(data.value(Routing), data.value(Routing));
        index = m_mode->count() - 1;
    }
    m_mode->setCurrentIndex(index);
    m_proxiedUdp->setChecked(data.value(ProxiedUdp) == QLatin1String("yes"));
    m_runApps->setChecked(data.value(RunApps) == QLatin1String("yes"));

    const QStringList names = PnvRoutingLists::names(data);
    QStringList known;
    m_unknown.clear();
    for (const QString &n : names) {
        bool found = false;
        for (const PnvRoutingList &l : std::as_const(m_user))
            found = found || l.name == n;
        (found ? known : m_unknown).append(n);
    }
    // What the lists do not explain: all of it without list names, the rest with names this user does not have.
    // With only known names the profile's entries are the lists', and a save writes them again from the lists.
    m_residual.clear();
    if (names.isEmpty() || !m_unknown.isEmpty()) {
        const NMStringMap fromLists = PnvRoutingLists::expand(m_user, known, true);
        for (const QString &key : PnvRoutingLists::entryKeys(true)) {
            QStringList rest = PnvRoutingLists::split(data.value(key));
            for (const QString &e : PnvRoutingLists::split(fromLists.value(key)))
                rest.removeAll(e);
            if (!rest.isEmpty())
                m_residual.insert(key, rest.join(QStringLiteral(", ")));
        }
    }
    int own = 0;
    for (const QString &v : std::as_const(m_residual))
        own += PnvRoutingLists::split(v).size();
    m_own->setText(own ? i18ncp("@info", "This connection also holds %1 entry of its own (from a subscription, set "
                                         "by hand or from a list you do not have); it stays.",
                                "This connection also holds %1 entries of its own (from a subscription, set by hand "
                                "or from lists you do not have); they stay.",
                                own)
                       : QString());
    m_own->setVisible(own);
    fillLists(known);
    updateMode();
}

void PnvRoutingBlock::write(NMStringMap &data) const
{
    const QStringList names = checkedNames();
    NMStringMap entries = PnvRoutingLists::expand(m_user, names, true);

    pnvSet(data, Routing, m_mode->currentData().toString());
    // Left out when it does nothing: the profile then needs no schema 9.
    const bool udp = m_proxiedUdp->isChecked() && m_mode->currentData().toString() == QLatin1String("blocked");
    pnvSet(data, ProxiedUdp, udp ? QStringLiteral("yes") : QString());
    pnvSet(data, RunApps, m_runApps->isChecked() ? QStringLiteral("yes") : QString());
    for (auto it = m_residual.cbegin(); it != m_residual.cend(); ++it) {
        QStringList all = PnvRoutingLists::split(entries.value(it.key()));
        for (const QString &e : PnvRoutingLists::split(it.value()))
            if (!all.contains(e))
                all.append(e);
        entries.insert(it.key(), all.join(QStringLiteral(", ")));
    }
    for (const QString &key : PnvRoutingLists::entryKeys(true))
        pnvSet(data, key, entries.value(key));
    pnvSet(data, Lists, names.join(QStringLiteral(", ")));
}

QList<PnvBlock::Field> PnvRoutingBlock::fields() const
{
    QList<Field> fields{{Routing, i18nc("@label routing field", "Mode")},
                        {QStringLiteral("direct-subnets"), i18nc("@label routing field", "Direct subnets of your lists")},
                        {QStringLiteral("proxied-subnets"), i18nc("@label routing field", "VPN subnets of your lists")},
                        {Lists, i18nc("@label routing field", "Your lists")},
                        {ProxiedUdp, m_proxiedUdp->text()},
                        {RunApps, m_runApps->text()}};
    fields << Field{QStringLiteral("direct-domains"), i18nc("@label routing field", "Direct domains of your lists")}
           << Field{QStringLiteral("proxied-domains"), i18nc("@label routing field", "VPN domains of your lists")}
           << Field{QStringLiteral("direct-apps"), i18nc("@label routing field", "Direct applications of your lists")}
           << Field{QStringLiteral("proxied-apps"), i18nc("@label routing field", "VPN applications of your lists")};
    return fields;
}

void PnvRoutingBlock::editLists()
{
    PnvRoutingListsDialog dialog(this);
    if (dialog.exec() != QDialog::Accepted)
        return;
    const QStringList checked = checkedNames();
    m_user = PnvRoutingLists::load();
    QStringList known;
    for (const QString &n : checked)
        for (const PnvRoutingList &l : std::as_const(m_user))
            if (l.name == n)
                known.append(n);
    fillLists(known);
    fieldChanged();
}
