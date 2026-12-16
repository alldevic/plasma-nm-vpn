// SPDX-License-Identifier: MIT
#include "subscriptionskcm.h"

#include <KLocalizedString>
#include <KMessageBox>
#include <QCheckBox>
#include <QComboBox>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDateTime>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QInputDialog>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QPushButton>
#include <QTabWidget>
#include <QToolButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include "formstyle.h"
#include "pnv-profile.h"
#include "routinglists.h"

static const QString Service = QStringLiteral("io.github.alldevic.PlasmaNmVpn");

// One call to the updater; its reply's first value, or the error text in *error.
static QVariant call(const QString &method, const QVariantList &args = {}, QString *error = nullptr)
{
    QDBusMessage m = QDBusMessage::createMethodCall(Service, QStringLiteral("/Subscriptions"),
                                                    QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"), method);
    m.setArguments(args);
    const QDBusMessage reply = QDBusConnection::sessionBus().call(m, QDBus::Block, 15000);
    if (reply.type() == QDBusMessage::ErrorMessage) {
        if (error)
            *error = reply.errorMessage();
        return {};
    }
    return reply.arguments().value(0);
}

// After an upgrade the session's updater may still be the previous release's, which lacks this one's methods, until
// the user logs in again (10.1). Any other error is the updater's own, shown as such.
static bool olderUpdater()
{
    const QDBusMessage m = QDBusMessage::createMethodCall(Service, QStringLiteral("/Subscriptions"),
                                                          QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"), QStringLiteral("Version"));
    const QDBusMessage reply = QDBusConnection::sessionBus().call(m, QDBus::Block, 15000);
    if (reply.type() == QDBusMessage::ErrorMessage)
        return reply.errorName() == QLatin1String("org.freedesktop.DBus.Error.UnknownMethod");
    return reply.arguments().value(0).toString() != QLatin1String(PNV_VERSION);
}

static QLabel *plain(const QString &name, QWidget *parent)
{
    auto *label = new QLabel(parent);
    label->setObjectName(name);
    label->setTextFormat(Qt::PlainText); // provider text is never rich text (9.20)
    label->setWordWrap(true);
    label->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return label;
}

/* The servers' columns: the latency before the state, which may be long, so that it shows without scrolling. */
enum ServerColumn { NameColumn, ProtocolColumn, LatencyColumn, StateColumn };

/* A server's row: the latency column sorts by its milliseconds, an unknown latency after every known one. */
class PnvServerItem : public QTreeWidgetItem
{
public:
    using QTreeWidgetItem::QTreeWidgetItem;
    bool operator<(const QTreeWidgetItem &other) const override
    {
        const int column = treeWidget() ? treeWidget()->sortColumn() : 0;
        if (column != LatencyColumn)
            return QTreeWidgetItem::operator<(other);
        const QVariant a = data(LatencyColumn, Qt::UserRole), b = other.data(LatencyColumn, Qt::UserRole);
        return a.isValid() && (!b.isValid() || a.toLongLong() < b.toLongLong());
    }
};

/* The latency column (10.22): milliseconds, or why there are none. */
static void latency(QTreeWidgetItem *row, const QJsonObject &l)
{
    if (l.contains(QStringLiteral("ms"))) {
        row->setText(LatencyColumn, i18nc("@item latency", "%1 ms", l.value(QStringLiteral("ms")).toInteger()));
        row->setData(LatencyColumn, Qt::UserRole, l.value(QStringLiteral("ms")).toInteger());
        // When and which way (11.15).
        if (l.contains(QStringLiteral("at")))
            row->setToolTip(LatencyColumn,
                            l.value(QStringLiteral("through")).toBool()
                                ? i18nc("@info:tooltip", "Measured at %1 through your VPN connection.",
                                        QDateTime::fromSecsSinceEpoch(l.value(QStringLiteral("at")).toInteger())
                                            .toString(QStringLiteral("HH:mm")))
                                : i18nc("@info:tooltip", "Measured at %1 directly.",
                                        QDateTime::fromSecsSinceEpoch(l.value(QStringLiteral("at")).toInteger())
                                            .toString(QStringLiteral("HH:mm"))));
    } else if (l.contains(QStringLiteral("measuring"))) {
        row->setText(LatencyColumn, i18nc("@item latency", "Measuring…"));
    } else if (l.value(QStringLiteral("error")).toString() == QLatin1String("not measured")) {
        row->setText(LatencyColumn, i18nc("@item latency", "Not measured"));
        row->setToolTip(LatencyColumn, i18nc("@info:tooltip", "AmneziaWG servers are not measured."));
    } else if (l.contains(QStringLiteral("error"))) {
        row->setText(LatencyColumn, i18nc("@item latency", "No answer"));
        row->setToolTip(LatencyColumn, l.value(QStringLiteral("error")).toString());
    }
}

static QString protocolName(const QString &service)
{
    static const QHash<QString, QString> names{{QStringLiteral(PNV_SERVICE_HYSTERIA2), QStringLiteral("Hysteria2")},
                                               {QStringLiteral(PNV_SERVICE_VLESS), QStringLiteral("VLESS")},
                                               {QStringLiteral(PNV_SERVICE_AMNEZIAWG), QStringLiteral("AmneziaWG")},
                                               {QStringLiteral(PNV_SERVICE_TUIC), QStringLiteral("TUIC")},
                                               {QStringLiteral(PNV_SERVICE_ANYTLS), QStringLiteral("AnyTLS")},
                                               {QStringLiteral(PNV_SERVICE_SHADOWTLS), QStringLiteral("ShadowTLS")},
                                               {QStringLiteral(PNV_SERVICE_TROJAN), QStringLiteral("Trojan")},
                                               {QStringLiteral(PNV_SERVICE_SHADOWSOCKS), QStringLiteral("Shadowsocks")},
                                               {QStringLiteral(PNV_SERVICE_VMESS), QStringLiteral("VMess")}};
    return names.value(service, service);
}

static QString size(qint64 bytes)
{
    return QLocale().formattedDataSize(bytes);
}

// A provider's link as its domain, then the address itself: never a clickable rich-text link (9.20).
static QString link(const QString &label, const QString &url)
{
    return url.isEmpty() ? QString() : i18nc("@info a provider's link: what, its domain, the address", "%1: %2 (%3)", label, QUrl(url).host(), url);
}

PnvSubscriptionsKcm::PnvSubscriptionsKcm(QObject *parent, const KPluginMetaData &data, const QVariantList &args)
    : KCModule(parent, data)
{
    setButtons(KCModule::NoAdditionalButton);
    QWidget *w = widget();
    auto *layout = new QHBoxLayout(w);

    // The subscriptions, and adding one.
    auto *left = new QVBoxLayout;
    m_list = new QListWidget(w);
    m_list->setObjectName(QStringLiteral("subscriptions"));
    m_list->setAccessibleName(i18nc("@info accessible name", "Subscriptions"));
    m_url = new QLineEdit(w);
    m_url->setObjectName(QStringLiteral("url"));
    m_url->setPlaceholderText(i18nc("@info:placeholder", "https:// address of a subscription"));
    m_url->setAccessibleName(i18nc("@info accessible name", "Address of a subscription to add"));
    if (const QString url = args.value(0).toString(); url.startsWith(QLatin1String("https://")))
        m_url->setText(url);
    auto *addButton = new QPushButton(QIcon::fromTheme(QStringLiteral("list-add")), i18nc("@action:button", "Add"), w);
    addButton->setObjectName(QStringLiteral("add"));
    auto *removeButton = new QPushButton(QIcon::fromTheme(QStringLiteral("list-remove")), i18nc("@action:button", "Remove…"), w);
    removeButton->setObjectName(QStringLiteral("remove"));
    m_controls = {m_list, m_url, addButton, removeButton};
    m_problem = plain(QStringLiteral("problem"), w);
    left->addWidget(m_list);
    left->addWidget(m_url);
    left->addWidget(pnvRow({addButton, removeButton}, w));
    left->addWidget(m_problem);
    auto *leftColumn = new QWidget(w);
    leftColumn->setLayout(left);
    left->setContentsMargins(0, 0, 0, 0);
    leftColumn->setMaximumWidth(leftColumn->fontMetrics().averageCharWidth() * 45);
    layout->addWidget(leftColumn, 1);

    // The selected one (12.16): a short state, then its servers, its new connections' settings and its fetching in tabs.
    m_details = new QWidget(w);
    layout->addWidget(m_details, 2);
    QBoxLayout *details = pnvColumn(m_details);
    m_title = plain(QStringLiteral("title"), m_details);
    m_usage = plain(QStringLiteral("usage"), m_details);
    m_expiry = plain(QStringLiteral("expiry"), m_details);
    m_lastUpdate = plain(QStringLiteral("lastUpdate"), m_details);
    m_result = plain(QStringLiteral("result"), m_details);
    m_announce = plain(QStringLiteral("announce"), m_details);
    m_links = plain(QStringLiteral("links"), m_details);
    m_other = plain(QStringLiteral("otherUrls"), m_details);
    m_routingNote = plain(QStringLiteral("routingNote"), m_details);
    auto *stateForm = new QFormLayout;
    stateForm->addRow(i18nc("@label", "Title:"), m_title);
    stateForm->addRow(i18nc("@label", "Traffic:"), m_usage);
    stateForm->addRow(i18nc("@label", "Expires:"), m_expiry);
    stateForm->addRow(i18nc("@label", "Last update:"), m_lastUpdate);
    // The provider's texts and the buttons under the values, outside the form: a form sizes wrapped lines wrongly.
    auto *texts = new QWidget(m_details);
    auto *textsLayout = new QVBoxLayout(texts);
    for (QLabel *l : {m_result, m_announce, m_links, m_other, m_routingNote})
        textsLayout->addWidget(l);
    auto *updateButton = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), i18nc("@action:button", "Update Now"), m_details);
    updateButton->setObjectName(QStringLiteral("update"));
    auto *pasteButton = new QPushButton(i18nc("@action:button", "Paste a Saved Response…"), m_details);
    pasteButton->setObjectName(QStringLiteral("paste"));
    textsLayout->addWidget(pnvRow({updateButton, pasteButton}, texts));
    details->addLayout(stateForm);
    details->addWidget(texts);
    auto *tabs = new QTabWidget(m_details);
    tabs->setObjectName(QStringLiteral("tabs"));
    details->addWidget(tabs, 1);

    auto *servers = new QWidget(tabs);
    auto *serversLayout = new QVBoxLayout(servers);
    m_filter = new QLineEdit(servers);
    m_filter->setObjectName(QStringLiteral("filter"));
    m_filter->setPlaceholderText(i18nc("@info:placeholder", "Filter by name or protocol"));
    m_filter->setClearButtonEnabled(true);
    m_filter->setAccessibleName(i18nc("@info accessible name", "Filter the servers"));
    m_servers = new QTreeWidget(servers);
    m_servers->setObjectName(QStringLiteral("servers"));
    m_servers->setAccessibleName(i18nc("@info accessible name", "Servers of the subscription"));
    m_servers->setHeaderLabels({i18nc("@title:column", "Server"), i18nc("@title:column", "Protocol"),
                                i18nc("@title:column", "Latency"), i18nc("@title:column", "State")});
    // The latency sorts as a number, an unknown one last (10.22).
    m_servers->setSortingEnabled(true);
    m_servers->sortByColumn(-1, Qt::AscendingOrder);
    m_servers->setRootIsDecorated(false);
    m_servers->header()->setSectionResizeMode(QHeaderView::ResizeToContents);
    m_usable = plain(QStringLiteral("usable"), servers);
    m_notices = plain(QStringLiteral("notices"), servers);
    auto *apply = new QPushButton(i18nc("@action:button", "Use the Checked Servers"), servers);
    apply->setObjectName(QStringLiteral("applyServers"));
    auto *measure = new QPushButton(i18nc("@action:button", "Measure Latency"), servers);
    measure->setObjectName(QStringLiteral("measure"));
    auto *measureHelp = pnvHelpButton(QStringLiteral("measureNote"),
                                      i18nc("@info", "Each server is measured with a short query through it. While a connection of "
                                                     "yours to a server other than AmneziaWG is up, the measurement goes through it "
                                                     "and reaches nothing else; while only another connection routes by a mode, "
                                                     "nothing is measured, as the probes would go past it; with none up it goes "
                                                     "directly, and your provider sees which servers you test. Nothing switches "
                                                     "servers by itself unless you turn on the automatic choice."),
                                      servers);
    // What the provider sees is a warning, so shown (12.18).
    auto *measureWarning = plain(QStringLiteral("measureWarning"), servers);
    measureWarning->setText(i18nc("@info", "With no connection of yours up, the measurement goes directly: your "
                                           "provider sees which servers you test."));
    m_auto = new QCheckBox(i18nc("@option:check", "Choose the server automatically"), servers);
    m_auto->setObjectName(QStringLiteral("auto"));
    m_autoHelp = pnvHelpButton(QStringLiteral("autoHelp"), QString(), servers);
    m_autoNote = plain(QStringLiteral("autoNote"), servers);
    connect(measure, &QPushButton::clicked, this, [this] {
        QString error;
        call(QStringLiteral("Measure"), {current()}, &error);
        m_problem->setText(error);
    });
    serversLayout->addWidget(m_filter);
    serversLayout->addWidget(m_servers, 1);
    serversLayout->addWidget(m_usable);
    serversLayout->addWidget(m_notices);
    serversLayout->addWidget(pnvRow({apply, measure, measureHelp}, servers));
    serversLayout->addWidget(measureWarning);
    serversLayout->addWidget(pnvRow({m_auto, m_autoHelp}, servers));
    serversLayout->addWidget(m_autoNote);
    // The VPN at system start (0.6.1): plasma-nm offers it only in each network's own settings.
    m_start = new QComboBox(servers);
    m_start->setObjectName(QStringLiteral("start"));
    m_start->setAccessibleName(i18nc("@info accessible name", "Connect at system start"));
    auto *startForm = new QFormLayout;
    startForm->addRow(i18nc("@label:listbox", "At system start:"),
                      pnvRow({m_start, pnvHelpButton(QStringLiteral("startHelp"),
                                                     i18nc("@info", "The server's connection comes up with every wired, Wi-Fi and "
                                                                    "mobile network of this computer, before you log in too: "
                                                                    "NetworkManager starts it as part of the network. If the "
                                                                    "connection fails to start, the network goes down with it; "
                                                                    "choose “Do not connect” to get it back."),
                                                     servers)},
                             servers));
    serversLayout->addLayout(startForm);
    m_startNote = plain(QStringLiteral("startNote"), servers);
    serversLayout->addWidget(m_startNote);
    tabs->addTab(servers, i18nc("@title:group", "Servers"));

    auto *defaults = new QWidget(tabs);
    QBoxLayout *defaultsColumn = pnvColumn(defaults);
    auto *defaultsForm = new QFormLayout;
    m_routing = new QComboBox(defaults);
    m_routing->setObjectName(QStringLiteral("routing"));
    m_routing->addItem(i18nc("@item:inlistbox routing mode", "All traffic through the VPN"), QString());
    m_routing->addItem(i18nc("@item:inlistbox routing mode", "All except Russian sites"), QStringLiteral("except-ru"));
    m_routing->addItem(i18nc("@item:inlistbox routing mode", "Only blocked sites"), QStringLiteral("blocked"));
    m_lists = new QListWidget(defaults);
    m_lists->setObjectName(QStringLiteral("lists"));
    m_lists->setAccessibleName(i18nc("@info accessible name", "Your lists for new connections"));
    m_lists->setMaximumHeight(100);
    m_killSwitch = new QCheckBox(i18nc("@option:check", "Block traffic outside the VPN (kill switch)"), defaults);
    m_killSwitch->setObjectName(QStringLiteral("killSwitch"));
    m_allowLan = new QCheckBox(i18nc("@option:check", "Allow the local network while blocked"), defaults);
    m_allowLan->setObjectName(QStringLiteral("allowLan"));
    m_ipv6 = new QCheckBox(i18nc("@option:check", "Send IPv6 through the VPN"), defaults);
    m_ipv6->setObjectName(QStringLiteral("ipv6"));
    m_dns = new QLineEdit(defaults);
    m_dns->setObjectName(QStringLiteral("dns"));
    m_dns->setPlaceholderText(i18nc("@info:placeholder", "1.1.1.1 and 9.9.9.9 when empty"));
    auto *saveDefaults = new QPushButton(i18nc("@action:button", "Apply to the Connections"), defaults);
    saveDefaults->setObjectName(QStringLiteral("saveDefaults"));
    defaultsForm->addRow(i18nc("@label:listbox", "Mode:"), m_routing);
    defaultsForm->addRow(i18nc("@label:listbox", "Your lists:"), m_lists);
    defaultsForm->addRow(QString(), m_killSwitch);
    defaultsForm->addRow(QString(), m_allowLan);
    defaultsForm->addRow(QString(), m_ipv6);
    defaultsForm->addRow(i18nc("@label:textbox", "DNS servers:"), m_dns);
    defaultsForm->addRow(QString(), pnvRow({saveDefaults, pnvHelpButton(QStringLiteral("defaultsHelp"),
                                                                       i18nc("@info", "Applied to new connections and to those you have not changed."),
                                                                       defaults)},
                                           defaults));
    defaultsColumn->addLayout(defaultsForm);
    defaultsColumn->addStretch();
    tabs->addTab(defaults, i18nc("@title:group", "New connections"));

    auto *fetch = new QWidget(tabs);
    QBoxLayout *fetchColumn = pnvColumn(fetch);
    auto *fetchForm = new QFormLayout;
    m_hwid = new QCheckBox(i18nc("@option:check", "Send a device ID (HWID)"), fetch);
    m_hwid->setObjectName(QStringLiteral("hwid"));
    auto *resetHwid = new QPushButton(i18nc("@action:button", "Reset Device ID"), fetch);
    resetHwid->setObjectName(QStringLiteral("resetHwid"));
    fetchForm->addRow(QString(),
                      pnvRow({m_hwid, pnvHelpButton(QStringLiteral("fetchHelp"),
                                                    i18nc("@info", "Each update asks the panel for share links, a sing-box configuration and "
                                                                   "a Mihomo one, and takes the servers of all three. Subscriptions are "
                                                                   "fetched through a VPN of this computer whenever one is up, directly "
                                                                   "only when none is."),
                                                    fetch)},
                             fetch));
    fetchForm->addRow(QString(), pnvRow({resetHwid}, fetch));
    fetchColumn->addLayout(fetchForm);
    fetchColumn->addStretch();
    tabs->addTab(fetch, i18nc("@title:group", "Fetching"));
    pnvAlignForms(m_details);
    textsLayout->setContentsMargins(stateForm->labelForField(m_title)->minimumWidth() + stateForm->horizontalSpacing(), 0, 0, 0);

    connect(addButton, &QPushButton::clicked, this, &PnvSubscriptionsKcm::add);
    connect(m_url, &QLineEdit::returnPressed, this, &PnvSubscriptionsKcm::add);
    connect(removeButton, &QPushButton::clicked, this, [this] {
        if (current().isEmpty())
            return;
        const auto answer = KMessageBox::questionTwoActionsCancel(
            widget(), i18nc("@info", "Remove the subscription “%1”?", m_selected.value(QStringLiteral("title")).toString().toHtmlEscaped()),
            i18nc("@title:window", "Remove Subscription"),
            KGuiItem(i18nc("@action:button", "Remove With Its Connections"), QStringLiteral("edit-delete")),
            KGuiItem(i18nc("@action:button", "Keep the Connections"), QStringLiteral("list-remove")));
        if (answer != KMessageBox::Cancel)
            removeSubscription(answer == KMessageBox::PrimaryAction);
    });
    connect(updateButton, &QPushButton::clicked, this, [this] {
        call(QStringLiteral("Update"), {current()});
    });
    connect(pasteButton, &QPushButton::clicked, this, [this] {
        bool ok = false;
        const QString body = QInputDialog::getMultiLineText(widget(), i18nc("@title:window", "Saved Response"),
                                                            i18nc("@label", "The subscription's response as you saved it:"), {}, &ok);
        if (ok)
            importResponse(body);
    });
    connect(m_hwid, &QCheckBox::toggled, this, [this](bool on) {
        if (!m_filling)
            call(QStringLiteral("SetHwid"), {current(), on});
    });
    connect(m_start, &QComboBox::currentIndexChanged, this, [this] {
        if (!m_filling)
            call(QStringLiteral("SetStart"), {current(), m_start->currentData().toString()});
    });
    connect(m_auto, &QCheckBox::toggled, this, [this](bool on) {
        if (m_filling)
            return;
        const QString title = m_title->text();
        if (!on && KMessageBox::warningContinueCancel(
                       widget(), i18nc("@info", "Remove the connection “%1 (auto)”? The automatic choice made it.", title.toHtmlEscaped()),
                       i18nc("@title:window", "Automatic Choice"),
                       KGuiItem(i18nc("@action:button", "Remove the Connection"), QStringLiteral("edit-delete")))
                       != KMessageBox::Continue) {
            const QSignalBlocker blocker(m_auto);
            m_auto->setChecked(true);
            return;
        }
        QString error;
        call(QStringLiteral("SetAuto"), {current(), on}, &error);
        m_problem->setText(error);
        refresh();
    });
    connect(resetHwid, &QPushButton::clicked, this, [this] {
        call(QStringLiteral("ResetHwid"), {current()});
    });
    connect(saveDefaults, &QPushButton::clicked, this, &PnvSubscriptionsKcm::saveDefaults);
    connect(apply, &QPushButton::clicked, this, &PnvSubscriptionsKcm::applyServers);
    connect(m_filter, &QLineEdit::textChanged, this, &PnvSubscriptionsKcm::filter);
    connect(m_list, &QListWidget::currentRowChanged, this, &PnvSubscriptionsKcm::showDetails);
    QDBusConnection::sessionBus().connect(Service, QStringLiteral("/Subscriptions"), QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"),
                                          QStringLiteral("Changed"), this, SLOT(refresh()));
}

void PnvSubscriptionsKcm::load()
{
    refresh();
}

QString PnvSubscriptionsKcm::current() const
{
    return m_selected.value(QStringLiteral("id")).toString();
}

void PnvSubscriptionsKcm::refresh()
{
    const QString selected = current();
    QString error;
    if (olderUpdater()) {
        m_list->clear();
        showDetails();
        for (QWidget *c : std::as_const(m_controls))
            c->setEnabled(false);
        m_problem->setText(i18nc("@info", "plasma-nm-vpn has been upgraded. Log out and back in before you change subscriptions."));
        return;
    }
    const QJsonArray list = QJsonDocument::fromJson(call(QStringLiteral("List"), {}, &error).toString().toUtf8()).array();
    const QSignalBlocker block(m_list);
    m_list->clear();
    int row = list.isEmpty() ? -1 : 0;
    for (int i = 0; i < list.size(); i++) {
        const QJsonObject s = list[i].toObject();
        const QString title = s.value(QStringLiteral("title")).toString();
        auto *item = new QListWidgetItem(title.isEmpty() ? s.value(QStringLiteral("host")).toString() : title, m_list);
        item->setData(Qt::UserRole, QJsonDocument(s).toJson(QJsonDocument::Compact));
        if (!s.value(QStringLiteral("last-error")).toString().isEmpty())
            item->setIcon(QIcon::fromTheme(QStringLiteral("dialog-warning")));
        if (s.value(QStringLiteral("id")).toString() == selected)
            row = i;
    }
    if (!error.isEmpty())
        m_problem->setText(i18nc("@info", "The subscription service does not answer: %1", error));
    m_list->setCurrentRow(row);
    showDetails();
}

void PnvSubscriptionsKcm::showDetails()
{
    QListWidgetItem *item = m_list->currentItem();
    m_selected = item ? QJsonDocument::fromJson(item->data(Qt::UserRole).toByteArray()).object() : QJsonObject();
    m_details->setEnabled(item);
    if (!item)
        return;
    const QJsonObject &s = m_selected;
    m_filling = true;
    m_title->setText(s.value(QStringLiteral("title")).toString().isEmpty() ? s.value(QStringLiteral("host")).toString()
                                                                           : s.value(QStringLiteral("title")).toString());
    const qint64 used = s.value(QStringLiteral("upload")).toInteger() + s.value(QStringLiteral("download")).toInteger();
    const qint64 total = s.value(QStringLiteral("total")).toInteger();
    m_usage->setText(total > 0 ? i18nc("@info traffic", "%1 used of %2, %3 left", size(used), size(total), size(qMax<qint64>(0, total - used)))
                               : used > 0 ? i18nc("@info traffic", "%1 used, no limit given", size(used))
                                          : i18nc("@info traffic", "Not given"));
    const qint64 expire = s.value(QStringLiteral("expire")).toInteger();
    m_expiry->setText(expire > 0 ? QLocale().toString(QDateTime::fromSecsSinceEpoch(expire), QLocale::LongFormat)
                                 : i18nc("@info expiry", "Not given"));
    const qint64 last = s.value(QStringLiteral("last-fetch")).toInteger();
    m_lastUpdate->setText(last > 0 ? QLocale().toString(QDateTime::fromSecsSinceEpoch(last), QLocale::ShortFormat)
                                   : i18nc("@info", "Not yet"));
    const QString lastError = s.value(QStringLiteral("last-error")).toString();
    m_result->setText(lastError.isEmpty() ? (last > 0 ? i18nc("@info", "Updated.") : QString()) : lastError);
    m_announce->setText(s.value(QStringLiteral("announce")).toString());
    m_announce->setVisible(!m_announce->text().isEmpty());
    QStringList links;
    for (const QString &l : {link(i18nc("@info", "Support"), s.value(QStringLiteral("support")).toString()),
                             link(i18nc("@info", "Web page"), s.value(QStringLiteral("web-page")).toString())})
        if (!l.isEmpty())
            links << l;
    m_links->setText(links.join(QLatin1Char('\n')));
    m_links->setVisible(!links.isEmpty());
    QStringList other;
    for (const QJsonValue &v : s.value(QStringLiteral("other-urls")).toArray())
        other << v.toString();
    m_other->setText(other.isEmpty() ? QString()
                                     : i18nc("@info", "The provider names another address for this subscription, which is "
                                                      "not followed: %1. Add it yourself if you trust it.",
                                             other.join(QStringLiteral(", "))));
    m_other->setVisible(!other.isEmpty());
    m_routingNote->setText(s.value(QStringLiteral("routing-ignored")).toBool()
                               ? i18nc("@info", "The provider's routing rules are not used: choose the mode under “New connections”.")
                               : QString());
    m_routingNote->setVisible(!m_routingNote->text().isEmpty());
    m_hwid->setChecked(s.value(QStringLiteral("hwid")).toBool());
    const QJsonObject choice = s.value(QStringLiteral("auto")).toObject();
    m_auto->setChecked(choice.value(QStringLiteral("on")).toBool());
    m_autoNote->setText(choice.value(QStringLiteral("paused")).toBool()
                            ? i18nc("@info", "The automatic choice waits for a connection of yours: it measures only "
                                             "through one.")
                            : QString());
    m_autoNote->setVisible(!m_autoNote->text().isEmpty());
    pnvSetHelp(m_autoHelp, i18nc("@info", "One connection, “%1 (auto)”, follows the best of your checked servers of "
                                          "its protocol: every three hours they are measured through a connection of "
                                          "yours, never directly, and its server is rewritten only while it is not "
                                          "in use. Your other connections are never changed.",
                                 m_title->text()));

    // The defaults: the state keeps them; the user's lists to choose from.
    const QJsonObject d = s.value(QStringLiteral("defaults")).toObject();
    m_routing->setCurrentIndex(qMax(0, m_routing->findData(d.value(QStringLiteral("routing")).toString())));
    QStringList checked;
    for (const QJsonValue &v : d.value(QStringLiteral("lists")).toArray())
        checked << v.toString();
    m_lists->clear();
    for (const PnvRoutingList &l : PnvRoutingLists::load()) {
        auto *li = new QListWidgetItem(l.name, m_lists);
        li->setData(Qt::UserRole, l.name);
        li->setFlags(li->flags() | Qt::ItemIsUserCheckable);
        li->setCheckState(checked.contains(l.name) ? Qt::Checked : Qt::Unchecked);
    }
    m_killSwitch->setChecked(d.value(QStringLiteral("kill-switch")).toBool());
    m_allowLan->setChecked(d.value(QStringLiteral("allow-lan")).toBool(true));
    m_ipv6->setChecked(d.value(QStringLiteral("ipv6")).toBool());
    m_dns->setText(d.value(QStringLiteral("dns")).toString());

    // The servers: chosen, new, and the skipped ones with why.
    const QJsonObject servers = QJsonDocument::fromJson(call(QStringLiteral("Servers"), {current()}).toString().toUtf8()).object();
    m_servers->clear();
    const QJsonArray usable = servers.value(QStringLiteral("servers")).toArray(), skipped = servers.value(QStringLiteral("skipped")).toArray();
    for (const QJsonValue &v : usable) {
        const QJsonObject o = v.toObject();
        auto *row = new PnvServerItem(m_servers, {o.value(QStringLiteral("remark")).toString(),
                                                  protocolName(o.value(QStringLiteral("service")).toString())});
        const bool chosenAuto = o.value(QStringLiteral("identity")) == choice.value(QStringLiteral("identity"))
            && choice.value(QStringLiteral("on")).toBool();
        row->setText(StateColumn, o.value(QStringLiteral("inUse")).toBool() ? i18nc("@item server state", "In use")
                                  : chosenAuto ? i18nc("@item server state", "Automatic choice")
                                  : o.value(QStringLiteral("new")).toBool() ? i18nc("@item server state", "New")
                                  : o.value(QStringLiteral("chosen")).toBool() ? i18nc("@item server state", "Connection")
                                                                                : QString());
        latency(row, o.value(QStringLiteral("latency")).toObject());
        row->setData(NameColumn, Qt::UserRole, o.value(QStringLiteral("identity")).toString());
        row->setFlags(row->flags() | Qt::ItemIsUserCheckable);
        // The provider's own choice, imported with a warning and never turned on by an update (10.4, 9.19).
        if (o.value(QStringLiteral("data")).toObject().value(QStringLiteral("tls-insecure")).toString() == QStringLiteral("yes")) {
            const QString warning = i18nc("@info", "The server's certificate is not checked, as the provider set it: "
                                                   "anyone on the path can pose as the server.");
            row->setIcon(NameColumn, QIcon::fromTheme(QStringLiteral("dialog-warning")));
            row->setToolTip(NameColumn, warning);
            row->setText(StateColumn, row->text(StateColumn).isEmpty()
                                          ? i18nc("@item server state", "Certificate not checked")
                                          : i18nc("@item server state, then a warning", "%1, certificate not checked",
                                                  row->text(StateColumn)));
        }
        row->setCheckState(NameColumn, o.value(QStringLiteral("chosen")).toBool() ? Qt::Checked : Qt::Unchecked);
    }
    static const QHash<QString, QString> reasons{
        {QStringLiteral("protocol"), i18nc("@item skipped server", "protocol not supported")},
        {QStringLiteral("unsupported"), i18nc("@item skipped server", "not supported")},
        {QStringLiteral("not-installed"), i18nc("@item skipped server", "its package is not installed")},
        {QStringLiteral("not-default"), i18nc("@item skipped server", "carries only some subnets")},
        {QStringLiteral("happ"), i18nc("@item skipped server", "Happ's own encrypted link")},
        {QStringLiteral("limit"), i18nc("@item skipped server", "over the limit of 500 servers")}};
    for (const QJsonValue &v : skipped) {
        const QJsonObject o = v.toObject();
        const QString what = o.value(QStringLiteral("what")).toString();
        auto *row = new PnvServerItem(m_servers, {o.value(QStringLiteral("remark")).toString(), what});
        row->setText(StateColumn, i18nc("@item skipped server and why", "Skipped: %1",
                                        reasons.value(o.value(QStringLiteral("reason")).toString())));
        row->setFlags(Qt::NoItemFlags);
    }
    m_usable->setText(i18nc("@info", "%1 of %2 servers usable", usable.size(), usable.size() + skipped.size()));
    m_start->clear();
    m_start->addItem(i18nc("@item:inlistbox VPN at system start", "Do not connect"), QString());
    if (choice.value(QStringLiteral("on")).toBool())
        m_start->addItem(i18nc("@item:inlistbox VPN at system start", "The automatic choice"), QStringLiteral("auto"));
    for (const QJsonValue &v : usable)
        if (v[QStringLiteral("chosen")].toBool() && !v[QStringLiteral("uuid")].toString().isEmpty())
            m_start->addItem(v[QStringLiteral("remark")].toString(), v[QStringLiteral("identity")].toString());
    m_start->setCurrentIndex(qMax(0, m_start->findData(s.value(QStringLiteral("start")).toString())));
    QStringList refused;
    for (const QJsonValue &v : s.value(QStringLiteral("start-refused")).toArray())
        refused << v.toString();
    m_startNote->setText(refused.isEmpty() ? QString()
                                           : i18nc("@info %1 networks' names", "Not set on these networks, which you may not "
                                                                               "change: %1. An administrator can add you to the "
                                                                               "netdev group.",
                                                   refused.join(QStringLiteral(", "))));
    m_startNote->setVisible(!refused.isEmpty());
    const QJsonArray notices = servers.value(QStringLiteral("notices")).toArray();
    m_notices->setText(notices.isEmpty() ? QString()
                                         : i18ncp("@info", "An update was held back for %1 connection: a relaxed TLS check, a changed key or fewer routes. Check the connection's settings with the provider.",
                                                  "Updates were held back for %1 connections: a relaxed TLS check, a changed key or fewer routes. Check the connections' settings with the provider.",
                                                  notices.size()));
    m_notices->setVisible(!notices.isEmpty());
    filter();
    m_filling = false;
}

void PnvSubscriptionsKcm::add()
{
    QString error;
    const QString id = call(QStringLiteral("Add"), {m_url->text().trimmed(), false}, &error).toString();
    m_problem->setText(error);
    if (id.isEmpty())
        return;
    m_url->clear();
    m_selected = QJsonObject{{QStringLiteral("id"), id}};
    refresh();
}

void PnvSubscriptionsKcm::removeSubscription(bool withConnections)
{
    call(QStringLiteral("Remove"), {current(), withConnections});
    m_selected = {};
    refresh();
}

bool PnvSubscriptionsKcm::importResponse(const QString &body)
{
    QString error;
    call(QStringLiteral("ImportResponse"), {current(), body}, &error);
    m_problem->setText(error);
    refresh();
    return error.isEmpty();
}

void PnvSubscriptionsKcm::saveDefaults()
{
    QJsonArray lists;
    for (int i = 0; i < m_lists->count(); i++)
        if (m_lists->item(i)->checkState() == Qt::Checked)
            lists.append(m_lists->item(i)->data(Qt::UserRole).toString());
    const QJsonObject d{{QStringLiteral("routing"), m_routing->currentData().toString()},
                        {QStringLiteral("lists"), lists},
                        {QStringLiteral("kill-switch"), m_killSwitch->isChecked()},
                        {QStringLiteral("allow-lan"), m_allowLan->isChecked()},
                        {QStringLiteral("ipv6"), m_ipv6->isChecked()},
                        {QStringLiteral("dns"), m_dns->text().trimmed()}};
    QString error;
    call(QStringLiteral("SetDefaults"), {current(), QString::fromUtf8(QJsonDocument(d).toJson(QJsonDocument::Compact))}, &error);
    m_problem->setText(error);
}

void PnvSubscriptionsKcm::applyServers()
{
    QJsonArray chosen;
    for (int i = 0; i < m_servers->topLevelItemCount(); i++) {
        QTreeWidgetItem *row = m_servers->topLevelItem(i);
        if ((row->flags() & Qt::ItemIsUserCheckable) && row->checkState(NameColumn) == Qt::Checked)
            chosen.append(row->data(NameColumn, Qt::UserRole).toString());
    }
    call(QStringLiteral("SetChosen"), {current(), QString::fromUtf8(QJsonDocument(chosen).toJson(QJsonDocument::Compact))});
}

void PnvSubscriptionsKcm::filter()
{
    const QString text = m_filter->text().trimmed();
    for (int i = 0; i < m_servers->topLevelItemCount(); i++) {
        QTreeWidgetItem *row = m_servers->topLevelItem(i);
        row->setHidden(!text.isEmpty() && !row->text(NameColumn).contains(text, Qt::CaseInsensitive)
                       && !row->text(ProtocolColumn).contains(text, Qt::CaseInsensitive));
    }
}

QString PnvSubscriptionsKcm::state()
{
    QJsonObject out;
    for (QLabel *l : widget()->findChildren<QLabel *>())
        if (!l->objectName().isEmpty() && !l->text().isEmpty())
            out.insert(l->objectName(), l->text());
    for (QToolButton *b : widget()->findChildren<QToolButton *>())
        if (!b->objectName().isEmpty() && !b->accessibleDescription().isEmpty())
            out.insert(b->objectName(), b->accessibleDescription());
    QJsonArray rows;
    for (int i = 0; i < m_servers->topLevelItemCount(); i++) {
        QTreeWidgetItem *row = m_servers->topLevelItem(i);
        rows.append(QJsonArray{row->text(NameColumn), row->text(ProtocolColumn), row->text(StateColumn),
                               (row->flags() & Qt::ItemIsUserCheckable) && row->checkState(NameColumn) == Qt::Checked});
    }
    out.insert(QStringLiteral("servers"), rows);
    out.insert(QStringLiteral("subscriptions"), m_list->count());
    out.insert(QStringLiteral("auto"), m_auto->isChecked());
    return QString::fromUtf8(QJsonDocument(out).toJson(QJsonDocument::Compact));
}
