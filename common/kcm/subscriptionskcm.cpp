// SPDX-License-Identifier: MIT
#include "subscriptionskcm.h"

#include <KLocalizedString>
#include <KMessageBox>
#include <KMessageWidget>
#include <KStandardGuiItem>
#include <QAction>
#include <QApplication>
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
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QMenu>
#include <QPushButton>
#include <QScrollArea>
#include <QStackedWidget>
#include <QTabWidget>
#include <QTextDocumentFragment>
#include <QTimer>
#include <QToolButton>
#include <QTreeWidget>
#include <QUrl>
#include <QVBoxLayout>

#include <algorithm>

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

// The right side asks for room for the servers' table: System Settings sizes a module's window by its hint (0.6.1).
class PnvKcmPages : public QStackedWidget
{
public:
    using QStackedWidget::QStackedWidget;
    QSize sizeHint() const override
    {
        return {fontMetrics().averageCharWidth() * 110, fontMetrics().lineSpacing() * 34};
    }
};

static KMessageWidget *banner(const QString &name, KMessageWidget::MessageType type, QWidget *parent)
{
    auto *w = new KMessageWidget(parent);
    w->setObjectName(name);
    w->setMessageType(type);
    w->setWordWrap(true);
    w->setCloseButtonVisible(false);
    w->hide();
    // Its text is read, not a Tab stop.
    for (QLabel *text : w->findChildren<QLabel *>())
        text->setTextInteractionFlags(Qt::TextSelectableByMouse);
    return w;
}

// A provider's link as its domain, then the address itself: never a clickable rich-text link (9.20).
static QString link(const QString &label, const QString &url)
{
    return url.isEmpty() ? QString() : i18nc("@info a provider's link: what, its domain, the address", "%1: %2 (%3)", label, QUrl(url).host(), url);
}

static QString titleOf(const QJsonObject &s)
{
    const QString title = s.value(QStringLiteral("title")).toString();
    return title.isEmpty() ? s.value(QStringLiteral("host")).toString() : title;
}

PnvSubscriptionsKcm::PnvSubscriptionsKcm(QObject *parent, const KPluginMetaData &data, const QVariantList &args)
    : KCModule(parent, data)
{
    setButtons(KCModule::Apply);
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
    left->setStretch(0, 1);
    leftColumn->setMaximumWidth(leftColumn->fontMetrics().averageCharWidth() * 40);
    layout->addWidget(leftColumn, 1);

    // The selected one (0.6.1): a line of state, the provider's banners and details, then its servers and its new
    // connections' settings in tabs. Without a subscription, how to add one.
    m_pages = new PnvKcmPages(w);
    layout->addWidget(m_pages, 3);
    m_empty = new QLabel(i18nc("@info", "No subscriptions yet. Paste the address your provider gave you into the field "
                                        "under the list and press Add."),
                         m_pages);
    m_empty->setObjectName(QStringLiteral("emptyHint"));
    m_empty->setWordWrap(true);
    m_empty->setAlignment(Qt::AlignCenter);
    m_pages->addWidget(m_empty);
    auto *scroll = new QScrollArea(m_pages);
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setFocusPolicy(Qt::NoFocus); // no Tab stop of its own
    scroll->setWidgetResizable(true);
    m_details = new QWidget(scroll);
    scroll->setWidget(m_details);
    m_pages->addWidget(scroll);
    QBoxLayout *details = pnvColumn(m_details);
    m_status = plain(QStringLiteral("status"), m_details);
    m_result = banner(QStringLiteral("result"), KMessageWidget::Error, m_details);
    m_announce = banner(QStringLiteral("announce"), KMessageWidget::Information, m_details);
    m_applied = banner(QStringLiteral("applied"), KMessageWidget::Positive, m_details);
    m_outdated = banner(QStringLiteral("outdated"), KMessageWidget::Warning, m_details);
    auto *reconnect = new QAction(QIcon::fromTheme(QStringLiteral("view-refresh")), i18nc("@action:button", "Reconnect"), m_outdated);
    connect(reconnect, &QAction::triggered, this, [this] {
        QString error;
        call(QStringLiteral("Reconnect"), {current()}, &error);
        m_problem->setText(error);
    });
    m_outdated->addAction(reconnect);
    m_routingNote = plain(QStringLiteral("routingNote"), m_details);
    m_update = new QToolButton(m_details);
    m_update->setObjectName(QStringLiteral("update"));
    m_update->setText(i18nc("@action:button", "Update Now"));
    m_update->setIcon(QIcon::fromTheme(QStringLiteral("view-refresh")));
    m_update->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_update->setPopupMode(QToolButton::MenuButtonPopup);
    auto *updateMenu = new QMenu(m_update);
    QAction *paste = updateMenu->addAction(i18nc("@action:inmenu", "Paste a Saved Response…"));
    paste->setObjectName(QStringLiteral("paste"));
    m_update->setMenu(updateMenu);
    auto *statusRow = new QHBoxLayout;
    statusRow->addWidget(m_status, 1);
    statusRow->addWidget(m_update);
    details->addLayout(statusRow);
    details->addWidget(m_result);
    details->addWidget(m_applied);
    details->addWidget(m_outdated);
    details->addWidget(m_announce);
    details->addWidget(m_routingNote);

    // The provider's links and notes, and the device ID it is sent, behind a heading (0.6.1).
    auto *provider = new PnvSection(i18nc("@title:group", "Provider details"), m_details);
    provider->setObjectName(QStringLiteral("provider"));
    auto *providerLayout = new QVBoxLayout(provider->body());
    m_links = plain(QStringLiteral("links"), provider->body());
    m_other = plain(QStringLiteral("otherUrls"), provider->body());
    m_hwid = new QCheckBox(i18nc("@option:check", "Send a device ID (HWID)"), provider->body());
    m_hwid->setObjectName(QStringLiteral("hwid"));
    auto *resetHwid = new QPushButton(i18nc("@action:button", "Reset Device ID"), provider->body());
    resetHwid->setObjectName(QStringLiteral("resetHwid"));
    providerLayout->addWidget(m_links);
    providerLayout->addWidget(m_other);
    providerLayout->addWidget(pnvRow({m_hwid, pnvHelpButton(QStringLiteral("fetchHelp"),
                                                            i18nc("@info", "Each update asks the panel for share links, a sing-box "
                                                                           "configuration and a Mihomo one, and takes the servers "
                                                                           "of all three. Subscriptions are fetched through a VPN of "
                                                                           "this computer whenever one is up, directly only when "
                                                                           "none is."),
                                                            provider->body()),
                                       resetHwid},
                                      provider->body()));
    details->addWidget(provider);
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
    m_insecure = banner(QStringLiteral("insecureNote"), KMessageWidget::Warning, servers);
    m_servers = new QTreeWidget(servers);
    m_servers->setObjectName(QStringLiteral("servers"));
    m_servers->setAccessibleName(i18nc("@info accessible name", "Servers of the subscription"));
    m_servers->setHeaderLabels({i18nc("@title:column", "Server"), i18nc("@title:column", "Protocol"),
                                i18nc("@title:column", "Latency"), i18nc("@title:column", "State")});
    // The latency sorts as a number, an unknown one last (10.22).
    m_servers->setSortingEnabled(true);
    m_servers->sortByColumn(-1, Qt::AscendingOrder);
    m_servers->setRootIsDecorated(false);
    // The state takes what is left; a long one shows in full as its tooltip.
    m_servers->header()->setStretchLastSection(true);
    for (int c : {NameColumn, ProtocolColumn, LatencyColumn})
        m_servers->header()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    m_usable = plain(QStringLiteral("usable"), servers);
    m_notices = plain(QStringLiteral("notices"), servers);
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
    serversLayout->addWidget(m_insecure);
    serversLayout->addWidget(m_servers, 1);
    serversLayout->addWidget(m_usable);
    serversLayout->addWidget(m_notices);
    serversLayout->addWidget(pnvRow({measure, measureHelp}, servers));
    serversLayout->addWidget(pnvRow({m_auto, m_autoHelp}, servers));
    serversLayout->addWidget(m_autoNote);
    m_switch = new QCheckBox(i18nc("@option:check", "After a failure, connect to the next checked server"), servers);
    m_switch->setObjectName(QStringLiteral("switch"));
    serversLayout->addWidget(pnvRow({m_switch, pnvHelpButton(QStringLiteral("switchHelp"),
                                                             i18nc("@info", "Without asking, and a notification says so. Only to a server of the same protocol "
                                                                   "with the same settings and protection no weaker, each tried once in ten minutes. The kill "
                                                                   "switch keeps blocking meanwhile: where a server can be reached only after Clear, you are "
                                                                   "asked. Off: the next server is only offered."),
                                                             servers)}, servers));
    // The VPN at system start (0.6.1): plasma-nm offers it only in each network's own settings.
    m_start = new QComboBox(servers);
    m_start->setObjectName(QStringLiteral("start"));
    m_start->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    auto *startLabel = new QLabel(i18nc("@label:listbox", "At system start:"), servers);
    startLabel->setBuddy(m_start);
    auto *startForm = new QFormLayout;
    startForm->addRow(startLabel,
                      pnvRow({m_start, pnvHelpButton(QStringLiteral("startHelp"),
                                                     i18nc("@info", "The server's connection comes up with every wired, Wi-Fi and "
                                                                    "mobile network of this computer, before you log in too: "
                                                                    "NetworkManager starts it as part of the network. If the "
                                                                    "connection fails to start, the network goes down with it; "
                                                                    "choose “Do not connect” to get it back. A network's own "
                                                                    "“Automatically connect to VPN” in its General settings does "
                                                                    "the same for that one network."),
                                                     servers)},
                             servers));
    serversLayout->addLayout(startForm);
    m_startNote = plain(QStringLiteral("startNote"), servers);
    serversLayout->addWidget(m_startNote);
    tabs->addTab(servers, i18nc("@title:group", "Servers"));

    auto *defaults = new QWidget(tabs);
    QBoxLayout *defaultsColumn = pnvColumn(defaults);
    defaults->layout()->setContentsMargins(serversLayout->contentsMargins());
    auto *sharedNote = plain(QStringLiteral("sharedNote"), defaults);
    sharedNote->setText(i18nc("@info", "For every connection of this subscription, new ones too."));
    defaultsColumn->addWidget(sharedNote);
    auto *defaultsForm = new QFormLayout;
    m_routing = new QComboBox(defaults);
    m_routing->setObjectName(QStringLiteral("routing"));
    m_routing->addItem(i18nc("@item:inlistbox routing mode", "All traffic through the VPN"), QString());
    m_routing->addItem(i18nc("@item:inlistbox routing mode", "All except Russian sites"), QStringLiteral("except-ru"));
    m_routing->addItem(i18nc("@item:inlistbox routing mode", "Only blocked sites"), QStringLiteral("blocked"));
    m_lists = new QListWidget(defaults);
    m_lists->setObjectName(QStringLiteral("lists"));
    m_lists->setAccessibleName(i18nc("@info accessible name", "Your lists for the connections"));
    m_lists->setMaximumHeight(100);
    m_lists->setWordWrap(true);
    m_killSwitch = new QCheckBox(i18nc("@option:check", "Block traffic outside the VPN (kill switch)"), defaults);
    m_killSwitch->setObjectName(QStringLiteral("killSwitch"));
    m_allowLan = new QCheckBox(i18nc("@option:check", "Allow the local network while blocked"), defaults);
    m_allowLan->setObjectName(QStringLiteral("allowLan"));
    m_lanDiscovery = new QCheckBox(i18nc("@option:check", "Find computers and devices by name (mDNS)"), defaults);
    m_lanDiscovery->setObjectName(QStringLiteral("lanDiscovery"));
    m_privateDirect = new QCheckBox(i18nc("@option:check", "Reach private networks past the VPN"), defaults);
    m_privateDirect->setObjectName(QStringLiteral("privateDirect"));
    m_proxiedUdp = new QCheckBox(i18nc("@option:check", "Send all UDP through the VPN (calls, games)"), defaults);
    m_proxiedUdp->setObjectName(QStringLiteral("proxiedUdp"));
    m_runApps = new QCheckBox(i18nc("@option:check", "Let nmvpn send programs through the VPN or past it"), defaults);
    m_runApps->setObjectName(QStringLiteral("runApps"));
    const auto lanUsable = [this] {
        m_allowLan->setEnabled(m_killSwitch->isChecked());
        m_lanDiscovery->setEnabled(m_killSwitch->isChecked() && m_allowLan->isChecked());
        m_privateDirect->setEnabled(!m_killSwitch->isChecked() || m_allowLan->isChecked());
    };
    connect(m_killSwitch, &QCheckBox::toggled, this, lanUsable);
    connect(m_allowLan, &QCheckBox::toggled, this, lanUsable);
    lanUsable();
    m_ipv6 = new QCheckBox(i18nc("@option:check", "Send IPv6 through the VPN"), defaults);
    m_ipv6->setObjectName(QStringLiteral("ipv6"));
    m_dns = new QLineEdit(defaults);
    m_dns->setObjectName(QStringLiteral("dns"));
    m_dns->setPlaceholderText(i18nc("@info:placeholder", "1.1.1.1, 9.9.9.9 when all traffic goes through the VPN"));
    defaultsForm->addRow(i18nc("@label:listbox", "Mode:"), m_routing);
    const auto overridden = [&](const char *key) {
        defaultsForm->addRow(QString(), overrideRow(QLatin1String(key), defaults));
    };
    overridden("routing");
    QWidget *udpRow = pnvRow({m_proxiedUdp, pnvHelpButton(QStringLiteral("proxiedUdpHelp"),
                                    i18nc("@info", "Calls and games then do not show your address to the other side, and no UDP goes past the VPN by mistake. Sites that are "
                                        "not blocked still open directly, over TCP: HTTP/3 to them is refused."),
                                    defaults)}, defaults);
    defaultsForm->addRow(QString(), udpRow);
    overridden("proxied-udp");
    const auto udpUsable = [this, udpRow] {
        udpRow->setVisible(m_routing->currentData().toString() == QLatin1String("blocked"));
    };
    connect(m_routing, &QComboBox::currentIndexChanged, udpRow, udpUsable);
    udpUsable();
    defaultsForm->addRow(i18nc("@label:listbox", "Your lists:"), m_lists);
    overridden("routing-lists");
    defaultsForm->addRow(QString(), pnvRow({m_runApps, pnvHelpButton(QStringLiteral("runAppsHelp"),
                                    i18nc("@info", "The command nmvpn then starts a program from a terminal through the VPN, and nmvpn --direct past it, whatever "
                                          "the mode. It works on a connection for you alone. In the modes with lists, your programs that Plasma did not "
                                          "start, such as those of a login over ssh, then go through the VPN too."),
                                    defaults)}, defaults));
    overridden("run-apps");
    defaultsForm->addRow(QString(), m_killSwitch);
    overridden("kill-switch");
    defaultsForm->addRow(QString(), pnvIndented(m_allowLan));
    overridden("allow-lan");
    auto *discoveryHelp = pnvHelpButton(QStringLiteral("lanDiscoveryHelp"),
                                        i18nc("@info", "This computer finds others by names such as computer.local, and printers and TVs; others on "
                                              "the same network see its name. Without it the kill switch blocks these requests."),
                                        defaults);
    defaultsForm->addRow(QString(), pnvIndented(pnvIndented(pnvRow({m_lanDiscovery, discoveryHelp}, defaults))));
    overridden("lan-discovery");
    defaultsForm->addRow(QString(), pnvRow({m_privateDirect, pnvHelpButton(QStringLiteral("privateDirectHelp"),
                                      i18nc("@info", "This computer itself connects past the VPN to addresses such as 10.x.x.x and 192.168.x.x behind your router; without it only "
                                            "answers to them go that way. Private networks behind the VPN server are then out of reach, except this connection's "
                                            "DNS servers and, in the modes with lists, your subnets through the VPN."),
                                      defaults)}, defaults));
    overridden("private-direct");
    defaultsForm->addRow(QString(), m_ipv6);
    overridden("ipv6");
    defaultsForm->addRow(i18nc("@label:textbox", "DNS servers:"), m_dns);
    overridden("dns");
    defaultsColumn->addLayout(defaultsForm);
    defaultsColumn->addStretch();
    tabs->addTab(defaults, i18nc("@title:group", "Connection settings"));

    pnvAlignForms(m_details);

    connect(addButton, &QPushButton::clicked, this, &PnvSubscriptionsKcm::add);
    m_url->installEventFilter(this);
    m_filter->installEventFilter(this);
    // A connection may have been changed in another window.
    connect(qApp, &QGuiApplication::applicationStateChanged, this, [this](Qt::ApplicationState state) {
        if (state != Qt::ApplicationActive || current().isEmpty())
            return;
        showDiffering(QJsonDocument::fromJson(call(QStringLiteral("Servers"), {current()}).toString().toUtf8()).object());
        editedChanged();
    });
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
    connect(m_update, &QToolButton::clicked, this, [this] {
        call(QStringLiteral("Update"), {current()});
    });
    connect(paste, &QAction::triggered, this, [this] {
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
        const QString title = titleOf(m_selected);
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
    connect(m_switch, &QCheckBox::toggled, this, [this](bool on) {
        if (!m_filling)
            call(QStringLiteral("SetSwitch"), {current(), on});
    });
    connect(resetHwid, &QPushButton::clicked, this, [this] {
        call(QStringLiteral("ResetHwid"), {current()});
    });
    for (QCheckBox *box : {m_killSwitch, m_allowLan, m_lanDiscovery, m_privateDirect, m_proxiedUdp, m_runApps, m_ipv6})
        connect(box, &QCheckBox::toggled, this, &PnvSubscriptionsKcm::editedChanged);
    connect(m_routing, &QComboBox::currentIndexChanged, this, &PnvSubscriptionsKcm::editedChanged);
    connect(m_dns, &QLineEdit::textChanged, this, &PnvSubscriptionsKcm::editedChanged);
    connect(m_lists, &QListWidget::itemChanged, this, &PnvSubscriptionsKcm::editedChanged);
    connect(m_servers, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *row, int column) {
        if (m_filling || column != NameColumn || !(row->flags() & Qt::ItemIsUserCheckable))
            return;
        const QString identity = row->data(NameColumn, Qt::UserRole).toString();
        const bool on = row->checkState(NameColumn) == Qt::Checked;
        if (on == row->data(StateColumn, Qt::UserRole).toBool())
            m_ticks.remove(identity);
        else
            m_ticks.insert(identity, on);
        editedChanged();
    });
    connect(m_filter, &QLineEdit::textChanged, this, &PnvSubscriptionsKcm::filter);
    connect(m_list, &QListWidget::currentRowChanged, this, [this](int row) {
        const QString id = idAt(row);
        if (id == current() || !edited()) {
            showDetails();
            return;
        }
        // Once the list is done with the click: applying fills it again.
        QTimer::singleShot(0, this, [this, id] {
            const QString to = settled() ? id : current();
            const QSignalBlocker blocker(m_list);
            for (int i = 0; i < m_list->count(); i++)
                if (idAt(i) == to)
                    m_list->setCurrentRow(i);
            showDetails();
        });
    });
    QDBusConnection::sessionBus().connect(Service, QStringLiteral("/Subscriptions"), QStringLiteral("io.github.alldevic.PlasmaNmVpn.Subscriptions"),
                                          QStringLiteral("Changed"), this, SLOT(refresh()));
}

void PnvSubscriptionsKcm::load()
{
    forget();
    refresh();
}

void PnvSubscriptionsKcm::save()
{
    const QJsonObject d = shared();
    QString error;
    if (!m_ticks.isEmpty()) {
        QJsonArray chosen;
        for (int i = 0; i < m_servers->topLevelItemCount(); i++) {
            QTreeWidgetItem *row = m_servers->topLevelItem(i);
            if ((row->flags() & Qt::ItemIsUserCheckable) && row->checkState(NameColumn) == Qt::Checked)
                chosen.append(row->data(NameColumn, Qt::UserRole).toString());
        }
        call(QStringLiteral("SetChosen"), {current(), QString::fromUtf8(QJsonDocument(chosen).toJson(QJsonDocument::Compact))}, &error);
        if (error.isEmpty())
            m_ticks.clear();
    }
    if (error.isEmpty() && d != m_shared) {
        const QString answer =
            call(QStringLiteral("SetDefaults"), {current(), QString::fromUtf8(QJsonDocument(d).toJson(QJsonDocument::Compact))}, &error).toString();
        if (error.isEmpty())
            m_shared = d;
        editedChanged();
        showApplied(answer, error);
    }
    m_problem->setText(error);
    editedChanged();
    refresh();
}

QJsonObject PnvSubscriptionsKcm::shared() const
{
    QJsonArray lists;
    for (int i = 0; i < m_lists->count(); i++)
        if (m_lists->item(i)->checkState() == Qt::Checked)
            lists.append(m_lists->item(i)->data(Qt::UserRole).toString());
    return {{QStringLiteral("routing"), m_routing->currentData().toString()},
            {QStringLiteral("lists"), lists},
            {QStringLiteral("kill-switch"), m_killSwitch->isChecked()},
            {QStringLiteral("allow-lan"), m_allowLan->isChecked()},
            {QStringLiteral("lan-discovery"), m_lanDiscovery->isChecked()},
            {QStringLiteral("private-direct"), m_privateDirect->isChecked()},
            {QStringLiteral("proxied-udp"), m_proxiedUdp->isChecked()},
            {QStringLiteral("run-apps"), m_runApps->isChecked()},
            {QStringLiteral("ipv6"), m_ipv6->isChecked()},
            {QStringLiteral("dns"), m_dns->text().trimmed()}};
}

bool PnvSubscriptionsKcm::edited() const
{
    return !m_shown.isEmpty() && (!m_ticks.isEmpty() || shared() != m_shared);
}

void PnvSubscriptionsKcm::editedChanged()
{
    if (m_filling)
        return;
    const bool on = edited();
    if (on)
        m_applied->hide();
    // They compare with the saved settings, not with the form's.
    for (const Override &o : std::as_const(m_overrides))
        o.row->setVisible(!o.text->text().isEmpty() && shared() == m_shared);
    setNeedsSave(on);
}

bool PnvSubscriptionsKcm::settled()
{
    if (!edited())
        return true;
    const auto answer = KMessageBox::warningTwoActionsCancel(
        widget(), i18nc("@info", "The changes for “%1” are not applied yet.", titleOf(m_selected).toHtmlEscaped()),
        i18nc("@title:window", "Unsaved Changes"), KStandardGuiItem::apply(), KStandardGuiItem::discard());
    if (answer == KMessageBox::PrimaryAction)
        save();
    else if (answer == KMessageBox::SecondaryAction)
        forget();
    return answer != KMessageBox::Cancel && !edited();
}

void PnvSubscriptionsKcm::forget()
{
    m_ticks.clear();
    m_shown.clear();
    setNeedsSave(false);
}

void PnvSubscriptionsKcm::showApplied(const QString &answer, const QString &error)
{
    const QJsonObject o = QJsonDocument::fromJson(answer.toUtf8()).object();
    const QJsonArray refused = o.value(QStringLiteral("refused")).toArray();
    QStringList names;
    for (const QJsonValue &v : refused)
        names << v.toString();
    const int connections = o.value(QStringLiteral("connections")).toInt();
    m_applied->setMessageType(names.isEmpty() ? KMessageWidget::Positive : KMessageWidget::Error);
    m_applied->setText(names.isEmpty()
                           ? i18ncp("@info", "Applied to %1 connection.", "Applied to %1 connections.", connections)
                           : i18nc("@info %1 connections' names", "NetworkManager did not let these connections change: %1.",
                                   names.join(QStringLiteral(", ")).toHtmlEscaped()));
    m_applied->setVisible(error.isEmpty() && !answer.isEmpty());
}

QWidget *PnvSubscriptionsKcm::overrideRow(const QString &key, QWidget *parent)
{
    auto *text = plain(QStringLiteral("override-") + key, parent);
    auto *use = new QPushButton(i18nc("@action:button", "Use the Shared Setting"), parent);
    use->setObjectName(QStringLiteral("follow-") + key);
    connect(use, &QPushButton::clicked, this, [this, key] {
        QString error;
        const QString answer = call(QStringLiteral("UseShared"), {current(), key}, &error).toString();
        m_problem->setText(error);
        showApplied(answer, error);
        if (m_applied->messageType() == KMessageWidget::Positive)
            m_applied->hide(); // the row that goes says it
        // The button goes: the focus would move on and scroll the page.
        m_details->setFocus();
        refresh();
    });
    auto *row = new QWidget(parent);
    auto *layout = new QHBoxLayout(row);
    layout->setContentsMargins(0, 0, 0, 0);
    layout->addWidget(text, 1);
    layout->addWidget(use);
    row->hide();
    m_overrides.insert(key, {row, text});
    return row;
}

QString PnvSubscriptionsKcm::current() const
{
    return m_selected.value(QStringLiteral("id")).toString();
}

QString PnvSubscriptionsKcm::idAt(int row) const
{
    const QListWidgetItem *item = m_list->item(row);
    return item ? QJsonDocument::fromJson(item->data(Qt::UserRole).toByteArray()).object().value(QStringLiteral("id")).toString() : QString();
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

// The saved shared settings into the form; the user's lists to choose from.
void PnvSubscriptionsKcm::fill(const QJsonObject &d)
{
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
    if (m_lists->count() == 0)
        new QListWidgetItem(i18nc("@item", "No lists yet: make them with Edit Lists… in a connection's VPN settings."), m_lists);
    m_killSwitch->setChecked(d.value(QStringLiteral("kill-switch")).toBool());
    m_allowLan->setChecked(d.value(QStringLiteral("allow-lan")).toBool(true));
    m_lanDiscovery->setChecked(d.value(QStringLiteral("lan-discovery")).toBool());
    m_privateDirect->setChecked(d.value(QStringLiteral("private-direct")).toBool());
    m_proxiedUdp->setChecked(d.value(QStringLiteral("proxied-udp")).toBool());
    m_runApps->setChecked(d.value(QStringLiteral("run-apps")).toBool());
    m_ipv6->setChecked(d.value(QStringLiteral("ipv6")).toBool());
    m_dns->setText(d.value(QStringLiteral("dns")).toString());
    m_shared = shared();
}

void PnvSubscriptionsKcm::showDetails()
{
    QListWidgetItem *item = m_list->currentItem();
    m_selected = item ? QJsonDocument::fromJson(item->data(Qt::UserRole).toByteArray()).object() : QJsonObject();
    m_pages->setCurrentIndex(item ? 1 : 0);
    if (!item) {
        forget();
        return;
    }
    const QJsonObject &s = m_selected;
    if (m_shown != current()) {
        m_ticks.clear();
        m_applied->hide();
    }
    // An update in the background leaves the user's edits.
    const bool keep = m_shown == current() && shared() != m_shared;
    m_shown = current();
    m_filling = true;
    // One line of state (0.6.1): the list names the subscription already.
    QStringList state;
    const qint64 used = s.value(QStringLiteral("upload")).toInteger() + s.value(QStringLiteral("download")).toInteger();
    const qint64 total = s.value(QStringLiteral("total")).toInteger();
    if (total > 0)
        state << i18nc("@info traffic", "%1 of %2 used", size(used), size(total));
    else if (used > 0)
        state << i18nc("@info traffic", "%1 used", size(used));
    if (const qint64 expire = s.value(QStringLiteral("expire")).toInteger(); expire > 0)
        state << i18nc("@info expiry", "until %1", QLocale().toString(QDateTime::fromSecsSinceEpoch(expire).date(), QLocale::ShortFormat));
    const qint64 last = s.value(QStringLiteral("last-fetch")).toInteger();
    state << (last > 0 ? i18nc("@info", "updated %1", QLocale().toString(QDateTime::fromSecsSinceEpoch(last), QLocale::ShortFormat))
                       : i18nc("@info", "not updated yet"));
    QString line = state.join(QStringLiteral(" · "));
    line[0] = line[0].toUpper();
    m_status->setText(line);
    const QString lastError = s.value(QStringLiteral("last-error")).toString();
    m_result->setText(lastError.toHtmlEscaped());
    m_result->setVisible(!lastError.isEmpty());
    // Provider text, never rich text (9.20).
    const QString announce = s.value(QStringLiteral("announce")).toString();
    m_announce->setText(announce.toHtmlEscaped());
    m_announce->setVisible(!announce.isEmpty());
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
                               ? i18nc("@info", "The provider's routing rules are not used: choose the mode under “Connection settings”.")
                               : QString());
    m_routingNote->setVisible(!m_routingNote->text().isEmpty());
    m_hwid->setChecked(s.value(QStringLiteral("hwid")).toBool());
    const QJsonObject choice = s.value(QStringLiteral("auto")).toObject();
    m_auto->setChecked(choice.value(QStringLiteral("on")).toBool());
    m_switch->setChecked(s.value(QStringLiteral("switch")).toBool());
    m_autoNote->setText(choice.value(QStringLiteral("paused")).toBool()
                            ? i18nc("@info", "The automatic choice waits for a connection of yours: it measures only "
                                             "through one.")
                            : QString());
    m_autoNote->setVisible(!m_autoNote->text().isEmpty());
    pnvSetHelp(m_autoHelp, i18nc("@info", "One connection, “%1 (auto)”, follows the best of your checked servers of "
                                          "its protocol: every three hours they are measured through a connection of "
                                          "yours, never directly, and its server is rewritten only while it is not "
                                          "in use. Your other connections are never changed.",
                                 titleOf(s)));

    if (!keep)
        fill(s.value(QStringLiteral("defaults")).toObject());

    // The servers: chosen, new, and the skipped ones with why.
    const QJsonObject servers = QJsonDocument::fromJson(call(QStringLiteral("Servers"), {current()}).toString().toUtf8()).object();
    m_servers->clear();
    const QJsonArray usable = servers.value(QStringLiteral("servers")).toArray(), skipped = servers.value(QStringLiteral("skipped")).toArray();
    const auto insecure = [](const QJsonValue &v) {
        return v[QStringLiteral("data")][QStringLiteral("tls-insecure")].toString() == QLatin1String("yes");
    };
    // The provider's own choice, imported with a warning and never turned on by an update (10.4, 9.19): said once when
    // it is every server's, by the server where only some have it.
    const bool allInsecure = !usable.isEmpty() && std::all_of(usable.begin(), usable.end(), insecure);
    const QString insecureWarning = i18nc("@info", "The server's certificate is not checked, as the provider set it: anyone "
                                                   "on the path can pose as the server.");
    m_insecure->setText(allInsecure ? i18nc("@info", "The provider turned the certificate check off for all its servers: "
                                                     "anyone on the path can pose as them.")
                                    : QString());
    m_insecure->setVisible(allInsecure);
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
        if (insecure(v) && !allInsecure) {
            row->setIcon(NameColumn, QIcon::fromTheme(QStringLiteral("dialog-warning")));
            row->setToolTip(NameColumn, insecureWarning);
            row->setText(StateColumn, row->text(StateColumn).isEmpty()
                                          ? i18nc("@item server state", "Certificate not checked")
                                          : i18nc("@item server state, then a warning", "%1, certificate not checked",
                                                  row->text(StateColumn)));
        }
        row->setToolTip(StateColumn, row->text(StateColumn));
        const QString identity = o.value(QStringLiteral("identity")).toString();
        const bool chosen = o.value(QStringLiteral("chosen")).toBool();
        row->setData(StateColumn, Qt::UserRole, chosen);
        if (m_ticks.value(identity, !chosen) == chosen)
            m_ticks.remove(identity);
        row->setCheckState(NameColumn, m_ticks.value(identity, chosen) ? Qt::Checked : Qt::Unchecked);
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
        row->setToolTip(StateColumn, row->text(StateColumn));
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
    showDiffering(servers);
    filter();
    m_filling = false;
    editedChanged();
}

void PnvSubscriptionsKcm::showDiffering(const QJsonObject &servers)
{
    for (const Override &o : std::as_const(m_overrides))
        o.text->clear();
    for (const QJsonValue &v : servers.value(QStringLiteral("overrides")).toArray()) {
        QStringList names;
        for (const QJsonValue &n : v[QStringLiteral("connections")].toArray())
            names << n.toString();
        const int more = names.size() - 3;
        const QString shown = names.mid(0, more > 1 ? 3 : 4).join(QStringLiteral(", "));
        if (QLabel *text = m_overrides.value(v[QStringLiteral("key")].toString()).text)
            text->setText(more > 1 ? i18nc("@info %1 connections' names, %2 a number", "Set differently in: %1 and %2 more", shown, more)
                                   : i18nc("@info %1 connections' names", "Set differently in: %1", shown));
    }
    QStringList outdated;
    for (const QJsonValue &v : servers.value(QStringLiteral("outdated")).toArray())
        outdated << v.toString();
    m_outdated->setText(i18nc("@info %1 a connection's name", "“%1” is connected with the previous settings. Reconnect it to use the new ones: for a few seconds your traffic then goes past the VPN.",
                              outdated.join(QStringLiteral("”, “")).toHtmlEscaped()));
    m_outdated->setVisible(!outdated.isEmpty());
}

bool PnvSubscriptionsKcm::eventFilter(QObject *watched, QEvent *event)
{
    const int key = event->type() == QEvent::KeyPress ? static_cast<QKeyEvent *>(event)->key() : 0;
    if ((watched == m_url || watched == m_filter) && (key == Qt::Key_Return || key == Qt::Key_Enter)) {
        // Kept from kcmshell's OK.
        if (watched == m_url)
            add();
        return true;
    }
    return KCModule::eventFilter(watched, event);
}

void PnvSubscriptionsKcm::add()
{
    if (!settled())
        return;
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
    for (KMessageWidget *m : widget()->findChildren<KMessageWidget *>())
        if (!m->objectName().isEmpty() && !m->isHidden())
            out.insert(m->objectName(), QTextDocumentFragment::fromHtml(m->text()).toPlainText());
    if (!m_selected.isEmpty())
        out.insert(QStringLiteral("selected"), titleOf(m_selected));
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
    out.insert(QStringLiteral("unsaved"), needsSave());
    out.insert(QStringLiteral("shared"), shared());
    return QString::fromUtf8(QJsonDocument(out).toJson(QJsonDocument::Compact));
}
