// SPDX-License-Identifier: MIT
#include "checkpage.h"

#include <KLocalizedString>
#include <NetworkManagerQt/ActiveConnection>
#include <NetworkManagerQt/ConnectionSettings>
#include <NetworkManagerQt/Ipv4Setting>
#include <NetworkManagerQt/Manager>
#include <NetworkManagerQt/VpnSetting>
#include <QApplication>
#include <QClipboard>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QHostInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QKeyEvent>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QProcess>
#include <QPushButton>
#include <QSysInfo>
#include <QTimer>
#include <QToolButton>
#include <QUdpSocket>
#include <QVBoxLayout>

#include <net/if.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include "formstyle.h"
#include "killswitchbanner.h"
#include "messages.h"
#include "pnv-banners.h"
#include "protocolname.h"
#include "way.h"

static const QString ListsStore = QStringLiteral("/var/cache/plasma-nm-vpn/lists");
static const QString Matcher = QStringLiteral("/usr/lib/plasma-nm-vpn/bin/sing-box");

static QString tunOf(const QString &uuid)
{
    return QStringLiteral("pnv-") + uuid.left(8);
}

static NetworkManager::VpnSetting::Ptr vpnOf(const NetworkManager::ActiveConnection::Ptr &ac)
{
    const auto vpn = !ac->connection() ? nullptr
                                       : ac->connection()->settings()->setting(NetworkManager::Setting::Vpn).staticCast<NetworkManager::VpnSetting>();
    return vpn && vpn->serviceType().startsWith(QLatin1String("org.freedesktop.NetworkManager.pnv.")) ? vpn : nullptr;
}

static QList<NetworkManager::VpnConnection::Ptr> connections()
{
    QList<NetworkManager::VpnConnection::Ptr> out;
    for (const NetworkManager::ActiveConnection::Ptr &ac : NetworkManager::activeConnections())
        if (ac->vpn() && ac->state() == NetworkManager::ActiveConnection::Activated && vpnOf(ac))
            out << ac.objectCast<NetworkManager::VpnConnection>();
    return out;
}

// The default route is its own, not some subnets only.
static bool leads(const NetworkManager::ActiveConnection::Ptr &ac)
{
    const auto ip4 = ac->connection()->settings()->setting(NetworkManager::Setting::Ipv4).staticCast<NetworkManager::Ipv4Setting>();
    return !ip4 || !ip4->neverDefault();
}

static bool carriesIpv6(const NetworkManager::ActiveConnection::Ptr &ac)
{
    for (const NetworkManager::IpAddress &a : ac->ipV6Config().addresses())
        if (!a.ip().isLinkLocal())
            return true;
    return false;
}

// Its rules are off for now, so everything goes through it.
static bool rulesOff(const NetworkManager::VpnConnection::Ptr &vpn)
{
    const QStringList lines = vpn->banner().split(QLatin1Char('\n'));
    return lines.contains(QLatin1String(PNV_BANNER_ROUTING_FULL)) || lines.contains(QLatin1String(PNV_BANNER_RESOLVER_DOWN))
        || lines.contains(QLatin1String(PNV_BANNER_SET_FULL));
}

static QString modeName(const QString &routing)
{
    return routing == QLatin1String("except-ru") ? i18nc("@item:inlistbox routing mode", "All except Russian sites")
        : routing == QLatin1String("blocked")    ? i18nc("@item:inlistbox routing mode", "Only blocked sites")
                                                 : i18nc("@item:inlistbox routing mode", "All traffic through the VPN");
}

static QStringList arguments(const QString &file, const QString &value)
{
    return {QStringLiteral("rule-set"), QStringLiteral("match"), QStringLiteral("-f"), QStringLiteral("binary"), ListsStore + QLatin1Char('/') + file, value};
}

static QString reason(const PnvWay &way)
{
    switch (way.rule) {
    case PnvWay::All:
        return i18nc("@info why an address goes this way", "all traffic goes there.");
    case PnvWay::PublicDns:
        return i18nc("@info why an address goes this way", "public DNS servers always go through the VPN.");
    case PnvWay::NoIpv6:
        return i18nc("@info why an address goes this way", "the VPN carries no IPv6, and past it IPv6 is blocked.");
    case PnvWay::Yours:
        return i18nc("@info why an address goes this way, %1 an entry", "“%1” is in your lists.", way.entry);
    case PnvWay::RussianName:
        return i18nc("@info why an address goes this way", "names in .ru, .su and .рф go directly in this mode.");
    case PnvWay::Russian:
        return i18nc("@info why an address goes this way", "it is in the list of Russian addresses.");
    case PnvWay::NotRussian:
        return i18nc("@info why an address goes this way", "it is not in the list of Russian addresses.");
    case PnvWay::Blocked:
        return i18nc("@info why an address goes this way", "it is in the list of blocked sites.");
    case PnvWay::NotBlocked:
        return i18nc("@info why an address goes this way", "it is not in the list of blocked sites.");
    }
    return {};
}

PnvCheckPage::PnvCheckPage(QWidget *parent)
    : QWidget(parent)
{
    QBoxLayout *column = pnvColumn(this);
    column->setContentsMargins(style()->pixelMetric(QStyle::PM_LayoutLeftMargin), style()->pixelMetric(QStyle::PM_LayoutTopMargin),
                               style()->pixelMetric(QStyle::PM_LayoutRightMargin), style()->pixelMetric(QStyle::PM_LayoutBottomMargin));
    m_block = new PnvKillSwitchBanner(this);
    column->addWidget(m_block);
    auto *check = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), i18nc("@action:button", "Check the Connection"), this);
    check->setObjectName(QStringLiteral("check"));
    m_copy = new QPushButton(QIcon::fromTheme(QStringLiteral("edit-copy")), i18nc("@action:button", "Copy Report"), this);
    m_copy->setObjectName(QStringLiteral("copyReport"));
    m_copy->setEnabled(false);
    column->addWidget(pnvRow({check, m_copy,
                              pnvHelpButton(QStringLiteral("reportHelp"),
                                            i18nc("@info", "The report is for an issue: versions, the settings that are on and the results, in English. It has no "
                                                           "names of connections, servers, sites or applications, no addresses and no passwords."),
                                            this)},
                             this));
    m_lines = new QListWidget(this);
    m_lines->setObjectName(QStringLiteral("checks"));
    m_lines->setAccessibleName(i18nc("@info accessible name", "Results of the check"));
    m_lines->setWordWrap(true);
    m_lines->setSelectionMode(QAbstractItemView::NoSelection);
    column->addWidget(m_lines, 1);

    column->addWidget(pnvHeading(i18nc("@title:group", "Which way an address goes"), this));
    m_typed = new QLineEdit(this);
    m_typed->setObjectName(QStringLiteral("address"));
    m_typed->setPlaceholderText(i18nc("@info:placeholder", "A site, a link or an IP address"));
    m_typed->setAccessibleName(i18nc("@info accessible name", "Site or address to look up"));
    m_typed->installEventFilter(this);
    auto *show = new QPushButton(i18nc("@action:button", "Show"), this);
    show->setObjectName(QStringLiteral("which"));
    auto *row = new QHBoxLayout;
    row->addWidget(m_typed, 1);
    row->addWidget(show);
    row->addWidget(pnvHelpButton(QStringLiteral("whichHelp"),
                                 i18nc("@info", "By the rules of the connection that is up. The applications in your lists and the programs nmvpn starts go their "
                                                "own way, whatever the address. The site itself is not contacted; its name is looked up."),
                                 this));
    column->addLayout(row);
    m_way = pnvPlainLabel(QStringLiteral("way"), this);
    column->addWidget(m_way);

    column->addWidget(pnvHeading(i18nc("@title:group", "The address others see"), this));
    auto *ask = new QPushButton(i18nc("@action:button", "Ask Cloudflare"), this);
    ask->setObjectName(QStringLiteral("external"));
    auto *note = pnvPlainLabel(QStringLiteral("externalNote"), this);
    note->setText(i18nc("@info", "Asks Cloudflare (1.1.1.1) through the VPN, and only when you press it. Cloudflare then sees your VPN server's address."));
    column->addWidget(pnvRow({ask}, this));
    column->addWidget(note);
    m_external = pnvPlainLabel(QStringLiteral("externalAddress"), this);
    column->addWidget(m_external);

    connect(check, &QPushButton::clicked, this, &PnvCheckPage::run);
    connect(m_copy, &QPushButton::clicked, this, [this] {
        QApplication::clipboard()->setText(report());
    });
    connect(show, &QPushButton::clicked, this, &PnvCheckPage::which);
    connect(ask, &QPushButton::clicked, this, &PnvCheckPage::external);
}

bool PnvCheckPage::eventFilter(QObject *watched, QEvent *event)
{
    const int key = event->type() == QEvent::KeyPress ? static_cast<QKeyEvent *>(event)->key() : 0;
    if (watched == m_typed && (key == Qt::Key_Return || key == Qt::Key_Enter)) {
        which();
        return true; // kept from kcmshell's OK
    }
    return QWidget::eventFilter(watched, event);
}

int PnvCheckPage::add(Result result, const QString &text, const QString &report)
{
    new QListWidgetItem(m_lines);
    m_report << QString();
    set(m_lines->count() - 1, result, text, report);
    return m_lines->count() - 1;
}

void PnvCheckPage::set(int line, Result result, const QString &text, const QString &report)
{
    QListWidgetItem *item = m_lines->item(line);
    item->setText(text);
    item->setIcon(QIcon::fromTheme(result == Good ? QStringLiteral("emblem-ok-symbolic") : result == Bad ? QStringLiteral("dialog-warning")
                                                                                                           : QStringLiteral("dialog-information")));
    item->setData(Qt::UserRole, int(result));
    m_report[line] = report;
}

void PnvCheckPage::run()
{
    m_round++;
    m_lines->clear();
    m_report.clear();
    m_copy->setEnabled(true);
    m_block->reload();
    for (const PnvGuardEntry &e : m_block->entries())
        add(Bad, i18nc("@info", "The kill switch of a connection that is down blocks the traffic."),
            QStringLiteral("block: %1%2").arg(e.reason, e.forced ? QStringLiteral(", applications too") : QString()));
    const QList<NetworkManager::VpnConnection::Ptr> up = connections();
    if (up.isEmpty())
        add(Note, i18nc("@info", "No VPN connection of plasma-nm-vpn is up: connect one to check it."), QStringLiteral("no connection is up"));
    for (const NetworkManager::VpnConnection::Ptr &vpn : up)
        connection(vpn);
    names();
}

void PnvCheckPage::connection(const NetworkManager::VpnConnection::Ptr &vpn)
{
    const NMStringMap data = vpnOf(vpn)->data();
    const QString protocol = pnvProtocolName(vpnOf(vpn)->serviceType()), routing = data.value(QStringLiteral("routing"));
    const bool leading = leads(vpn);
    // Switches and choices only: nothing here names a server, a site or an application.
    QStringList settings;
    for (const char *key : {"routing", "kill-switch", "allow-lan", "lan-discovery", "private-direct", "proxied-udp", "run-apps", "ipv6", "schema"})
        if (const QString value = data.value(QLatin1String(key)); !value.isEmpty())
            settings << QLatin1String(key) + QLatin1Char('=') + value;
    add(Good,
        leading ? i18nc("@info %1 a connection's name, %2 its protocol, %3 its mode", "“%1” is up: %2, %3.", vpn->id(), protocol, modeName(routing))
                : i18nc("@info %1 a connection's name, %2 its protocol", "“%1” is up: %2, for its own subnets only.", vpn->id(), protocol),
        QStringLiteral("connection: %1%2; %3").arg(protocol, leading ? QString() : QStringLiteral(", never-default"), settings.join(QLatin1Char(' '))));

    const QString server = data.value(QStringLiteral("dns")).section(QLatin1Char(','), 0, 0).trimmed(); // as the daemon's own check
    tunnel(vpn, server.isEmpty() ? QStringLiteral("1.1.1.1") : server);
    for (const QString &line : vpn->banner().split(QLatin1Char('\n'), Qt::SkipEmptyParts)) {
        // Applications' names, and what a newer daemon may write, stay out of the report.
        static const QStringList fixed{QStringLiteral(PNV_BANNER_IPV6_OFF), QStringLiteral(PNV_BANNER_ROUTING_FULL), QStringLiteral(PNV_BANNER_RESOLVER_DOWN),
                                       QStringLiteral(PNV_BANNER_NO_QUERIES), QStringLiteral(PNV_BANNER_APPS_SHARED), QStringLiteral(PNV_BANNER_APPS_CAP),
                                       QStringLiteral(PNV_BANNER_FORCED_UNSURE), QStringLiteral(PNV_BANNER_SET_FULL)};
        const bool status = line.startsWith(QLatin1String(PNV_BANNER_STATUS));
        QString report = fixed.contains(line) ? line : QStringLiteral("another state");
        for (const char *named : {PNV_BANNER_STATUS, PNV_BANNER_UNFOLLOWED, PNV_BANNER_NEWLY_DIRECT})
            if (line.startsWith(QLatin1String(named)))
                report = QLatin1String(named).trimmed();
        add(status ? Note : Bad, pnvBannerText(line), QStringLiteral("state: ") + report);
    }
    if (const QString list = pnvListOf(data); leading && !list.isEmpty() && !rulesOff(vpn)) {
        QFile manifest(ListsStore + QStringLiteral("/manifest.json"));
        const QJsonObject lists = manifest.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(manifest.readAll()).object().value(QStringLiteral("lists")).toObject()
                                                                     : QJsonObject();
        const qint64 published = lists.value(list).toObject().value(QStringLiteral("published")).toInteger();
        if (published > 0)
            add(Good,
                i18nc("@info %1 a date", "The list for this mode is of %1.",
                      QLocale().toString(QDateTime::fromSecsSinceEpoch(published).date(), QLocale::ShortFormat)),
                QStringLiteral("list: %1 of %2").arg(list, QDateTime::fromSecsSinceEpoch(published).date().toString(Qt::ISODate)));
    }
    if (leading) {
        const bool ipv6 = carriesIpv6(vpn);
        add(ipv6 ? Good : Note,
            ipv6 ? i18nc("@info", "IPv6 goes through the VPN.") : i18nc("@info", "The VPN carries no IPv6, so IPv6 is blocked and does not go past it."),
            ipv6 ? QStringLiteral("ipv6: through the VPN") : QStringLiteral("ipv6: not carried"));
        const bool kill = data.value(QStringLiteral("kill-switch")) == QLatin1String("yes");
        add(kill ? Good : Note,
            kill ? i18nc("@info", "The kill switch is on: if the VPN fails, nothing goes past it.")
                 : i18nc("@info", "The kill switch is off: if the VPN fails, traffic goes past it."),
            {});
    }
}

/* The daemon's own liveness probe (common/daemon/liveness.c), as the user: "." SOA asked through the TUN, any answer with our
 * ID counts. */
void PnvCheckPage::tunnel(const NetworkManager::VpnConnection::Ptr &vpn, const QString &server)
{
    const int line = add(Note, i18nc("@info", "Asking through the tunnel…"), QStringLiteral("tunnel: no result"));
    const QByteArray tun = tunOf(vpn->uuid()).toLatin1();
    const sockaddr_in any{.sin_family = AF_INET, .sin_port = 0, .sin_addr = {}, .sin_zero = {}};
    const int fd = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    auto *socket = new QUdpSocket(this);
    if (fd < 0 || ::setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, tun.constData(), socklen_t(tun.size())) != 0
        || ::bind(fd, reinterpret_cast<const sockaddr *>(&any), sizeof any) != 0 || !socket->setSocketDescriptor(fd, QAbstractSocket::BoundState)) {
        if (fd >= 0)
            ::close(fd);
        delete socket;
        set(line, Bad, i18nc("@info", "The tunnel's interface cannot be used."), QStringLiteral("tunnel: no interface"));
        return;
    }
    const QByteArray query = QByteArray::fromHex("5076010000010000000000000000060001");
    QElapsedTimer clock;
    clock.start();
    const int round = m_round;
    auto *resend = new QTimer(socket);
    const auto finish = [this, socket, line, round](Result result, const QString &text, const QString &report) {
        socket->disconnect(this);
        socket->deleteLater();
        if (round == m_round)
            set(line, result, text, report);
    };
    connect(resend, &QTimer::timeout, this, [socket, query, server] {
        socket->writeDatagram(query, QHostAddress(server), 53);
    });
    connect(socket, &QUdpSocket::readyRead, this, [socket, clock, finish, query] {
        QByteArray answer(512, 0);
        const qint64 size = socket->readDatagram(answer.data(), answer.size());
        if (size < 12 || !answer.startsWith(query.left(2)))
            return;
        const qint64 ms = clock.elapsed();
        finish(Good, i18nc("@info", "The server answers through the tunnel: %1 ms.", ms), QStringLiteral("tunnel: %1 ms").arg(ms));
    });
    QTimer::singleShot(6000, socket, [finish] {
        finish(Bad, i18nc("@info", "Nothing answers through the tunnel. The server may be down or blocked here: try another one."),
               QStringLiteral("tunnel: no answer in 6 s"));
    });
    socket->writeDatagram(query, QHostAddress(server), 53);
    resend->start(1500);
}

void PnvCheckPage::names()
{
    const int line = add(Note, i18nc("@info", "Looking a name up…"), QStringLiteral("names: no result")), round = m_round;
    QElapsedTimer clock;
    clock.start();
    QHostInfo::lookupHost(QStringLiteral("example.com"), this, [this, line, round, clock](const QHostInfo &info) {
        if (round != m_round)
            return;
        const bool found = !info.addresses().isEmpty();
        set(line, found ? Good : Bad,
            found ? i18nc("@info", "Names are found (DNS): %1 ms.", clock.elapsed()) : i18nc("@info", "Names are not found (DNS): %1", info.errorString()),
            found ? QStringLiteral("names: %1 ms").arg(clock.elapsed()) : QStringLiteral("names: not found"));
    });
}

void PnvCheckPage::route(const QHostAddress &address, const std::function<void(const QString &)> &done)
{
    auto *ip = new QProcess(this);
    connect(ip, &QProcess::finished, this, [ip, done] {
        ip->deleteLater();
        done(QJsonDocument::fromJson(ip->readAllStandardOutput()).array().at(0).toObject().value(QStringLiteral("dev")).toString());
    });
    connect(ip, &QProcess::errorOccurred, this, [ip, done](QProcess::ProcessError e) {
        if (e != QProcess::FailedToStart)
            return;
        ip->deleteLater();
        done({});
    });
    ip->start(QStringLiteral("/usr/sbin/ip"), {QStringLiteral("-j"), QStringLiteral("route"), QStringLiteral("get"), address.toString(), QStringLiteral("uid"),
                                               QString::number(getuid())});
}

void PnvCheckPage::which()
{
    const QString host = pnvHostOf(m_typed->text());
    if (host.isEmpty()) {
        m_way->setText(i18nc("@info", "This is not a site or an address."));
        return;
    }
    m_way->setText(i18nc("@info", "Looking…"));
    if (const QHostAddress address(host); !address.isNull()) {
        route(address, [this, address](const QString &interface) {
            answer({}, address, interface);
        });
        return;
    }
    QHostInfo::lookupHost(host, this, [this, host](const QHostInfo &info) {
        QHostAddress address;
        for (const QHostAddress &a : info.addresses())
            if (address.isNull() || (address.protocol() == QAbstractSocket::IPv6Protocol && a.protocol() == QAbstractSocket::IPv4Protocol))
                address = a;
        if (address.isNull()) {
            m_way->setText(i18nc("@info %1 a site's name", "%1 is not found (DNS).", host));
            return;
        }
        route(address, [this, host, address](const QString &interface) {
            answer(host, address, interface);
        });
    });
}

void PnvCheckPage::answer(const QString &name, const QHostAddress &address, const QString &interface)
{
    const QString what = name.isEmpty() ? address.toString() : i18nc("@info a site's name, its address", "%1 (%2)", name, address.toString());
    const QList<NetworkManager::VpnConnection::Ptr> up = connections();
    const bool ipv6 = address.protocol() == QAbstractSocket::IPv6Protocol;
    NetworkManager::VpnConnection::Ptr vpn, leading;
    for (const NetworkManager::VpnConnection::Ptr &c : up) {
        if (tunOf(c->uuid()) == interface)
            vpn = c;
        if (leads(c))
            leading = c;
    }
    // Without IPv6 in the VPN the kernel's route is still the network's, and the daemon's guard drops it there.
    if (!vpn && leading && ipv6 && !carriesIpv6(leading) && !address.isLinkLocal() && !address.isUniqueLocalUnicast())
        vpn = leading;
    if (!vpn) {
        m_block->reload();
        m_way->setText(interface.isEmpty() ? i18nc("@info %1 an address", "%1 cannot be reached: there is no route to it.", what)
                       : up.isEmpty() && !m_block->entries().isEmpty()
                           ? i18nc("@info %1 an address", "%1 goes nowhere: the kill switch of a connection that is down blocks it.", what)
                       : up.isEmpty() ? i18nc("@info %1 an address", "%1 goes directly: no VPN connection of plasma-nm-vpn is up.", what)
                                      : i18nc("@info %1 an address, %2 a network interface",
                                              "%1 goes past the VPN, through %2: this computer has a route of its own there, to a local or private network or to the VPN "
                                              "server itself.",
                                              what, interface));
        return;
    }
    if (!leads(vpn)) {
        m_way->setText(i18nc("@info %1 an address, %2 a connection's name", "%1 goes through the VPN “%2”: it is in the connection's own subnets.", what, vpn->id()));
        return;
    }
    NMStringMap data = vpnOf(vpn)->data();
    if (rulesOff(vpn))
        data.remove(QStringLiteral("routing"));
    const bool amneziaWg = vpnOf(vpn)->serviceType().endsWith(QLatin1String(".amneziawg"));
    const QString seen = amneziaWg && vpn->banner().split(QLatin1Char('\n')).contains(QLatin1String(PNV_BANNER_NO_QUERIES)) ? QString() : name;
    const QString list = pnvListOf(data);
    QList<Match> matches;
    if (!list.isEmpty()) {
        matches = {{list, address.toString(), &PnvListed::address}};
        if (!seen.isEmpty())
            matches.append({amneziaWg ? QStringLiteral("blocked") : list, seen, amneziaWg ? &PnvListed::blockedName : &PnvListed::name});
    }
    match(matches, {}, [this, what, id = vpn->id(), data, amneziaWg, seen, address, carries = carriesIpv6(vpn)](const PnvListed &listed) {
        const PnvWay way = pnvWay(data, amneziaWg, seen, address, carries, listed);
        const QString why = reason(way);
        m_way->setText(way.direction == PnvWay::Refused ? i18nc("@info %1 an address, %2 why", "%1 goes nowhere: %2", what, why)
                       : way.direction == PnvWay::Past
                           ? i18nc("@info %1 an address, %2 a connection's name, %3 why", "%1 goes past the VPN “%2”, directly: %3", what, id, why)
                           : i18nc("@info %1 an address, %2 a connection's name, %3 why", "%1 goes through the VPN “%2”: %3", what, id, why));
    });
}

// sing-box reads the very files the daemons route by; it says nothing where none matches.
void PnvCheckPage::match(QList<Match> left, PnvListed listed, const std::function<void(const PnvListed &)> &done)
{
    if (left.isEmpty()) {
        done(listed);
        return;
    }
    const Match m = left.takeFirst();
    QStringList files = QDir(ListsStore).entryList({m.list + QStringLiteral(".*.srs")});
    auto *process = new QProcess(this);
    process->setProcessChannelMode(QProcess::MergedChannels);
    const auto next = [this, process, m, left, done](PnvListed so) {
        process->deleteLater();
        match(left, so, done);
    };
    connect(process, &QProcess::finished, this, [process, m, files, listed, next]() mutable {
        if (process->readAll().contains("match rules")) {
            listed.*m.what = true;
            next(listed);
        } else if (!files.isEmpty()) {
            process->start(Matcher, arguments(files.takeFirst(), m.value));
        } else {
            next(listed);
        }
    });
    connect(process, &QProcess::errorOccurred, this, [listed, next](QProcess::ProcessError e) {
        if (e == QProcess::FailedToStart)
            next(listed);
    });
    if (files.isEmpty())
        next(listed);
    else
        process->start(Matcher, arguments(files.takeFirst(), m.value));
}

void PnvCheckPage::external()
{
    const QHostAddress address(QStringLiteral("1.1.1.1"));
    m_external->setText(i18nc("@info", "Asking…"));
    route(address, [this](const QString &interface) {
        bool through = false;
        for (const NetworkManager::VpnConnection::Ptr &c : connections())
            through = through || tunOf(c->uuid()) == interface;
        if (!through) {
            m_external->setText(i18nc("@info", "Not asked: no VPN connection of plasma-nm-vpn leads there, so your own address would be shown to Cloudflare."));
            return;
        }
        auto *manager = new QNetworkAccessManager(this);
        QNetworkRequest request(QUrl(QStringLiteral("https://1.1.1.1/cdn-cgi/trace")));
        request.setTransferTimeout(10000);
        QNetworkReply *reply = manager->get(request);
        connect(reply, &QNetworkReply::finished, this, [this, manager, reply] {
            manager->deleteLater();
            const auto [ip, country] = pnvTraceOf(reply->readAll().left(4096));
            const QLocale::Territory territory = QLocale::codeToTerritory(country);
            m_external->setText(ip.isEmpty() ? i18nc("@info", "No answer: %1", reply->errorString())
                                : territory == QLocale::AnyTerritory
                                    ? ip
                                    : i18nc("@info an address, its country, the country's code", "%1, %2 (%3)", ip, QLocale::territoryToString(territory), country));
        });
    });
}

QString PnvCheckPage::report() const
{
    QStringList out{QStringLiteral("plasma-nm-vpn %1; NetworkManager %2; %3; kernel %4")
                        .arg(QStringLiteral(PNV_VERSION), NetworkManager::version(), QSysInfo::prettyProductName(), QSysInfo::kernelVersion())};
    for (const QString &line : m_report)
        if (!line.isEmpty())
            out << line;
    return out.join(QLatin1Char('\n')) + QLatin1Char('\n');
}

QJsonObject PnvCheckPage::state() const
{
    QJsonArray lines;
    for (int i = 0; i < m_lines->count(); i++)
        lines.append(QJsonArray{m_lines->item(i)->data(Qt::UserRole).toInt(), m_lines->item(i)->text()});
    return {{QStringLiteral("lines"), lines}, {QStringLiteral("report"), report()}, {QStringLiteral("way"), m_way->text()},
            {QStringLiteral("external"), m_external->text()}};
}
