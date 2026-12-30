// SPDX-License-Identifier: MIT
#include "networkspage.h"

#include <KLocalizedString>
#include <QComboBox>
#include <QFormLayout>
#include <QHeaderView>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

#include "formstyle.h"
#include "updaterclient.h"

enum NetworkColumn { NameColumn, TypeColumn, StateColumn };

static QString typeName(const QString &type)
{
    if (type == QLatin1String("802-3-ethernet"))
        return i18nc("@item kind of network", "Wired");
    if (type == QLatin1String("802-11-wireless"))
        return i18nc("@item kind of network", "Wi-Fi");
    return i18nc("@item kind of network", "Mobile");
}

PnvNetworksPage::PnvNetworksPage(QWidget *parent)
    : QWidget(parent)
{
    QBoxLayout *column = pnvColumn(this);
    column->setContentsMargins(style()->pixelMetric(QStyle::PM_LayoutLeftMargin), style()->pixelMetric(QStyle::PM_LayoutTopMargin),
                               style()->pixelMetric(QStyle::PM_LayoutRightMargin), style()->pixelMetric(QStyle::PM_LayoutBottomMargin));
    m_start = new QComboBox(this);
    m_start->setObjectName(QStringLiteral("start"));
    m_start->setSizeAdjustPolicy(QComboBox::AdjustToContents);
    auto *label = new QLabel(i18nc("@label:listbox", "Connects by itself:"), this);
    label->setBuddy(m_start);
    auto *form = new QFormLayout;
    form->addRow(label,
                 pnvRow({m_start, pnvHelpButton(QStringLiteral("startHelp"),
                                                i18nc("@info", "This VPN connects with every network ticked below, before you log in too: NetworkManager "
                                                               "starts it as part of the network. If it fails to start, the network goes down with it; choose "
                                                               "“Do not connect” to get it back. The choice takes effect the next time the computer connects "
                                                               "to a network."),
                                                this)},
                        this));
    m_login = pnvPlainLabel(QStringLiteral("startLogin"), this);
    m_login->setText(i18nc("@info", "Its password is kept in your wallet or asked for, so it connects once you have logged in. To have it before that, "
                                    "store the password for all users in the connection's settings."));
    m_refused = pnvPlainLabel(QStringLiteral("startRefused"), this);
    form->addRow(QString(), m_login);
    form->addRow(QString(), m_refused);
    column->addLayout(form);

    column->addWidget(pnvHeading(i18nc("@title:group", "Networks with the VPN"), this));
    auto *note = pnvPlainLabel(QStringLiteral("networksNote"), this);
    note->setText(i18nc("@info", "In a network that is not ticked no VPN connects by itself, and one that had is disconnected when you come there. A VPN you "
                                 "connect yourself stays. New networks are ticked."));
    column->addWidget(note);
    m_networks = new QTreeWidget(this);
    m_networks->setObjectName(QStringLiteral("networks"));
    m_networks->setAccessibleName(i18nc("@info accessible name", "Networks with the VPN"));
    m_networks->setHeaderLabels({i18nc("@title:column", "Network"), i18nc("@title:column", "Kind"), i18nc("@title:column", "State")});
    m_networks->setRootIsDecorated(false);
    m_networks->header()->setStretchLastSection(true);
    for (int c : {NameColumn, TypeColumn})
        m_networks->header()->setSectionResizeMode(c, QHeaderView::ResizeToContents);
    column->addWidget(m_networks, 1);
    m_error = pnvPlainLabel(QStringLiteral("networksError"), this);
    column->addWidget(m_error);

    connect(m_start, &QComboBox::currentIndexChanged, this, [this] {
        const QStringList choice = m_start->currentData().toStringList();
        if (!m_filling)
            change(QStringLiteral("SetStart"), {choice.value(0), choice.value(1)});
    });
    connect(m_networks, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *row, int column) {
        if (!m_filling && column == NameColumn)
            change(QStringLiteral("SetNetwork"), {row->data(NameColumn, Qt::UserRole), row->checkState(NameColumn) != Qt::Checked});
    });
}

void PnvNetworksPage::change(const QString &method, const QVariantList &args)
{
    QString error;
    call(method, args, &error);
    m_error->setText(error);
    // The updater's Changed brings the new state; after a refusal nothing changed there.
    if (!error.isEmpty())
        refresh();
}

void PnvNetworksPage::refresh()
{
    QString error;
    const QJsonObject answer = QJsonDocument::fromJson(call(QStringLiteral("Networks"), {}, &error).toString().toUtf8()).object();
    if (!error.isEmpty())
        return;
    m_filling = true;
    const QJsonObject start = answer.value(QStringLiteral("start")).toObject();
    const QStringList chosen{start.value(QStringLiteral("id")).toString(), start.value(QStringLiteral("server")).toString()};
    m_start->clear();
    m_start->addItem(i18nc("@item:inlistbox VPN at system start", "Do not connect"), QStringList{QString(), QString()});
    bool login = false;
    for (const QJsonValue &v : answer.value(QStringLiteral("connections")).toArray()) {
        const QStringList choice{v[QStringLiteral("id")].toString(), v[QStringLiteral("server")].toString()};
        m_start->addItem(v[QStringLiteral("name")].toString(), choice);
        login = login || (choice == chosen && v[QStringLiteral("login")].toBool());
    }
    m_start->setCurrentIndex(qMax(0, m_start->findData(chosen)));
    m_login->setVisible(login);

    // The row in hand keeps its place.
    const QTreeWidgetItem *current = m_networks->currentItem();
    const QString selected = current ? current->data(NameColumn, Qt::UserRole).toString() : QString();
    m_networks->clear();
    QStringList refused;
    for (const QJsonValue &v : answer.value(QStringLiteral("networks")).toArray()) {
        const QString uuid = v[QStringLiteral("uuid")].toString(), name = v[QStringLiteral("name")].toString();
        auto *row = new QTreeWidgetItem(m_networks, {name, typeName(v[QStringLiteral("type")].toString()),
                                                     v[QStringLiteral("active")].toBool() ? i18nc("@item network state", "Connected") : QString()});
        row->setData(NameColumn, Qt::UserRole, uuid);
        row->setFlags(row->flags() | Qt::ItemIsUserCheckable);
        row->setCheckState(NameColumn, v[QStringLiteral("without")].toBool() ? Qt::Unchecked : Qt::Checked);
        if (uuid == selected)
            m_networks->setCurrentItem(row);
        if (v[QStringLiteral("refused")].toBool())
            refused << name;
    }
    m_refused->setText(i18nc("@info %1 networks' names", "NetworkManager did not let these networks be changed: %1. There the VPN connects only once you "
                                                         "have logged in. An administrator can add you to the netdev group.",
                             refused.join(QStringLiteral(", "))));
    m_refused->setVisible(!refused.isEmpty());
    m_filling = false;
}

QJsonObject PnvNetworksPage::state() const
{
    QJsonArray choices, networks;
    for (int i = 0; i < m_start->count(); i++)
        choices.append(m_start->itemText(i));
    for (int i = 0; i < m_networks->topLevelItemCount(); i++) {
        const QTreeWidgetItem *row = m_networks->topLevelItem(i);
        networks.append(QJsonArray{row->text(NameColumn), row->text(TypeColumn), row->text(StateColumn), row->checkState(NameColumn) == Qt::Checked});
    }
    return {{QStringLiteral("start"), m_start->currentText()}, {QStringLiteral("choices"), choices}, {QStringLiteral("networks"), networks},
            {QStringLiteral("login"), !m_login->isHidden()}, {QStringLiteral("refused"), m_refused->isHidden() ? QString() : m_refused->text()}};
}
