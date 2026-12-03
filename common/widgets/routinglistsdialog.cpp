// SPDX-License-Identifier: MIT
#include "routinglistsdialog.h"

#include <KLocalizedString>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include "messages.h"
#include "pnv-profile.h"

static QStringList lines(const QPlainTextEdit *edit)
{
    QStringList out;
    for (const QString &line : edit->toPlainText().split(QLatin1Char('\n')))
        if (!line.trimmed().isEmpty())
            out.append(line.trimmed());
    return out;
}

PnvRoutingListsDialog::PnvRoutingListsDialog(QWidget *parent)
    : QDialog(parent)
    , m_names(new QListWidget(this))
    , m_name(new QLineEdit(this))
    , m_purpose(new QComboBox(this))
    , m_domains(new QPlainTextEdit(this))
    , m_subnets(new QPlainTextEdit(this))
    , m_problems(new QLabel(this))
    , m_buttons(new QDialogButtonBox(QDialogButtonBox::Save | QDialogButtonBox::Cancel, this))
{
    setWindowTitle(i18nc("@title:window", "Your Routing Lists"));
    m_names->setObjectName(QStringLiteral("listNames"));
    m_names->setAccessibleName(i18nc("@info accessible name", "Your lists"));
    m_name->setObjectName(QStringLiteral("listName"));
    m_purpose->setObjectName(QStringLiteral("listPurpose"));
    m_purpose->addItem(i18nc("@item:inlistbox list purpose", "Directly"), QStringLiteral("direct"));
    m_purpose->addItem(i18nc("@item:inlistbox list purpose", "Through the VPN"), QStringLiteral("proxied"));
    m_domains->setObjectName(QStringLiteral("listDomains"));
    m_domains->setPlaceholderText(i18nc("@info:placeholder", "One domain a line, e.g. bank.example; its subdomains "
                                                             "are included"));
    m_subnets->setObjectName(QStringLiteral("listSubnets"));
    m_subnets->setPlaceholderText(i18nc("@info:placeholder", "One address or subnet a line, e.g. 192.0.2.0/24"));
    m_problems->setObjectName(QStringLiteral("problems"));
    m_problems->setWordWrap(true);
    m_problems->setTextFormat(Qt::PlainText);

    auto *add = new QPushButton(i18nc("@action:button", "Add"), this);
    auto *remove = new QPushButton(i18nc("@action:button", "Remove"), this);
    add->setObjectName(QStringLiteral("addList"));
    remove->setObjectName(QStringLiteral("removeList"));
    auto *left = new QVBoxLayout;
    left->addWidget(m_names);
    auto *buttons = new QHBoxLayout;
    buttons->addWidget(add);
    buttons->addWidget(remove);
    left->addLayout(buttons);

    auto *form = new QFormLayout;
    auto row = [form](const QString &text, QWidget *field) {
        auto *label = new QLabel(text);
        label->setBuddy(field);
        form->addRow(label, field);
    };
    row(i18nc("@label:textbox", "Name:"), m_name);
    row(i18nc("@label:listbox", "Goes:"), m_purpose);
    row(i18nc("@label:textbox", "Domains:"), m_domains);
    row(i18nc("@label:textbox", "Addresses and subnets:"), m_subnets);
    auto *note = new QLabel(i18nc("@info", "AmneziaWG connections use only the addresses and subnets of a list."), this);
    note->setWordWrap(true);
    form->addRow(note);
    form->addRow(m_problems);

    auto *columns = new QHBoxLayout;
    columns->addLayout(left, 1);
    columns->addLayout(form, 2);
    auto *layout = new QVBoxLayout(this);
    layout->addLayout(columns);
    layout->addWidget(m_buttons);

    connect(m_buttons, &QDialogButtonBox::accepted, this, &PnvRoutingListsDialog::accept);
    connect(m_buttons, &QDialogButtonBox::rejected, this, &PnvRoutingListsDialog::reject);
    connect(add, &QPushButton::clicked, this, [this] {
        store();
        PnvRoutingList list;
        list.name = i18nc("@item default name of a new list", "New list");
        for (int n = 2; std::any_of(m_lists.cbegin(), m_lists.cend(), [&](const PnvRoutingList &l) {
                 return l.name == list.name;
             });
             n++)
            list.name = i18nc("@item default name of a new list", "New list %1", n);
        m_lists.append(list);
        m_names->addItem(list.name);
        m_names->setCurrentRow(m_lists.size() - 1);
        m_name->selectAll();
        m_name->setFocus();
    });
    connect(remove, &QPushButton::clicked, this, [this] {
        const int row = m_names->currentRow();
        if (row < 0)
            return;
        m_current = -1;
        m_lists.removeAt(row);
        delete m_names->takeItem(row);
        select(m_names->currentRow());
        refresh();
    });
    connect(m_names, &QListWidget::currentRowChanged, this, [this](int row) {
        store();
        select(row);
    });
    connect(m_name, &QLineEdit::textChanged, this, [this] {
        store();
        if (m_current >= 0)
            m_names->item(m_current)->setText(m_name->text());
    });
    connect(m_purpose, &QComboBox::currentIndexChanged, this, &PnvRoutingListsDialog::store);
    connect(m_domains, &QPlainTextEdit::textChanged, this, &PnvRoutingListsDialog::store);
    connect(m_subnets, &QPlainTextEdit::textChanged, this, &PnvRoutingListsDialog::store);

    QString error;
    m_saved = m_lists = PnvRoutingLists::load(&error);
    for (const PnvRoutingList &l : std::as_const(m_lists))
        m_names->addItem(l.name);
    m_names->setCurrentRow(m_lists.isEmpty() ? -1 : 0);
    select(m_names->currentRow());
    if (!error.isEmpty()) {
        // Never overwrite a file that did not parse: the user may have more in it than this dialog read.
        m_unreadable = true;
        m_problems->setText(i18nc("@info", "Your lists file cannot be read (%1); nothing is saved.", error));
        m_buttons->button(QDialogButtonBox::Save)->setEnabled(false);
    }
}

PnvRoutingListsDialog::~PnvRoutingListsDialog() = default;

void PnvRoutingListsDialog::setUpdateConfirmation(std::function<bool(const QStringList &)> confirm)
{
    m_confirm = std::move(confirm);
}

void PnvRoutingListsDialog::select(int row)
{
    m_current = -1;
    const bool any = row >= 0 && row < m_lists.size();
    for (QWidget *w : {static_cast<QWidget *>(m_name), static_cast<QWidget *>(m_purpose),
                       static_cast<QWidget *>(m_domains), static_cast<QWidget *>(m_subnets)})
        w->setEnabled(any);
    const PnvRoutingList list = any ? m_lists.at(row) : PnvRoutingList();
    m_name->setText(list.name);
    m_purpose->setCurrentIndex(list.direct ? 0 : 1);
    m_domains->setPlainText(list.domains.join(QLatin1Char('\n')));
    m_subnets->setPlainText(list.subnets.join(QLatin1Char('\n')));
    m_current = any ? row : -1;
    refresh();
}

void PnvRoutingListsDialog::store()
{
    if (m_current < 0 || m_current >= m_lists.size())
        return;
    PnvRoutingList &list = m_lists[m_current];
    list.name = m_name->text().trimmed();
    list.direct = m_purpose->currentIndex() == 0;
    list.domains = lines(m_domains);
    list.subnets = lines(m_subnets);
    refresh();
}

QStringList PnvRoutingListsDialog::problems(const PnvRoutingList &list, const QList<PnvRoutingList> &all)
{
    QStringList out;
    const QString title = list.name.isEmpty() ? i18nc("@info a list without a name", "A list") : list.name;
    // The names go into routing-lists, comma-separated: no commas, at most 64 characters.
    if (list.name.isEmpty())
        out << i18nc("@info", "A list needs a name.");
    else if (list.name.contains(QLatin1Char(',')) || list.name.size() > 64)
        out << i18nc("@info", "%1: a name has at most 64 characters and no commas.", list.name);
    if (std::count_if(all.cbegin(), all.cend(), [&](const PnvRoutingList &l) { return l.name == list.name; }) > 1)
        out << i18nc("@info", "%1: two lists have this name.", list.name);
    const struct {
        const char *key;
        QStringList entries;
        QString label;
    } checks[] = {
        {"direct-domains", list.domains, i18nc("@label", "%1, domains", title)},
        {"direct-subnets", list.subnets, i18nc("@label", "%1, addresses and subnets", title)},
    };
    for (const auto &c : checks) {
        g_auto(PnvProblem) problem = {};
        const QByteArray value = c.entries.join(QStringLiteral(", ")).toUtf8();
        if (!pnv_check_field(PNV_SERVICE_HYSTERIA2, c.key, value.constData(), nullptr, &problem))
            out << pnvProblemMessage(problem, c.label);
    }
    return out;
}

void PnvRoutingListsDialog::refresh()
{
    QStringList all;
    for (const PnvRoutingList &l : std::as_const(m_lists))
        all << problems(l, m_lists);
    if (m_unreadable)
        return;
    m_problems->setText(all.join(QLatin1Char('\n')));
    m_buttons->button(QDialogButtonBox::Save)->setEnabled(all.isEmpty());
}

void PnvRoutingListsDialog::accept()
{
    QString error;
    QStringList changed;

    store();
    if (m_unreadable)
        return;
    for (const PnvRoutingList &l : std::as_const(m_lists))
        if (!problems(l, m_lists).isEmpty())
            return;
    if (!PnvRoutingLists::save(m_lists, &error)) {
        m_problems->setText(i18nc("@info", "Your lists could not be saved: %1", error));
        return;
    }
    for (const PnvRoutingList &l : std::as_const(m_lists)) {
        auto old = std::find_if(m_saved.cbegin(), m_saved.cend(), [&](const PnvRoutingList &s) { return s.name == l.name; });
        if (old != m_saved.cend() && !(*old == l))
            changed << l.name;
    }
    const QStringList profiles = changed.isEmpty() ? QStringList() : PnvRoutingLists::profilesUsing(changed);
    if (!profiles.isEmpty()) {
        const bool update = m_confirm
            ? m_confirm(profiles)
            : QMessageBox::question(this, i18nc("@title:window", "Update Connections"),
                                    i18ncp("@info", "The connection %2 uses a list you changed. Update it now?",
                                           "%1 connections use lists you changed: %2. Update them now?",
                                           profiles.size(), profiles.join(QStringLiteral(", "))))
                == QMessageBox::Yes;
        if (update) {
            QStringList skipped;
            PnvRoutingLists::updateProfiles(m_lists, changed, &skipped);
            if (!skipped.isEmpty() && !m_confirm)
                QMessageBox::information(this, i18nc("@title:window", "Update Connections"),
                                         i18nc("@info", "Not updated: %1. They also use lists you do not have, or "
                                                        "NetworkManager refused the change.",
                                               skipped.join(QStringLiteral(", "))));
        }
    }
    QDialog::accept();
}
