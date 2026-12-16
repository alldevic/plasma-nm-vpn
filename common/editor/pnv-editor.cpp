// SPDX-License-Identifier: MIT
#include "pnv-editor.h"

#include <KLocalizedString>
#include <KMessageWidget>
#include <QAbstractButton>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QScrollArea>
#include <QStyle>
#include <QTabBar>
#include <QTabWidget>
#include <QVBoxLayout>

#include <algorithm>

#include "exportdialog.h"
#include "formstyle.h"
#include "killswitchbanner.h"
#include "managedbanner.h"
#include "pnv-profile.h"
#include "pnv-secrets.h"
#include "protectionblock.h"
#include "routingblock.h"

void PnvChoice::fill(QComboBox *box, const QStringList &entries)
{
    // Values of the core, shown as they are.
    for (const QString &entry : entries)
        box->addItem(entry, entry);
}

void PnvChoice::select(QComboBox *box, const QString &value)
{
    if (value.isEmpty()) {
        box->setCurrentIndex(box->count() > 0 ? 0 : -1);
        return;
    }
    int index = box->findData(value);
    if (index < 0) {
        box->addItem(value, value);
        index = box->count() - 1;
    }
    box->setCurrentIndex(index);
}

QLabel *pnvBuddyLabel(const QString &text, QWidget *buddy)
{
    auto *label = new QLabel(text);
    label->setBuddy(buddy);
    if (qobject_cast<PasswordField *>(buddy))
        pnvNameSecretField(buddy, text);
    return label;
}

PnvEditorWidget::PnvEditorWidget(const QString &service, const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent)
    : SettingWidget(setting, parent)
    , m_service(service)
{
    auto *outer = new QVBoxLayout(this);
    outer->setContentsMargins(0, 0, 0, 0);
    m_top = new QVBoxLayout;
    outer->addLayout(m_top);
    m_top->addWidget(new PnvKillSwitchBanner(this));
    m_top->addWidget(m_managed = new PnvManagedBanner(this));
    m_tooNew = new KMessageWidget(this);
    m_tooNew->setObjectName(QStringLiteral("tooNew"));
    m_tooNew->setMessageType(KMessageWidget::Error);
    m_tooNew->setWordWrap(true);
    m_tooNew->setCloseButtonVisible(false);
    m_tooNew->hide();
    m_top->addWidget(m_tooNew);
    m_pages = new QTabWidget(this);
    m_pages->setObjectName(QStringLiteral("pages"));
    outer->addWidget(m_pages);
    connect(m_managed, &PnvManagedBanner::automatic, this, &PnvEditorWidget::serverReadOnly);
}

// plasma-nm sizes the tab by this hint, between 600 and 800 pixels wide; a scroll area's own hint stops short of its
// content. The height asks for a few rows of a page only: System Settings scrolls the whole editor past a taller one.
QSize PnvEditorWidget::sizeHint() const
{
    int width = 0;
    for (const auto &[page, scroll] : m_built)
        width = qMax(width, static_cast<QScrollArea *>(scroll)->widget()->sizeHint().width());
    const int frame = 4 * m_pages->style()->pixelMetric(QStyle::PM_DefaultFrameWidth);
    return {width + m_pages->style()->pixelMetric(QStyle::PM_ScrollBarExtent) + frame,
            m_top->sizeHint().height() + m_pages->tabBar()->sizeHint().height() + fontMetrics().lineSpacing() * 10};
}

// A wrapped banner gives the layout a height for each width, which would count the tallest page in full: System
// Settings would scroll the whole editor past it. sizeHint's height is the one asked for.
bool PnvEditorWidget::hasHeightForWidth() const
{
    return false;
}

void PnvEditorWidget::addGroup(PnvPage page, const QString &title, const QList<PnvBlock *> &blocks)
{
    m_groups.append({page, title, blocks});
    for (PnvBlock *block : blocks) {
        m_blocks.append(block);
        connect(block, &PnvBlock::changed, this, [this] {
            markInvalidPages();
            Q_EMIT validChanged(isValid());
        });
    }
}

void PnvEditorWidget::addUserSettings(PnvProtectionBlock *protection)
{
    addGroup(PnvPage::Routing, {}, {new PnvRoutingBlock(m_service), new PnvDnsBlock(m_service)});
    addGroup(PnvPage::Protection, {}, {protection ? protection : new PnvProtectionBlock(m_service)});
}

// A page with a field the validators reject is marked, so that it is found when Save stays disabled.
void PnvEditorWidget::markInvalidPages()
{
    for (const auto &[page, scroll] : std::as_const(m_built)) {
        bool invalid = false;
        for (const Group &group : std::as_const(m_groups))
            for (PnvBlock *block : group.blocks)
                invalid = invalid || (group.page == page && !block->isValid());
        m_pages->setTabIcon(m_pages->indexOf(scroll), invalid ? QIcon::fromTheme(QStringLiteral("dialog-warning")) : QIcon());
    }
}

// "(auto)": its subscription rewrites the server, the protocol and the advanced settings with every move, so they are
// shown, not edited; where its secrets are kept stays the user's choice, as do the other pages (12.14).
void PnvEditorWidget::serverReadOnly()
{
    if (m_import)
        m_import->setEnabled(false);
    for (const auto &[page, scroll] : std::as_const(m_built)) {
        if (page != PnvPage::Server && page != PnvPage::Protocol && page != PnvPage::Advanced)
            continue;
        for (QLineEdit *edit : scroll->findChildren<QLineEdit *>())
            edit->setReadOnly(true);
        for (QPlainTextEdit *edit : scroll->findChildren<QPlainTextEdit *>())
            edit->setReadOnly(true);
        for (QComboBox *box : scroll->findChildren<QComboBox *>())
            box->setEnabled(qobject_cast<PasswordField *>(box->parentWidget()) != nullptr);
        for (QAbstractButton *button : scroll->findChildren<QAbstractButton *>())
            if (!qobject_cast<PasswordField *>(button->parentWidget()))
                button->setEnabled(false);
    }
}

PasswordField *PnvEditorWidget::secretField(const QString &key, bool optional)
{
    auto *field = new PasswordField;
    field->setObjectName(key);
    field->setPasswordModeEnabled(true);
    field->setPasswordOptionsEnabled(true);
    field->setPasswordNotRequiredEnabled(optional);
    m_secrets.append({key, field});
    if (optional)
        m_optional.append(key);
    return field;
}

PnvAuthBlock *PnvEditorWidget::authBlock(const QString &label, const QString &key, PasswordField *field)
{
    auto *block = new PnvAuthBlock(m_service, label, field, key, [field] {
        return field->text();
    });
    connect(field, &PasswordField::textChanged, block, &PnvAuthBlock::secretChanged);
    return block;
}

PasswordField::PasswordOption PnvEditorWidget::secretOption(const QString &, const PasswordField *field) const
{
    return field->passwordOption();
}

void PnvEditorWidget::addImport(const QList<PnvImportWidget::ListFile> &lists, bool withExport)
{
    m_lists = lists;
    auto *dialog = new QDialog(this);
    dialog->setWindowTitle(i18nc("@title:window", "Import a Link or Configuration"));
    auto *import = new PnvImportWidget(m_service, lists, [this](const NMStringMap &data, const NMStringMap &secrets) {
        return applyImport(data, secrets);
    }, dialog);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
    auto *layout = new QVBoxLayout(dialog);
    layout->addWidget(import);
    layout->addWidget(buttons);
    dialog->resize(dialog->fontMetrics().averageCharWidth() * 70, dialog->sizeHint().height());
    connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);

    auto *notice = new KMessageWidget(this);
    notice->setObjectName(QStringLiteral("importNotice"));
    notice->setWordWrap(true);
    notice->hide();
    // Imported: the dialog closes, its message stays above the pages.
    connect(import, &PnvImportWidget::imported, this, [dialog, notice](int type, const QString &text) {
        dialog->accept();
        notice->setMessageType(KMessageWidget::MessageType(type));
        notice->setText(text);
        notice->animatedShow();
    });

    m_import = new QPushButton(QIcon::fromTheme(QStringLiteral("document-import")), i18nc("@action:button", "Import…"), this);
    m_import->setObjectName(QStringLiteral("importDialogButton"));
    connect(m_import, &QPushButton::clicked, this, [import, dialog, notice] {
        import->clearMessage();
        notice->hide();
        dialog->open();
    });
    QList<QWidget *> row{m_import};
    if (withExport) {
        auto *exportButton = new QPushButton(QIcon::fromTheme(QStringLiteral("document-export")),
                                             i18nc("@action:button", "Export…"), this);
        exportButton->setObjectName(QStringLiteral("exportButton"));
        connect(exportButton, &QPushButton::clicked, this, [this] {
            NetworkManager::VpnSetting vpn;
            vpn.fromMap(setting());
            PnvExportDialog dialog(m_service, vpn.data(), vpn.secrets(), m_lists, this);
            dialog.exec();
        });
        row.append(exportButton);
    }
    m_top->addWidget(pnvRow(row, this));
    m_top->addWidget(notice);
    m_quiet = row;
    m_quiet.append(dialog);
}

QString PnvEditorWidget::exportText(bool withSecrets) const
{
    NetworkManager::VpnSetting vpn;
    vpn.fromMap(setting());
    return pnvExport(m_service, vpn.data(), vpn.secrets(), withSecrets, m_lists).text;
}

bool PnvEditorWidget::exportToFile(const QString &path, bool withSecrets) const
{
    return pnvWriteExport(path, exportText(withSecrets), withSecrets, nullptr);
}

void PnvEditorWidget::setImportConfirmation(std::function<bool()> confirm)
{
    m_confirm = std::move(confirm);
}

// A server or a secret already entered.
bool PnvEditorWidget::filled() const
{
    NMStringMap data;
    for (PnvBlock *block : m_blocks)
        block->write(data);
    if (!data.value(QStringLiteral("server")).isEmpty())
        return true;
    for (const auto &[key, field] : m_secrets)
        if (!field->text().isEmpty())
            return true;
    return false;
}

bool PnvEditorWidget::applyImport(const NMStringMap &data, const NMStringMap &secrets)
{
    if (filled()) {
        const bool replace = m_confirm ? m_confirm()
                                       : QMessageBox::question(this, i18nc("@title:window", "Replace the Fields?"),
                                                               i18nc("@info", "The imported settings replace the ones in the form."))
                == QMessageBox::Yes;
        if (!replace)
            return false;
    }
    for (PnvBlock *block : std::as_const(m_blocks))
        block->load(data);
    // The storage stays the field's default; an optional secret the import has none of is not required.
    for (const auto &[key, field] : std::as_const(m_secrets)) {
        field->setText(secrets.value(key));
        if (secrets.value(key).isEmpty() && m_optional.contains(key))
            field->setPasswordOption(PasswordField::NotRequired);
    }
    markInvalidPages();
    Q_EMIT validChanged(isValid());
    slotWidgetChanged();
    return true;
}

static QString pageTitle(PnvPage page)
{
    switch (page) {
    case PnvPage::Server:
        return i18nc("@title:tab", "Server");
    case PnvPage::Protocol:
        return i18nc("@title:tab", "Protocol");
    case PnvPage::Routing:
        return i18nc("@title:tab", "Routing");
    case PnvPage::Protection:
        return i18nc("@title:tab", "Protection");
    case PnvPage::Advanced:
        return i18nc("@title:tab", "Advanced");
    }
    return {};
}

void PnvEditorWidget::finish(const NetworkManager::VpnSetting::Ptr &setting)
{
    for (PnvPage page : {PnvPage::Server, PnvPage::Protocol, PnvPage::Routing, PnvPage::Protection, PnvPage::Advanced}) {
        QList<const Group *> groups;
        for (const Group &group : std::as_const(m_groups))
            if (group.page == page)
                groups.append(&group);
        if (groups.isEmpty())
            continue;
        const bool headings = std::count_if(groups.cbegin(), groups.cend(), [](const Group *g) {
                                  return !g->title.isEmpty();
                              }) > 1;
        // plasma-nm's dialog does not grow with the form: a long page scrolls instead of being squeezed.
        auto *scroll = new QScrollArea(m_pages);
        scroll->setFrameShape(QFrame::NoFrame);
        scroll->setFocusPolicy(Qt::NoFocus); // no Tab stop of its own before the first field
        scroll->setWidgetResizable(true);
        auto *content = new QWidget(scroll);
        scroll->setWidget(content);
        QBoxLayout *column = pnvColumn(content);
        for (const Group *group : std::as_const(groups)) {
            if (headings && !group->title.isEmpty())
                column->addWidget(pnvHeading(group->title));
            for (PnvBlock *block : group->blocks)
                column->addWidget(block);
        }
        column->addStretch();
        pnvAlignForms(content);
        m_pages->addTab(scroll, pageTitle(page));
        m_built.append({page, scroll});
    }
    if (setting)
        loadConfig(setting);
    watchChangedSetting();
    // plasma-nm takes any button's click for a change: opening import or export changes nothing, an import says so.
    for (QWidget *w : std::as_const(m_quiet)) {
        auto buttons = w->findChildren<QPushButton *>();
        if (auto *button = qobject_cast<QPushButton *>(w))
            buttons.append(button);
        for (QPushButton *button : std::as_const(buttons))
            disconnect(button, &QPushButton::clicked, this, &SettingWidget::settingChanged);
    }
}

void PnvEditorWidget::loadConfig(const NetworkManager::Setting::Ptr &setting)
{
    const NMStringMap data = setting.staticCast<NetworkManager::VpnSetting>()->data();
    for (PnvBlock *block : std::as_const(m_blocks))
        block->load(data);
    for (const auto &[key, field] : std::as_const(m_secrets))
        pnvLoadSecretOption({key, field}, data);
    loadSecrets(setting);
    m_userName = setting.staticCast<NetworkManager::VpnSetting>()->username();
    m_managed->check(m_service, data, m_userName);
    markInvalidPages();
    // The form writes only the keys it knows: saving a newer release's profile would drop the rest silently (11.1).
    const uint schema = data.value(QStringLiteral("schema"), QStringLiteral("1")).toUInt();
    if (schema > PNV_SCHEMA_VERSION) {
        m_tooNew->setText(i18nc("@info", "This connection was made by a newer version of plasma-nm-vpn (schema %1; this one "
                                         "knows %2). Saving it here would drop the settings this version does not know, so "
                                         "it cannot be saved here.",
                                schema, PNV_SCHEMA_VERSION));
        m_tooNew->show();
    }
}

void PnvEditorWidget::loadSecrets(const NetworkManager::Setting::Ptr &setting)
{
    const NMStringMap secrets = setting.staticCast<NetworkManager::VpnSetting>()->secrets();
    for (const auto &[key, field] : std::as_const(m_secrets))
        if (secrets.contains(key))
            field->setText(secrets.value(key));
}

// The oldest schema that holds the data: what needs nothing newer stays readable by the 0.1.0 daemon (8.5).
static guint schemaNeeded(const QString &service, const NMStringMap &data)
{
    g_autoptr(GHashTable) table = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_free);
    for (auto it = data.cbegin(); it != data.cend(); ++it)
        g_hash_table_insert(table, g_strdup(it.key().toUtf8().constData()), g_strdup(it.value().toUtf8().constData()));
    return pnv_profile_schema_needed(service.toUtf8().constData(), table);
}

QVariantMap PnvEditorWidget::setting() const
{
    NetworkManager::VpnSetting vpn;
    vpn.setServiceType(m_service);
    NMStringMap data, secrets;
    for (PnvBlock *block : m_blocks)
        block->write(data);
    data.insert(QStringLiteral("schema"), QString::number(schemaNeeded(m_service, data)));
    for (const auto &[key, field] : m_secrets)
        pnvWriteSecret({key, field}, secretOption(key, field), data, secrets);
    vpn.setData(data);
    vpn.setSecrets(secrets);
    if (!m_userName.isEmpty())
        vpn.setUsername(m_userName);
    // plasma-nm replaces the whole vpn setting with this one, so persistent is written on every save.
    vpn.setPersistent(true);
    return vpn.toMap();
}

bool PnvEditorWidget::isValid() const
{
    if (!m_tooNew->isHidden())
        return false;
    for (PnvBlock *block : m_blocks)
        if (!block->isValid())
            return false;
    return true;
}

PnvAuthWidget::PnvAuthWidget(const NetworkManager::VpnSetting::Ptr &setting, const QStringList &hints,
                             const QList<PnvPromptSecret> &secrets, QWidget *parent)
    : SettingWidget(setting, hints, parent)
{
    const NMStringMap data = setting->data();
    const NMStringMap stored = setting->secrets();
    auto *form = new QFormLayout(this);
    for (const PnvPromptSecret &secret : secrets) {
        if (!secret.onlyWith.isEmpty() && data.value(secret.onlyWith).isEmpty())
            continue;
        const NetworkManager::Setting::SecretFlags flags(data.value(secret.key + QLatin1String("-flags")).toInt());
        const bool needed = hints.contains(secret.key)
            || (!flags.testFlag(NetworkManager::Setting::NotRequired) && stored.value(secret.key).isEmpty());
        if (!needed)
            continue;
        auto *field = new PasswordField(this);
        field->setObjectName(secret.key);
        field->setPasswordModeEnabled(true);
        form->addRow(pnvBuddyLabel(secret.label, field), field);
        connect(field, &PasswordField::textChanged, this, &PnvAuthWidget::slotWidgetChanged);
        m_fields.append({secret.key, field});
    }
    watchChangedSetting();
}

QVariantMap PnvAuthWidget::setting() const
{
    NMStringMap secrets;
    for (const auto &[key, field] : m_fields)
        secrets.insert(key, field->text());
    NetworkManager::VpnSetting vpn;
    vpn.setSecrets(secrets);
    return vpn.toMap();
}

bool PnvAuthWidget::isValid() const
{
    for (const auto &[key, field] : m_fields)
        if (field->text().isEmpty())
            return false;
    return true;
}
