// SPDX-License-Identifier: MIT
// What the editors in the core packages share (6.3–6.5): the form with the kill switch banner and the pages of
// blocks (0.6.1), the secret fields, saving into the vpn setting, and the prompt kded6 shows. It uses plasma-nm's
// API, so it is built into each editor, not into the widget library.
#pragma once

#include <NetworkManagerQt/VpnSetting>

#include "authblock.h"
#include "block.h"
#include "importwidget.h"
#include "passwordfield.h"
#include "settingwidget.h"

class KMessageWidget;
class PnvManagedBanner;
class PnvProtectionBlock;
class QBoxLayout;
class QComboBox;
class QLabel;
class QPushButton;
class QScrollArea;
class QTabWidget;

QLabel *pnvBuddyLabel(const QString &text, QWidget *buddy);

// A choice from a value list: the entries in file order, the first one for an empty value (the lists put the
// core's default first); a value outside the list stays, for the validator to name.
class PnvChoice
{
public:
    static void fill(QComboBox *box, const QStringList &entries);
    static void select(QComboBox *box, const QString &value);
};

// The form's pages (0.6.1), in this order; one without groups is left out. "(auto)" shows the server-bound ones,
// which its subscription rewrites, read-only.
enum class PnvPage { Server, Protocol, Routing, Protection, Advanced };

class PnvEditorWidget : public SettingWidget
{
    Q_OBJECT
public:
    PnvEditorWidget(const QString &service, const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent);

    void loadConfig(const NetworkManager::Setting::Ptr &setting) override;
    void loadSecrets(const NetworkManager::Setting::Ptr &setting) override;
    QVariantMap setting() const override;
    bool isValid() const override;
    QSize sizeHint() const override;
    bool hasHeightForWidth() const override;

protected:
    // Blocks on a page, in the order of the calls; title is a heading where the page has more than one titled group.
    void addGroup(PnvPage page, const QString &title, const QList<PnvBlock *> &blocks);
    // The Routing page (mode, lists, DNS) and the Protection page; protection: the editor's own block, if it keeps one.
    void addUserSettings(PnvProtectionBlock *protection = nullptr);
    // A masked secret field with the storage choices; optional ones also offer "not required".
    PasswordField *secretField(const QString &key, bool optional);
    // The "Authentication" block for a secret field, checking its value.
    PnvAuthBlock *authBlock(const QString &label, const QString &key, PasswordField *field);
    // The storage written for a secret; editors override it where another field decides.
    virtual PasswordField::PasswordOption secretOption(const QString &key, const PasswordField *field) const;
    // "Import…" (6.7: a link or a configuration, pasted or from a file, in a dialog) with the lists the editor's daemon
    // loads; "Export…" (6.8) for a protocol with a link format. Buttons above the pages.
    void addImport(const QList<PnvImportWidget::ListFile> &lists, bool withExport = true);
    // Called at the end of the subclass constructor, once the fields exist.
    void finish(const NetworkManager::VpnSetting::Ptr &setting);

public:
    // The form in the format import reads (6.8); also what the test driver calls, by name.
    Q_INVOKABLE QString exportText(bool withSecrets) const;
    Q_INVOKABLE bool exportToFile(const QString &path, bool withSecrets) const;
    // Fills the form from an import; asks first if the form already has fields filled in. False if declined.
    bool applyImport(const NMStringMap &data, const NMStringMap &secrets);
    // For tests: the question before an import replaces filled-in fields.
    void setImportConfirmation(std::function<bool()> confirm);

protected:

    QString m_service;

private:
    struct Group {
        PnvPage page;
        QString title;
        QList<PnvBlock *> blocks;
    };

    bool filled() const;
    void markInvalidPages();
    void serverReadOnly();

    PnvManagedBanner *m_managed;
    QString m_userName; // kept on save: "(auto)"'s marker (12.14)
    KMessageWidget *m_tooNew;
    QBoxLayout *m_top;
    QTabWidget *m_pages;
    struct Built {
        PnvPage page;
        QScrollArea *scroll;
        QBoxLayout *column;
    };

    QPushButton *m_import = nullptr;
    bool m_watching = false; // finish() is done: a block's change is the user's
    QList<Group> m_groups;
    QList<Built> m_built;
    QList<PnvBlock *> m_blocks;
    QList<QPair<QString, PasswordField *>> m_secrets;
    QStringList m_optional;
    std::function<bool()> m_confirm;
    QList<PnvImportWidget::ListFile> m_lists;
};

// The prompt kded6 shows for a secret asked every time or rejected: the secrets NM names in its hints, otherwise
// those neither stored nor marked not required.
struct PnvPromptSecret {
    QString key;
    QString label;
    QString onlyWith; // asked only if this vpn.data key is set
};

class PnvAuthWidget : public SettingWidget
{
    Q_OBJECT
public:
    PnvAuthWidget(const NetworkManager::VpnSetting::Ptr &setting, const QStringList &hints,
                  const QList<PnvPromptSecret> &secrets, QWidget *parent);

    QVariantMap setting() const override;
    bool isValid() const override;

private:
    QList<QPair<QString, PasswordField *>> m_fields;
};
