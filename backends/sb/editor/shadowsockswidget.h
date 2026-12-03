// SPDX-License-Identifier: MIT
// The Shadowsocks editor (9.16b): the shared blocks and "Shadowsocks" (method, password, UDP over TCP).
#pragma once

#include "block.h"
#include "pnv-editor.h"

class QCheckBox;
class QComboBox;
class QLabel;

class SsMethodBlock : public PnvBlock
{
    Q_OBJECT
public:
    SsMethodBlock(const QString &methodList, PasswordField *password, QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;
    void checkedValues(NMStringMap &data) const override;
    QStringList extraProblems() const override;

private:
    QComboBox *m_method;
    PasswordField *m_password;
    QCheckBox *m_uot;
    QLabel *m_methodLabel, *m_passwordLabel;
};

class ShadowsocksWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit ShadowsocksWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                               const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/sb"));
};

QList<PnvPromptSecret> shadowsocksPromptSecrets();
