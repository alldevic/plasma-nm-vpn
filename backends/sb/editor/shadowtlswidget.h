// SPDX-License-Identifier: MIT
// The ShadowTLS editor (8.16): ShadowTLS over Shadowsocks, two groups for the two layers. No export: the protocol has
// no link format (design.md, "Decided for 0.2.0").
#pragma once

#include "pnv-editor.h"

class QComboBox;
class QLabel;

// The ShadowTLS version: 3, or 2.
class ShadowtlsVersionBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit ShadowtlsVersionBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QComboBox *m_version;
    QLabel *m_label;
};

// "Shadowsocks": ss-method from the package's list and the ss-password field, which a 2022 method needs as a base64
// key of its length; the note that the server must take UDP over TCP.
class ShadowsocksBlock : public PnvBlock
{
    Q_OBJECT
public:
    ShadowsocksBlock(const QString &methodList, PasswordField *password, QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;
    void checkedValues(NMStringMap &data) const override;
    QStringList extraProblems() const override;

private:
    QComboBox *m_method;
    PasswordField *m_password;
    QLabel *m_methodLabel, *m_passwordLabel;
};

class ShadowtlsWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit ShadowtlsWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                             const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/sb"));
};

QList<PnvPromptSecret> shadowtlsPromptSecrets();
