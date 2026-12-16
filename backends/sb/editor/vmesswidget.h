// SPDX-License-Identifier: MIT
// The VMess editor (10.11): the shared blocks, the cipher, a transport (TCP, WebSocket, gRPC, HTTPUpgrade), and TLS
// or none, TLS with the sing-box fingerprint list.
#pragma once

#include "block.h"
#include "pnv-editor.h"
#include "tlsblock.h"

class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;

// cipher: auto (left out), aes-128-gcm or chacha20-poly1305.
class VmessCipherBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit VmessCipherBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QComboBox *m_cipher;
    QLabel *m_label;
};

class VmessTransportBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit VmessTransportBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    void update();
    QComboBox *m_transport;
    QLineEdit *m_path, *m_host, *m_service;
    QFormLayout *m_form;
    QList<QLabel *> m_labels;
};

// security: TLS or none (left out). Without TLS, VMess is encrypted by its cipher only.
class VmessSecurityBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit VmessSecurityBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;
    bool tls() const;

Q_SIGNALS:
    void tlsChanged(bool tls);

protected:
    QList<Field> fields() const override;

private:
    QComboBox *m_security;
    QLabel *m_label, *m_note;
    QFormLayout *m_noteForm;
};

// The shared TLS block, its keys written only with TLS (not-for-security).
class VmessTlsBlock : public PnvTlsBlock
{
    Q_OBJECT
public:
    using PnvTlsBlock::PnvTlsBlock;
    void write(NMStringMap &data) const override;
    void setUsed(bool used);

private:
    bool m_used = false;
};

class VmessWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit VmessWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                         const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/sb"));
};

QList<PnvPromptSecret> vmessPromptSecrets();
