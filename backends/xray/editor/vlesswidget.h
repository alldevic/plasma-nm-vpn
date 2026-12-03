// SPDX-License-Identifier: MIT
// The VLESS Reality editor (6.4, 9.10): the 6.1 blocks without "TLS", the encryption field, and its own "Reality"
// and "Transport" blocks (XHTTP or TCP with Vision), whose choices come from the value lists of plasma-nm-vpn-xray.
#pragma once

#include "pnv-editor.h"

class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;

// encryption: "none" for a new profile, otherwise kept exactly as entered or loaded.
class VlessEncryptionBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit VlessEncryptionBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QLineEdit *m_encryption;
    QLabel *m_label;
};

// "Reality": tls-sni, reality-pbk, reality-sid, reality-spx, tls-fingerprint.
class VlessRealityBlock : public PnvBlock
{
    Q_OBJECT
public:
    VlessRealityBlock(const QString &fingerprintList, QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QLineEdit *m_sni, *m_pbk, *m_sid, *m_spx;
    QComboBox *m_fingerprint;
    QList<QLabel *> m_labels;
};

// The transport (9.10): transport (XHTTP, left out as the default, or TCP, "raw") and, for TCP, flow.
class VlessTransportBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit VlessTransportBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;
    bool xhttp() const;

Q_SIGNALS:
    void transportChanged(bool xhttp);

protected:
    QList<Field> fields() const override;

private:
    void update();
    QComboBox *m_transport, *m_flow;
    QLabel *m_transportLabel, *m_flowLabel;
};

// The XHTTP settings: xhttp-mode, xhttp-path, xhttp-host, xhttp-extra; shown and written only for XHTTP.
class VlessXhttpBlock : public PnvBlock
{
    Q_OBJECT
public:
    VlessXhttpBlock(const QString &modeList, const QString &extraAllowlist, QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;
    void setUsed(bool used);

protected:
    QList<Field> fields() const override;

private:
    QComboBox *m_mode;
    QLineEdit *m_path, *m_host;
    QPlainTextEdit *m_extra;
    QList<QLabel *> m_labels;
    bool m_used = true;
};

class VlessWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit VlessWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                         const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/xray"));
};

QList<PnvPromptSecret> vlessPromptSecrets();
