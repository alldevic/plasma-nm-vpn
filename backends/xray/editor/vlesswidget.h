// SPDX-License-Identifier: MIT
// The VLESS editor (6.4, 9.10, 10.9): the 6.1 blocks without "TLS", the encryption field, and its own "Security"
// (Reality or TLS) and "Transport" blocks (XHTTP, TCP with Vision, WebSocket, gRPC, HTTPUpgrade), whose choices come
// from the value lists of plasma-nm-vpn-xray.
#pragma once

#include "pnv-editor.h"

class QComboBox;
class QFormLayout;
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

// "Security": security (Reality, the default and left out, or TLS), tls-sni, tls-fingerprint; Reality's
// reality-pbk, reality-sid, reality-spx, or TLS's tls-alpn and tls-pin-sha256.
class VlessSecurityBlock : public PnvBlock
{
    Q_OBJECT
public:
    VlessSecurityBlock(const QString &fingerprintList, QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;
    bool reality() const;

Q_SIGNALS:
    void securityChanged(bool reality);

protected:
    QList<Field> fields() const override;
    QStringList extraProblems() const override;

private:
    void update();
    QComboBox *m_security;
    QLineEdit *m_sni, *m_pbk, *m_sid, *m_spx, *m_alpn, *m_pin;
    QComboBox *m_fingerprint;
    QLabel *m_tlsNote;
    QFormLayout *m_form;
    QList<QLabel *> m_labels;
};

// The transport (9.10, 10.9): transport (XHTTP, left out as the default, TCP as "raw", ws, grpc, httpupgrade); for
// TCP the flow, for WebSocket and HTTPUpgrade a path and a Host, for gRPC the service name.
class VlessTransportBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit VlessTransportBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;
    QString transport() const;
    bool xhttp() const;
    // The security's choice, which decides the transports allowed.
    void setReality(bool reality);

Q_SIGNALS:
    void transportChanged(bool xhttp);

protected:
    QList<Field> fields() const override;
    QStringList extraProblems() const override;

private:
    void update();
    QComboBox *m_transport, *m_flow;
    QLineEdit *m_path, *m_host, *m_service;
    QLabel *m_transportLabel, *m_flowLabel;
    QFormLayout *m_form;
    QList<QLabel *> m_labels;
    bool m_reality = true;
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
