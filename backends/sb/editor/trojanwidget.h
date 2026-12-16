// SPDX-License-Identifier: MIT
// The Trojan editor (9.16a): the shared blocks, a transport (TCP, WebSocket, gRPC), TLS with the sing-box fingerprint
// list and Reality when its key is set.
#pragma once

#include "block.h"
#include "pnv-editor.h"

class QComboBox;
class QFormLayout;
class QLabel;
class QLineEdit;

class TrojanTransportBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit TrojanTransportBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    void update();

    QFormLayout *m_form;
    QComboBox *m_transport;
    QLineEdit *m_path, *m_host, *m_service;
    QList<QLabel *> m_labels;
};

class TrojanRealityBlock : public PnvBlock
{
    Q_OBJECT
public:
    explicit TrojanRealityBlock(QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QLineEdit *m_pbk, *m_sid;
    QList<QLabel *> m_labels;
};

class TrojanWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit TrojanWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                          const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/sb"));
};

QList<PnvPromptSecret> trojanPromptSecrets();
