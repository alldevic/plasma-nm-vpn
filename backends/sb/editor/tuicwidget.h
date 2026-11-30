// SPDX-License-Identifier: MIT
// The TUIC editor (8.16): the shared blocks and its own "TUIC" group, whose choices come from the value lists of
// plasma-nm-vpn-sb (8.13).
#pragma once

#include "pnv-editor.h"

class QCheckBox;
class QComboBox;
class QLabel;
class QLineEdit;

// "TUIC": congestion-control, udp-relay-mode, zero-rtt with its warning, heartbeat.
class TuicBlock : public PnvBlock
{
    Q_OBJECT
public:
    TuicBlock(const QString &congestionList, const QString &relayList, QWidget *parent = nullptr);
    void load(const NMStringMap &data) override;
    void write(NMStringMap &data) const override;

protected:
    QList<Field> fields() const override;

private:
    QComboBox *m_congestion, *m_relay;
    QCheckBox *m_zeroRtt;
    QLabel *m_zeroRttWarning;
    QLineEdit *m_heartbeat;
    QList<QLabel *> m_labels;
};

class TuicWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit TuicWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                        const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/sb"));
};

QList<PnvPromptSecret> tuicPromptSecrets();
