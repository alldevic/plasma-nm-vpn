// SPDX-License-Identifier: MIT
// The AnyTLS editor (8.16): the shared blocks, TLS with the sing-box fingerprint list of plasma-nm-vpn-sb (8.12).
#pragma once

#include "pnv-editor.h"

class AnytlsWidget : public PnvEditorWidget
{
    Q_OBJECT
public:
    // dataDir: the package's value lists and allowlists; tests pass the source tree's.
    explicit AnytlsWidget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent = nullptr,
                          const QString &dataDir = QStringLiteral(PNV_SHARE_DIR "/sb"));
};

QList<PnvPromptSecret> anytlsPromptSecrets();
