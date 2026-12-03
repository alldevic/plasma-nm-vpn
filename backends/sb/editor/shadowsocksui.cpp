// SPDX-License-Identifier: MIT
// The Shadowsocks editor plugin (9.16b), as the Hysteria2 one (6.3). plasma-nm's stock import loads every VPN plugin, so the plugin itself does
// nothing until asked for a widget, and it declines import and export.
#include "vpnuiplugin.h"

#include "shadowsockswidget.h"

class ShadowsocksUiPlugin : public VpnUiPlugin
{
    Q_OBJECT
public:
    using VpnUiPlugin::VpnUiPlugin;

    SettingWidget *widget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent) override
    {
        return new ShadowsocksWidget(setting, parent);
    }

    SettingWidget *askUser(const NetworkManager::VpnSetting::Ptr &setting, const QStringList &hints, QWidget *parent) override
    {
        return new PnvAuthWidget(setting, hints, shadowsocksPromptSecrets(), parent);
    }

    QString suggestedFileName(const NetworkManager::ConnectionSettings::Ptr &) const override
    {
        return {};
    }

    QStringList supportedFileExtensions() const override
    {
        return {};
    }
};

K_PLUGIN_CLASS_WITH_JSON(ShadowsocksUiPlugin, "plasmanetworkmanagement_pnv_shadowsocksui.json")

#include "shadowsocksui.moc"
