// SPDX-License-Identifier: MIT
// The ShadowTLS editor plugin (8.16), as the Hysteria2 one (6.3). plasma-nm's stock import loads every VPN plugin, so the plugin itself does
// nothing until asked for a widget, and it declines import and export.
#include "vpnuiplugin.h"

#include "shadowtlswidget.h"

class ShadowtlsUiPlugin : public VpnUiPlugin
{
    Q_OBJECT
public:
    using VpnUiPlugin::VpnUiPlugin;

    SettingWidget *widget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent) override
    {
        return new ShadowtlsWidget(setting, parent);
    }

    SettingWidget *askUser(const NetworkManager::VpnSetting::Ptr &setting, const QStringList &hints, QWidget *parent) override
    {
        return new PnvAuthWidget(setting, hints, shadowtlsPromptSecrets(), parent);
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

K_PLUGIN_CLASS_WITH_JSON(ShadowtlsUiPlugin, "plasmanetworkmanagement_pnv_shadowtlsui.json")

#include "shadowtlsui.moc"
