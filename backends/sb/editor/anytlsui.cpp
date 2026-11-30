// SPDX-License-Identifier: MIT
// The AnyTLS editor plugin (8.16), as the Hysteria2 one (6.3). plasma-nm's stock import loads every VPN plugin, so the plugin itself does
// nothing until asked for a widget, and it declines import and export.
#include "vpnuiplugin.h"

#include "anytlswidget.h"

class AnytlsUiPlugin : public VpnUiPlugin
{
    Q_OBJECT
public:
    using VpnUiPlugin::VpnUiPlugin;

    SettingWidget *widget(const NetworkManager::VpnSetting::Ptr &setting, QWidget *parent) override
    {
        return new AnytlsWidget(setting, parent);
    }

    SettingWidget *askUser(const NetworkManager::VpnSetting::Ptr &setting, const QStringList &hints, QWidget *parent) override
    {
        return new PnvAuthWidget(setting, hints, anytlsPromptSecrets(), parent);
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

K_PLUGIN_CLASS_WITH_JSON(AnytlsUiPlugin, "plasmanetworkmanagement_pnv_anytlsui.json")

#include "anytlsui.moc"
