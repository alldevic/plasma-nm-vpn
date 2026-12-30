// SPDX-License-Identifier: MIT
#pragma once

#include <QHash>
#include <QString>

#include "pnv-profile.h"

inline QString pnvProtocolName(const QString &service)
{
    static const QHash<QString, QString> names{{QStringLiteral(PNV_SERVICE_HYSTERIA2), QStringLiteral("Hysteria2")},
                                               {QStringLiteral(PNV_SERVICE_VLESS), QStringLiteral("VLESS")},
                                               {QStringLiteral(PNV_SERVICE_AMNEZIAWG), QStringLiteral("AmneziaWG")},
                                               {QStringLiteral(PNV_SERVICE_TUIC), QStringLiteral("TUIC")},
                                               {QStringLiteral(PNV_SERVICE_ANYTLS), QStringLiteral("AnyTLS")},
                                               {QStringLiteral(PNV_SERVICE_SHADOWTLS), QStringLiteral("ShadowTLS")},
                                               {QStringLiteral(PNV_SERVICE_TROJAN), QStringLiteral("Trojan")},
                                               {QStringLiteral(PNV_SERVICE_SHADOWSOCKS), QStringLiteral("Shadowsocks")},
                                               {QStringLiteral(PNV_SERVICE_VMESS), QStringLiteral("VMess")}};
    return names.value(service, service);
}
