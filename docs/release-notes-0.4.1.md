# Release notes for 0.4.1

The text of the 0.4.1 release on GitHub (10.31), English first, then Russian.

---

A fix for the latency measurement, and sing-box 1.14.8.

**What changes for you**
- **Measure Latency** in VPN Subscriptions no longer measures while a connection of yours routes by a mode (“All except Russian sites” or “Only blocked sites”). In 0.4.0 it did, and those probes went past the VPN, directly to the servers, so your provider could see which servers you tested. The module now says why it does not measure: choose “All traffic through the VPN” for that connection, or disconnect it, to measure. With all traffic through the VPN the measurement goes through it; with no connection up it goes directly, as before. Measuring through a connection that routes by a mode comes in 0.5.0.
- **sing-box 1.14.8** in `plasma-nm-vpn-sb` (upstream fixes). Your connections keep working; those that are up restart their core at the next reconnect.

**Upgrading:** `sudo apt update && sudo apt upgrade`. Connections may stay up. Log out and back in afterwards, so that VPN Subscriptions and its service are the new ones.

| Package | Core |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.8 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg from amneziawg-tools v3.1.20260812 |

**Licenses:** as in 0.4.0. sing-box's sources with the Go dependencies are `sing-box-1.14.8-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Исправление замера задержки и sing-box 1.14.8.

**Что меняется для вас**
- **Измерить задержку** в VPN-подписках больше не выполняет замер, пока ваше подключение маршрутизирует по режиму («Всё, кроме российских сайтов» или «Только заблокированное»). В 0.4.0 замер выполнялся, и такие пробы шли мимо VPN, напрямую к серверам, так что провайдер мог видеть, какие серверы вы проверяли. Теперь модуль объясняет, почему не измеряет: чтобы измерить, выберите для этого подключения «Весь трафик через VPN» или отключите его. Когда весь трафик идёт через VPN, замер идёт через него; если ни одного подключения нет — напрямую, как и раньше. Замер через подключение с режимом маршрутизации появится в 0.5.0.
- **sing-box 1.14.8** в `plasma-nm-vpn-sb` (исправления из апстрима). Подключения продолжают работать; у поднятых ядро обновится при следующем переподключении.

**Обновление:** `sudo apt update && sudo apt upgrade`. Подключения могут оставаться поднятыми. Затем выйдите из сеанса и войдите снова, чтобы VPN-подписки и их служба были новыми.

| Пакет | Ядро |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.8 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg из amneziawg-tools v3.1.20260812 |

**Лицензии:** как в 0.4.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.8-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
