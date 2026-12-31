# Release notes for 0.10.0

The text of the 0.10.0 release on GitHub, English first, then Russian.

---

A small release: answers in the terminal, and a warning before a subscription's traffic runs out.

- `nmvpn --status` says which VPN is up, in which mode, and whether a kill switch blocks the traffic. Its exit status is
  for scripts: 0 with a VPN up, 1 without one, 2 when a kill switch blocks the traffic then.
- `nmvpn --check example.org` says which way a site or an address goes and by which rule, as the **Check** tab does.
- `man nmvpn`, and completion for bash and zsh.
- A notification when 80% and then 95% of a subscription's traffic is used, if the provider reports it.

**Fixed**
- After you renewed a subscription, its next end came without a notification.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then log out and back in and reconnect your VPN. From a release
before 0.7.0, disconnect every plasma-nm-vpn connection first and use `sudo apt full-upgrade`. Upgrades are tested from
0.9.0 and 0.8.1. Connections need no change, and 0.9.0 reads them if you go back.

| Core | Version |
|---|---|
| sing-box | 1.14.12 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg from amneziawg-tools | v3.1.20260812 |

**Licenses:** as in 0.9.0. sing-box's sources with the Go dependencies are `sing-box-1.14.12-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Небольшой выпуск: ответы в терминале и предупреждение, пока трафик подписки не кончился.

- `nmvpn --status` показывает, какой VPN поднят, в каком режиме и не блокирует ли трафик kill switch. Код возврата
  пригодится в скриптах: 0 — VPN поднят, 1 — нет, 2 — нет, и трафик блокирует kill switch.
- `nmvpn --check example.org` показывает, каким путём и по какому правилу идёт сайт или адрес, как вкладка **Проверка**.
- `man nmvpn` и автодополнение для bash и zsh.
- Уведомление, когда израсходовано 80%, а затем 95% трафика подписки, если провайдер его сообщает.

**Исправлено**
- После продления подписки о следующем её окончании уведомление не приходило.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем выйдите из сеанса, войдите снова и переподключите VPN. С
выпуска до 0.7.0 сначала отключите все подключения plasma-nm-vpn и выполните `sudo apt full-upgrade`. Обновление
проверяется с 0.9.0 и 0.8.1. Подключения менять не нужно, и 0.9.0 прочитает их, если вы вернётесь.

| Ядро | Версия |
|---|---|
| sing-box | 1.14.12 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg из amneziawg-tools | v3.1.20260812 |

**Лицензии:** как в 0.9.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.12-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
