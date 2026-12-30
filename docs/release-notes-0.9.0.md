# Release notes for 0.9.0

The text of the 0.9.0 release on GitHub, English first, then Russian.

---

A page that tells you which way your traffic goes, a VPN that knows your networks, and a command for one program.

**System Settings → VPN** (it was VPN Subscriptions) now has three tabs.
- **Networks**: choose the VPN that connects by itself, a subscription's or your own, and the networks where it does not.
  When you arrive in such a network, a VPN that came up by itself is disconnected; one you connected stays.
- **Check**: whether the tunnel works, which way a site or an address goes and by which rule, and, on a button, the address
  others see (Cloudflare is asked, through the VPN). **Copy Report** makes a report for an issue without names, addresses
  and passwords.

**nmvpn**: `nmvpn curl https://example.org` runs a program through the VPN, `nmvpn --direct ssh host` past it, whatever the
mode. Turn on **Let nmvpn send programs through the VPN or past it** in the connection's settings first; it is off by
default.

**Fixed**
- A subscription's VPN went down each time the computer changed networks. Now it stays connected.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then log out and back in and reconnect your VPN. From a release
before 0.7.0, disconnect every plasma-nm-vpn connection first and use `sudo apt full-upgrade`. Upgrades are tested from
0.8.1 and 0.7.0.
- The empty packages `plasma-nm-vpn-common`, `-sb`, `-xray` and `-amneziawg` are not published any more: `sudo apt purge`
  them if you still have them.
- 0.8.1 and older refuse a connection with the nmvpn setting on: turn it off before going back.
- **At system start** moved from a subscription's **Servers** tab to **Networks**; your choice is kept.

| Core | Version |
|---|---|
| sing-box | 1.14.12 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg from amneziawg-tools | v3.1.20260812 |

**Licenses:** as in 0.8.1. sing-box's sources with the Go dependencies are `sing-box-1.14.12-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Страница, которая показывает, каким путём идёт ваш трафик, VPN, который знает ваши сети, и команда для одной программы.

**Параметры системы → VPN** (раньше «VPN-подписки»): теперь три вкладки.
- **Сети**: выберите VPN, который подключается сам, из подписки или свой, и сети, где он этого не делает. Когда вы
  приходите в такую сеть, VPN, поднявшийся сам, отключается, а подключённый вами остаётся.
- **Проверка**: работает ли туннель, каким путём и по какому правилу идёт сайт или адрес, а по кнопке — адрес, который
  видят другие (спрашивается у Cloudflare через VPN). **Скопировать отчёт** готовит отчёт для сообщения об ошибке без
  имён, адресов и паролей.

**nmvpn**: `nmvpn curl https://example.org` запускает программу через VPN, `nmvpn --direct ssh host` — мимо него, каким бы
ни был режим. Сначала включите в настройках подключения **Позволить nmvpn пускать программы через VPN или мимо него**; по
умолчанию выключено.

**Исправлено**
- VPN из подписки отключался при каждой смене сети. Теперь он остаётся подключённым.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем выйдите из сеанса, войдите снова и переподключите VPN. С
выпуска до 0.7.0 сначала отключите все подключения plasma-nm-vpn и выполните `sudo apt full-upgrade`. Обновление
проверяется с 0.8.1 и 0.7.0.
- Пустые пакеты `plasma-nm-vpn-common`, `-sb`, `-xray` и `-amneziawg` больше не публикуются: если они ещё стоят, удалите
  их через `sudo apt purge`.
- 0.8.1 и старше отказываются от подключения с включённой настройкой nmvpn: выключите её перед откатом.
- **При старте системы** переехало с вкладки подписки **Серверы** на **Сети**; ваш выбор сохраняется.

| Ядро | Версия |
|---|---|
| sing-box | 1.14.12 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg из amneziawg-tools | v3.1.20260812 |

**Лицензии:** как в 0.8.1. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.12-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
