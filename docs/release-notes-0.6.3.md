# Release notes for 0.6.3

The text of the 0.6.3 release on GitHub, English first, then Russian.

---

A fix for UDP leaving past the tunnel and for lost DNS answers. Upgrade, then reconnect your VPN.

**What was wrong**
- **UDP could go past the tunnel**, with the kill switch on too, in “All except Russian sites” and “Only blocked
  sites” with every protocol but AmneziaWG. When a program got a source port that another had just used for a site that
  goes directly, its UDP went directly as well, for up to five minutes. TCP was not affected, and DNS never left past
  the tunnel: such queries were lost instead. “All traffic through the VPN” did not leak.
- **DNS answers were lost** on a computer with many UDP connections, for instance one that starts containers often. With
  VLESS this happened in every mode.

**What changes for you**
- **“All except Russian sites”** sends only TCP directly. Browsers open Russian sites over TCP instead of HTTP/3; other
  UDP to Russian addresses and to the direct sites of your lists, a game or a call for instance, now goes through the
  VPN. AmneziaWG works as before.
- **“Only blocked sites”** still sends UDP directly. One case remains there: UDP other than DNS and HTTP/3 to a blocked
  address may go directly if its source port was just used for a site that goes directly.
- **Containers** get their answers through the VPN with **Allow the local network while blocked** off too.
- **An upgrade from before 0.6.2** with a VLESS connection up now stops before anything is unpacked: disconnect it and
  upgrade again.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then disconnect and connect your VPN: a connection that is up keeps
the old behaviour until then. From a release before 0.6.2, disconnect your VLESS connections first.

| Package | Core |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.11 |
| `plasma-nm-vpn-xray` | Xray 26.12.22 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261221, awg from amneziawg-tools v3.1.20260812 |

**Licenses:** as in 0.6.0. sing-box's sources with the Go dependencies are `sing-box-1.14.11-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Исправлены уход UDP мимо туннеля и потеря ответов DNS. Обновитесь и переподключите VPN.

**Что было не так**
- **UDP мог уйти мимо туннеля**, в том числе при включённом kill switch, в режимах «Всё, кроме российских сайтов» и
  «Только заблокированное» у всех протоколов, кроме AmneziaWG. Если программе доставался порт, с которого другая только
  что обращалась к сайту, идущему напрямую, её UDP до пяти минут тоже шёл напрямую. TCP это не касалось, и DNS мимо
  туннеля не уходил: такие запросы терялись. В режиме «Весь трафик через VPN» утечки не было.
- **Терялись ответы DNS** на компьютере, где много соединений UDP, например где часто запускаются контейнеры. С VLESS
  это происходило в любом режиме.

**Что меняется для вас**
- **«Всё, кроме российских сайтов»** пускает напрямую только TCP. Браузеры открывают российские сайты по TCP, а не по
  HTTP/3; остальной UDP к российским адресам и к прямым сайтам ваших списков, например игра или звонок, теперь идёт
  через VPN. AmneziaWG работает как раньше.
- **«Только заблокированное»** по-прежнему пускает UDP напрямую. Один случай там остаётся: UDP к заблокированному
  адресу, кроме DNS и HTTP/3, может уйти напрямую, если с того же порта только что обращались к сайту, идущему напрямую.
- **Контейнеры** получают ответы через VPN и при выключенном **Разрешить локальную сеть во время блокировки**.
- **Обновление с выпуска до 0.6.2** при поднятом подключении VLESS теперь останавливается до распаковки пакетов:
  отключите его и обновитесь снова.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем отключите и снова подключите VPN: поднятое подключение до
этого работает по-старому. С выпуска до 0.6.2 сначала отключите подключения VLESS.

| Пакет | Ядро |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.11 |
| `plasma-nm-vpn-xray` | Xray 26.12.22 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261221, awg из amneziawg-tools v3.1.20260812 |

**Лицензии:** как в 0.6.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.11-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
