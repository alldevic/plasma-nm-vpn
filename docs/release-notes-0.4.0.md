# Release notes for 0.4.0

The text of the 0.4.0 release on GitHub (10.26), English first, then Russian. 10.28 copies it into the release.

---

NetworkManager VPN plugins and KDE Plasma editors for nine censorship-resistant protocols, now with VMess, VLESS over
TLS and more transports, domain rules for AmneziaWG, applications that go around the VPN, latency on demand, and your
lists on another computer.

**What changes for your connections**
- **AmneziaWG connections with a routing mode** now also route by name, with no change on your side: a blocked service
  at a Russian address goes through the VPN, and the domains of your lists count. The connection answers the system's
  DNS itself and asks the profile's DNS servers through the VPN, so these servers must answer from the VPN server's
  side. A browser's own DNS over HTTPS goes through the VPN, and the sites it finds that way are routed by address
  only.
- **“VLESS XHTTP Reality”** in the list of VPN types is now called **“VLESS”**; existing profiles are unchanged.
- Everything else keeps working as it did in 0.3.0.

| Protocol | Package | Core |
|---|---|---|
| Hysteria2 (Salamander obfuscation, port hopping) | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| TUIC v5 | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| AnyTLS | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| ShadowTLS v3 with Shadowsocks | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| Trojan over TCP, WebSocket or gRPC, with TLS or Reality | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| Shadowsocks, 2022 and AEAD methods | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| **VMess** over TCP, WebSocket, gRPC or HTTPUpgrade, with TLS or without (new) | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| VLESS with Reality over XHTTP (with VLESS Encryption), TCP with Vision or **gRPC**; **with TLS over XHTTP, WebSocket, gRPC or HTTPUpgrade** (new) | `plasma-nm-vpn-xray` | Xray 26.11.9 |
| AmneziaWG 3.1 | `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg from amneziawg-tools v3.1.20260812 |

**What is new**
- **VMess and VLESS over TLS**, from links, client configurations and subscriptions: most servers of the common panels
  that 0.3.0 skipped now become connections. A VLESS server with a certificate of its own needs its SHA-256 (a link's
  `pcs` fills it); Xray cannot skip the check, and a link that turns it off is refused.
- **Domain rules for AmneziaWG**: in both routing modes, and for the domains of your lists, through a small resolver
  of each connection that runs without privileges.
- **Applications that go directly**: in a list that goes directly, check applications (type to search, Space to
  choose). They go around the VPN in every mode, also with “All traffic through the VPN”, while their DNS queries
  still go through it. This works on a connection for you alone (uncheck **All users may connect** on its **General**
  tab); it is a convenience, not a security boundary.
- **Latency on demand**: **Measure Latency** in VPN Subscriptions times a short query through each server, only when
  you press it; the **Latency** column sorts by it. Nothing switches servers by itself.
- **Your lists on another computer**: **Export…** and **Import…** in **Edit Lists…**; import shows what the file
  changes, and asks to confirm when it sends more past the VPN than the Russian list may.
- **New states, shown in the connection's details and as a notification**: domain rules off (the resolver failed),
  too many addresses for them, no DNS queries seen, and applications ignored on a connection for all users.
- Accessibility: Tab now leaves multi-line fields, so the lists dialog and the forms are reachable by keyboard to the
  end.

**Install:** download `plasma-nm-vpn-archive-keyring_0.4.0_all.deb` below, then:

```
sudo apt install ./plasma-nm-vpn-archive-keyring_0.4.0_all.deb
sudo apt update
sudo apt install plasma-nm-vpn
```

Then log out and back in.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then **log out and back in before you edit a profile or a
subscription**; until then VPN Subscriptions asks you to. From 0.3.0 and 0.2.0 connections may stay up. **From 0.1.0,
disconnect every plasma-nm-vpn connection first**: while one is up, the upgrade stops and says so.

**Going back to 0.3.0** is not supported but keeps you safe: 0.3.0 refuses, with “The profile is from a newer version
of plasma-nm-vpn”, VMess, VLESS over TLS, gRPC, WebSocket or HTTPUpgrade, AmneziaWG profiles with domains of your
lists, every profile with applications in its lists, and your lists file once it holds applications. The rest connects
as before. Do not edit connections in 0.3.0's editors: they drop what they do not know.

See the [README](https://github.com/alldevic/plasma-nm-vpn#readme) ([Russian](https://github.com/alldevic/plasma-nm-vpn/blob/master/README.ru.md))
for how-tos (one application around the VPN, no internet with AmneziaWG, an application that does not follow its
setting), every network request the packages make, and troubleshooting.

**Known limitations:**
- Applications count when Plasma starts them (menu, launcher, autostart); a program started from a terminal, a
  Flatpak and a D-Bus-activated service follow the mode.
- Subscriptions are per user. System-wide subscriptions, an automatic choice of server, applications forced through
  the VPN, encrypted (age) subscriptions and the AmneziaWG kernel module come later; VLESS over TCP with TLS is not
  supported.
- On Debian forky and sid, plasma-nm 6.7.4 may ask for a password that is already stored, for example right after a
  new profile is saved. Log out and back in, or run `systemctl --user restart plasma-kded6`
  ([#6](https://github.com/alldevic/plasma-nm-vpn/issues/6)).

**Licenses:** the project is MIT. The packages ship the cores unchanged: sing-box (GPL-3.0-or-later; its sources with
the Go dependencies are `sing-box-1.14.7-source.tar.xz` below), Xray (MPL-2.0), amneziawg-go (MIT) and awg (GPL-2.0;
sources in `amneziawg-tools-3.1.20260812-source.tar.xz` below). The routing lists are third-party data (GPL-3.0),
downloaded at run time and not part of the packages. This project is not associated with sing-box.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

VPN-плагины NetworkManager и редакторы KDE Plasma для девяти протоколов, устойчивых к блокировкам, теперь с VMess,
VLESS поверх TLS и других транспортов, правилами по доменам для AmneziaWG, приложениями мимо VPN, замером задержки по
запросу и переносом ваших списков на другой компьютер.

**Что меняется для ваших подключений**
- **Подключения AmneziaWG с режимом маршрутизации** теперь учитывают и имена, без изменений с вашей стороны:
  заблокированный сервис на российском адресе идёт через VPN, а домены ваших списков работают. Подключение само
  отвечает на DNS-запросы системы и спрашивает DNS-серверы профиля через VPN, поэтому они должны отвечать со стороны
  VPN-сервера. Собственный DNS over HTTPS браузера идёт через VPN, а сайты, найденные так, маршрутизируются только
  по адресам.
- **«VLESS XHTTP Reality»** в списке типов VPN теперь называется **«VLESS»**; существующие профили не меняются.
- Всё остальное работает как в 0.3.0.

| Протокол | Пакет | Ядро |
|---|---|---|
| Hysteria2 (обфускация Salamander, port hopping) | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| TUIC v5 | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| AnyTLS | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| ShadowTLS v3 с Shadowsocks | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| Trojan поверх TCP, WebSocket или gRPC, с TLS или Reality | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| Shadowsocks, методы 2022 и AEAD | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| **VMess** поверх TCP, WebSocket, gRPC или HTTPUpgrade, с TLS или без (новое) | `plasma-nm-vpn-sb` | sing-box 1.14.7 |
| VLESS с Reality поверх XHTTP (с VLESS Encryption), TCP с Vision или **gRPC**; **с TLS поверх XHTTP, WebSocket, gRPC или HTTPUpgrade** (новое) | `plasma-nm-vpn-xray` | Xray 26.11.9 |
| AmneziaWG 3.1 | `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg из amneziawg-tools v3.1.20260812 |

**Что нового**
- **VMess и VLESS поверх TLS** — из ссылок, клиентских конфигураций и подписок: большинство серверов распространённых
  панелей, которые 0.3.0 пропускала, теперь становятся подключениями. Для сервера VLESS с собственным сертификатом
  нужен его SHA-256 (его заполняет `pcs` из ссылки); Xray не умеет пропускать проверку, и ссылка, которая её
  выключает, отклоняется.
- **Правила по доменам для AmneziaWG**: в обоих режимах маршрутизации и для доменов ваших списков, через небольшой
  резолвер каждого подключения, работающий без привилегий.
- **Приложения напрямую**: в списке, который идёт напрямую, отметьте приложения (поиск по вводу, выбор пробелом). Они
  идут мимо VPN в любом режиме, в том числе с «Весь трафик через VPN», а их DNS-запросы по-прежнему идут через него.
  Это работает на подключении только для вас (снимите **Все пользователи могут подключаться** на вкладке **Общие**);
  это удобство, а не граница безопасности.
- **Задержка по запросу**: **Измерить задержку** в VPN-подписках замеряет короткий запрос через каждый сервер, только
  по нажатию; по столбцу **Задержка** можно сортировать. Сервер сам по себе не переключается.
- **Ваши списки на другом компьютере**: **Экспорт…** и **Импорт…** в **Изменить списки…**; импорт показывает, что файл
  изменит, и просит подтвердить, если он пускает мимо VPN больше, чем российский список.
- **Новые состояния — в сведениях о подключении и уведомлением**: правила по доменам выключены (сбой резолвера),
  для них слишком много адресов, DNS-запросов не видно, приложения не учитываются на подключении для всех.
- Доступность: Tab теперь выходит из многострочных полей, так что диалог списков и формы проходятся с клавиатуры до
  конца.

**Установка:** скачайте `plasma-nm-vpn-archive-keyring_0.4.0_all.deb` ниже, затем:

```
sudo apt install ./plasma-nm-vpn-archive-keyring_0.4.0_all.deb
sudo apt update
sudo apt install plasma-nm-vpn
```

После этого выйдите из сеанса и войдите снова.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем **выйдите из сеанса и войдите снова, прежде чем править
профили или подписки**; до этого VPN-подписки попросят об этом. С 0.3.0 и 0.2.0 подключения могут оставаться поднятыми.
**С 0.1.0 сначала отключите все подключения plasma-nm-vpn**: пока хоть одно поднято, обновление останавливается и
говорит об этом.

**Возврат на 0.3.0** не поддерживается, но остаётся безопасным: 0.3.0 откажется с сообщением «Профиль создан более
новой версией plasma-nm-vpn» от VMess, VLESS поверх TLS, gRPC, WebSocket или HTTPUpgrade, от профилей AmneziaWG с
доменами ваших списков, от всех профилей с приложениями в списках и от файла ваших списков, если в нём есть
приложения. Остальное подключается как раньше. Не правьте подключения в редакторах 0.3.0: они теряют то, чего не знают.

Подробнее — в [README](https://github.com/alldevic/plasma-nm-vpn/blob/master/README.ru.md)
([английский](https://github.com/alldevic/plasma-nm-vpn#readme)): как пустить одно приложение мимо VPN, что делать,
если с AmneziaWG нет интернета, и если приложение не следует своей настройке; все сетевые обращения пакетов;
диагностика.

**Известные ограничения:**
- Приложения учитываются, когда их запускает Plasma (меню, панель запуска, автозапуск); программа, запущенная из
  терминала, Flatpak и служба, запущенная через D-Bus, идут по режиму.
- Подписки — для каждого пользователя свои. Подписки для всей системы, автоматический выбор сервера, приложения
  принудительно через VPN, зашифрованные (age) подписки и модуль ядра AmneziaWG будут позже; VLESS поверх TCP с TLS
  не поддерживается.
- В Debian forky и sid plasma-nm 6.7.4 может спросить уже сохранённый пароль, например сразу после сохранения нового
  профиля. Выйдите из сеанса и войдите снова или выполните `systemctl --user restart plasma-kded6`
  ([#6](https://github.com/alldevic/plasma-nm-vpn/issues/6)).

**Лицензии:** проект под MIT. Пакеты содержат ядра без изменений: sing-box (GPL-3.0-or-later; исходники вместе с
зависимостями Go — `sing-box-1.14.7-source.tar.xz` ниже), Xray (MPL-2.0), amneziawg-go (MIT) и awg (GPL-2.0; исходники
в `amneziawg-tools-3.1.20260812-source.tar.xz` ниже). Списки маршрутизации — сторонние данные (GPL-3.0), загружаются
во время работы и не входят в пакеты. Проект не связан с sing-box.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
