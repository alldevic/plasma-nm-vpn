# Release notes for 0.5.0

The text of the 0.5.0 release on GitHub (11.22), English first, then Russian. 11.24 copies it into the release.

---

NetworkManager VPN plugins and KDE Plasma editors for nine censorship-resistant protocols, now with applications sent
only through the VPN, the next server offered when one fails, and an automatic server choice for a subscription.

**What changes for your connections**
- Nothing new turns on by itself: your connections, lists and subscriptions work as they did in 0.4.x.
- **Measure Latency** in VPN Subscriptions measures through a connection of yours that routes by a mode, instead of
  refusing as 0.4.1 did; nothing of it goes past the VPN. Hysteria2 and TUIC servers are measured only through a
  connection other than VLESS.
- When a subscription's connection fails, a notification may offer the next of the servers you chose; it connects
  only if you press **Connect**.

| Package | Core |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.8 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg from amneziawg-tools v3.1.20260812 |

**What is new**
- **Applications through the VPN**: in a list that goes through the VPN, check applications (type to search, Space to
  choose). With “Only blocked sites” or “All except Russian sites” they reach every site only through the VPN, while
  the rest of the computer follows the mode: a messenger, or a browser profile of its own. This works on a connection
  for you alone (uncheck **All users may connect** on its **General** tab). Like the kill switch: your own disconnect
  releases them; if the VPN gives up, they stay blocked with the kill switch's block until you connect again or press
  Clear, and go directly without it (the form says so). Not covered: programs started from a terminal, D-Bus services,
  an instance started before Connect (restart it), Flatpak applications (the lists dialog shows them as not
  available). How to check: a listed browser shows the VPN server's address.
- **The next server, offered**: when a subscription's connection fails (not when you disconnect it), one notification
  names the next of the servers you chose with the same settings; **Connect** connects it, nothing connects by itself.
  Under a kill switch block it asks to **Clear and Connect** when the server has a name.
- **The server in use**: VPN Subscriptions marks the server whose connection is up.
- **The automatic server choice**, off by default: **Choose the server automatically** makes one connection,
  “<subscription> (auto)”, whose server the updater keeps on the best of your checked servers of its protocol. Every
  three hours they are measured, only through a VPN connection of yours, never directly; it switches only when another
  is clearly better or its own failed, never while the connection is connecting, connected or blocked, and never
  touches your other connections or the connection's own settings.
- **Security**: latency probes run in a sandbox of their own that systemd starts, which reaches only the session's
  local proxy; the subscription fetch service can no longer reach systemd or the system bus. An independent review of
  everything new is in docs/design.md.

**Install:** download `plasma-nm-vpn-archive-keyring_0.5.0_all.deb` below, then:

```
sudo apt install ./plasma-nm-vpn-archive-keyring_0.5.0_all.deb
sudo apt update
sudo apt install plasma-nm-vpn
```

Then log out and back in.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then **log out and back in before you edit a profile, your lists
or a subscription**. From 0.4.x connections may stay up. **From 0.3.0 or older, disconnect every plasma-nm-vpn
connection first**: while one is up, the upgrade stops and says so.

**Going back to 0.4.x** is not supported but keeps you safe: 0.4.x refuses, with “The profile is from a newer version
of plasma-nm-vpn”, every profile that sends applications through the VPN, and your lists file once a list through the
VPN holds applications. Disconnect such connections first; otherwise going back disconnects them, and their
applications then follow the mode. The automatic choice stops: “(auto)” stays a plain connection. Do not edit
connections in 0.4.x's editors.

See the [README](https://github.com/alldevic/plasma-nm-vpn#readme) ([Russian](https://github.com/alldevic/plasma-nm-vpn/blob/master/README.ru.md))
for how-tos, every network request the packages make, and troubleshooting.

**Known limitations:**
- Chromium is followed into the scope its browser process moves to. Browsers from their vendors (Google Chrome, Yandex
  Browser and others) and Electron applications are not checked yet: if one moves itself under another name, it
  follows the mode. Check a listed browser by the address it shows.
- An editor cannot tell which connection it edits: “(auto)”'s editor names the subscription, and its **Detach**
  detaches the subscription's connection to the same server. Turn the choice off instead.
- System-wide subscriptions, encrypted (age) subscriptions and the AmneziaWG kernel module come later; VLESS over TCP
  with TLS is not supported.

**Licenses:** the project is MIT. The packages ship the cores unchanged: sing-box (GPL-3.0-or-later; its sources with
the Go dependencies are `sing-box-1.14.8-source.tar.xz` below), Xray (MPL-2.0), amneziawg-go (MIT) and awg (GPL-2.0;
sources in `amneziawg-tools-3.1.20260812-source.tar.xz` below). The routing lists are third-party data (GPL-3.0),
downloaded at run time and not part of the packages. This project is not associated with sing-box.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Плагины VPN для NetworkManager и редакторы KDE Plasma для девяти протоколов обхода блокировок, теперь с приложениями,
которые идут только через VPN, предложением следующего сервера, когда один не работает, и автоматическим выбором
сервера подписки.

**Что меняется для ваших подключений**
- Ничего нового само не включается: подключения, списки и подписки работают, как в 0.4.x.
- **Измерить задержку** в VPN-подписках измеряет через ваше подключение, которое маршрутизирует по режиму, а не
  отказывает, как 0.4.1; ничего не идёт мимо VPN. Серверы Hysteria2 и TUIC измеряются только через подключение не
  VLESS.
- Когда подключение подписки не удаётся, уведомление может предложить следующий из выбранных вами серверов; он
  подключается, только если нажать **Подключиться**.

| Пакет | Ядро |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.8 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg из amneziawg-tools v3.1.20260812 |

**Что нового**
- **Приложения через VPN**: в списке, который идёт через VPN, отметьте приложения (поиск по вводу, выбор пробелом). В
  режимах «Только заблокированное» и «Всё, кроме российских сайтов» они ходят на любые сайты только через VPN, а
  остальной компьютер — по режиму: мессенджер или отдельный профиль браузера. Работает у подключения только для вас
  (снимите **Все пользователи могут подключаться** на вкладке **Общие**). Как у kill switch: ваше собственное
  отключение отпускает их; если VPN не восстановится, они остаются заблокированы блокировкой kill switch, пока вы снова
  не подключитесь или не нажмёте «Снять», а без неё идут напрямую (форма об этом говорит). Не охватываются: программы
  из терминала, службы D-Bus, экземпляр, запущенный до подключения (перезапустите его), приложения Flatpak (диалог
  списков показывает их как недоступные). Как проверить: браузер из списка показывает адрес VPN-сервера.
- **Следующий сервер — предложением**: когда подключение подписки не удаётся (не когда вы отключаете его сами),
  одно уведомление называет следующий из выбранных вами серверов с теми же настройками; **Подключиться** подключает
  его, само ничего не подключается. Под блокировкой kill switch оно просит **Снять и подключиться**, если у сервера
  имя.
- **Используемый сервер**: VPN-подписки отмечают сервер, чьё подключение поднято.
- **Автоматический выбор сервера**, по умолчанию выключен: **Выбирать сервер автоматически** создаёт одно
  подключение, «<подписка> (авто)», сервер которого апдейтер держит на лучшем из отмеченных вами серверов его
  протокола. Каждые три часа они измеряются только через ваше VPN-подключение, никогда напрямую; сервер меняется,
  только если другой заметно лучше или свой не ответил, никогда пока подключение поднимается, поднято или
  заблокировано, и никогда не трогает другие ваши подключения и собственные настройки этого.
- **Безопасность**: замеры задержки идут в собственной песочнице, которую запускает systemd и которая достаёт только
  до локального прокси сеанса; служба загрузки подписок больше не может обратиться к systemd и системной шине.
  Независимый разбор всего нового — в docs/design.md.

**Установка:** скачайте `plasma-nm-vpn-archive-keyring_0.5.0_all.deb` ниже, затем:

```
sudo apt install ./plasma-nm-vpn-archive-keyring_0.5.0_all.deb
sudo apt update
sudo apt install plasma-nm-vpn
```

Затем выйдите из сеанса и войдите снова.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем **выйдите из сеанса и войдите снова, прежде чем править
профили, списки или подписки**. С 0.4.x подключения могут оставаться поднятыми. **С 0.3.0 и старше сначала отключите
все подключения plasma-nm-vpn**: пока хоть одно поднято, обновление останавливается и сообщает об этом.

**Возврат на 0.4.x** не поддерживается, но безопасен: 0.4.x откажется с сообщением «Профиль создан более новой версией
plasma-nm-vpn» от всех профилей, которые отправляют приложения через VPN, и от файла ваших списков, если в списке через
VPN есть приложения. Сначала отключите такие подключения; иначе возврат отключит их сам, и их приложения пойдут по
режиму. Автоматический выбор останавливается: «(авто)» остаётся обычным подключением. Не правьте подключения в
редакторах 0.4.x.

В [README](https://github.com/alldevic/plasma-nm-vpn/blob/master/README.ru.md) ([на английском](https://github.com/alldevic/plasma-nm-vpn#readme)) —
инструкции, все сетевые обращения пакетов и решение проблем.

**Известные ограничения:**
- Chromium отслеживается и в юните, куда переходит его процесс браузера. Браузеры от их производителей (Google Chrome,
  Яндекс Браузер и другие) и приложения на Electron пока не проверены: если такое приложение переходит под другое имя,
  оно идёт по режиму. Проверьте браузер из списка по адресу, который он показывает.
- Редактор не знает, какое подключение он открыл: у «(авто)» он называет подписку, и **Отсоединить** отсоединяет
  подключение подписки к тому же серверу. Вместо этого выключите выбор.
- Подписки для всей системы, зашифрованные (age) подписки и модуль ядра AmneziaWG — позже; VLESS поверх TCP с TLS не
  поддерживается.

**Лицензии:** проект под MIT. Пакеты содержат ядра без изменений: sing-box (GPL-3.0-or-later; его исходники вместе с
зависимостями Go — `sing-box-1.14.8-source.tar.xz` ниже), Xray (MPL-2.0), amneziawg-go (MIT) и awg (GPL-2.0;
исходники — `amneziawg-tools-3.1.20260812-source.tar.xz` ниже). Списки маршрутизации — сторонние данные (GPL-3.0),
загружаются во время работы и не входят в пакеты. Проект не связан с sing-box.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
