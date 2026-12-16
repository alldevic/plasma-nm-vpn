# Release notes for 0.6.1

The text of the 0.6.1 release on GitHub, English first, then Russian.

---

Clearer forms, subscriptions that bring every server, a VPN that comes up with the network, and VLESS over TCP with TLS.

**What changes for you**
- **The connection editor** is in pages: **Server**, **Protocol**, **Routing**, **Protection** and **Advanced**, with
  **Import…** (a window for a link, a configuration or a file) and **Export…** above them. A page with something to fix
  is marked; a new form says what is missing once you start typing. Checking one of your lists now enables **Apply**.
- **A subscription's “(auto)” connection** shows its server pages read-only: every move to another server rewrites
  them. A plain connection of a subscription keeps your own changes across updates, as before.
- **VPN Subscriptions** shows one line of state (traffic, expiry, last update), the provider's announcement and, folded
  away, its links and the device ID; the servers' table gets the room. Each update asks the provider for share links, a
  sing-box and a Mihomo configuration at once and takes the servers of all three, so a server offered in one format only
  is no longer missed.
- **At system start** (VPN Subscriptions → Servers) picks one of the subscription's connections, or the automatic
  choice, to come up with your wired, Wi-Fi and mobile networks, before you log in too. If that VPN fails to start,
  NetworkManager takes the network down with it: choose **Do not connect** to get it back.
- **Hysteria2 and TUIC links whose SNI is an address**, as some panels write for a self-signed server, are imported
  instead of skipped: no SNI is sent, as with Trojan and AnyTLS.
- **VLESS over TCP with TLS**, with XTLS Vision too, as 3x-ui serves it: from links, client configurations and
  subscriptions, and in the editor.
- **Checked with Plasma 6.8** (plasma-nm 6.8.4, in Debian experimental for now): the editors load and work as they are,
  and the password asked again after saving a new connection is gone there.
- The applet still shows no traffic for a VPN: that is plasma-nm's
  ([KDE bug 268022](https://bugs.kde.org/show_bug.cgi?id=268022)); the README says where to see it.

**Upgrading:** `sudo apt update && sudo apt upgrade`. Connections may stay up; log out and back in before you edit a
connection. Going back to 0.6.0 refuses VLESS over TCP with TLS, and a VPN chosen for **At system start** keeps coming
up with your networks until you clear each network's “Automatically connect to VPN”.

| Package | Core |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.9 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg from amneziawg-tools v3.1.20260812 |

**Licenses:** as in 0.6.0. sing-box's sources with the Go dependencies are `sing-box-1.14.9-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Понятнее формы, подписки со всеми серверами, VPN, поднимающийся вместе с сетью, и VLESS поверх TCP с TLS.

**Что меняется для вас**
- **Редактор подключения** разбит на вкладки: **Сервер**, **Протокол**, **Маршрутизация**, **Защита** и
  **Дополнительно**, а над ними **Импорт…** (окно для ссылки, конфигурации или файла) и **Экспорт…**. Вкладка, где
  что-то нужно исправить, помечается; новая форма говорит, чего не хватает, когда вы начнёте вводить. Отметка вашего
  списка теперь включает **Применить**.
- **Подключение «(авто)» подписки** показывает вкладки сервера только для чтения: каждый переход на другой сервер их
  переписывает. Обычное подключение из подписки, как и раньше, сохраняет ваши правки при обновлениях.
- **VPN-подписки** показывают одну строку состояния (трафик, срок, последнее обновление), объявление провайдера и,
  в свёрнутом виде, его ссылки и идентификатор устройства; место отдано таблице серверов. Каждое обновление запрашивает
  у провайдера сразу ссылки, конфигурацию sing-box и конфигурацию Mihomo и берёт серверы из всех трёх, так что сервер,
  который отдаётся только в одном формате, больше не теряется.
- **При старте системы** (VPN-подписки → Серверы) выбирает одно из подключений подписки или автоматический выбор, и
  оно поднимается вместе с проводными, Wi-Fi и мобильными сетями, в том числе до входа в систему. Если этот VPN не
  запускается, NetworkManager опускает вместе с ним и сеть: выберите **Не подключать**, чтобы вернуть её.
- **Ссылки Hysteria2 и TUIC с адресом в SNI**, как их пишут некоторые панели для сервера с самоподписанным
  сертификатом, импортируются, а не пропускаются: SNI не отправляется, как у Trojan и AnyTLS.
- **VLESS поверх TCP с TLS**, в том числе с XTLS Vision, как его отдаёт 3x-ui: из ссылок, клиентских конфигураций и
  подписок, и в редакторе.
- **Проверено с Plasma 6.8** (plasma-nm 6.8.4, пока в Debian experimental): редакторы загружаются и работают без
  изменений, а повторный запрос пароля после сохранения нового подключения там исчез.
- Апплет по-прежнему не показывает трафик VPN: это особенность plasma-nm
  ([KDE bug 268022](https://bugs.kde.org/show_bug.cgi?id=268022)); README говорит, где его увидеть.

**Обновление:** `sudo apt update && sudo apt upgrade`. Подключения могут оставаться поднятыми; прежде чем править
подключение, выйдите из системы и войдите снова. Откат на 0.6.0 отвергает VLESS поверх TCP с TLS, а VPN, выбранный в
**При старте системы**, продолжает подниматься вместе с сетями, пока вы не снимете у каждой сети «Автоматически
подключаться к VPN».

| Пакет | Ядро |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.9 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg из amneziawg-tools v3.1.20260812 |

**Лицензии:** как в 0.6.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.9-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
