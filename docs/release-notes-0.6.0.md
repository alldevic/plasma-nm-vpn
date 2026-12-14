# Release notes for 0.6.0

The text of the 0.6.0 release on GitHub (12.21), English first, then Russian. 12.23 copies it into the release.

---

NetworkManager VPN plugins and KDE Plasma editors for nine censorship-resistant protocols, now following browsers
from their vendors, Electron and Flatpak applications in your lists, with forms laid out as Plasma's.

**What changes for your connections**
- Applications in your lists that 0.5.x could not follow are followed now: browsers from their vendors (Google Chrome,
  Yandex Browser, Brave, Vivaldi, Opera, Microsoft Edge) and Electron applications (Discord, Signal, Element, VS Code)
  move into a unit of another name, and the list follows the move. **In a direct list, an application followed into
  its new unit now goes directly for every site**; the connection's banner says so once, naming it.
- An application in a list that is already running when you connect is taken over at Connect (its open connections
  are reset): you no longer need to restart it.
- Subscriptions are fetched again on systems with systemd-resolved while no VPN is up (0.5.x failed with “The panel
  cannot be reached directly”); a failed fetch now shows its error.

| Package | Core |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.9 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg from amneziawg-tools v3.1.20260812 |

**What is new**
- **Flatpak applications** in your lists, marked “(Flatpak)”, followed by their sandbox. One allowed to start programs
  outside its sandbox can leave it; sending a Flatpak through the VPN does not contain it.
- **The banner names applications**: a listed application that cannot be followed (Telegram, a program started from
  a terminal) or that runs outside its unit is named in the connection's banner and a notification; the connection's
  details give each listed application's status.
- **Telegram's networks**: Telegram cannot be followed (Plasma starts it through D-Bus). **Add Telegram's Networks to
  This List** puts its published networks into the list instead, fetched with the routing lists.
- **“(auto)” in its editor** says it is the automatic choice and offers no **Detach**.
- **The forms**: the editors, the lists dialog and VPN Subscriptions follow Plasma's forms: headings instead of frames,
  one column of labels, explanations behind **?** buttons, the rarely needed settings under a collapsed **Advanced**;
  VPN Subscriptions has the tabs **Servers**, **New connections** and **Fetching**.
- **Security**: an independent review of everything new is in docs/design.md.

**Install:** download `plasma-nm-vpn-archive-keyring_0.6.0_all.deb` below, then:

```
sudo apt install ./plasma-nm-vpn-archive-keyring_0.6.0_all.deb
sudo apt update
sudo apt install plasma-nm-vpn
```

Then log out and back in.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then **log out and back in before you edit a profile, your lists
or a subscription**, and reconnect so that the new rules apply. From 0.5.x connections may stay up. **From 0.4.x or
older, disconnect every plasma-nm-vpn connection first**: while one is up, the upgrade stops and says so.

**Going back to 0.5.x** is not supported but keeps you safe: 0.5.x refuses, with “The profile is from a newer version
of plasma-nm-vpn”, every profile with a Flatpak application or with Opera or Signal through the VPN, and your lists
file once a list holds a Flatpak application. Disconnect such connections first. A browser from its vendor in a direct
list then follows the mode again. Do not edit connections in 0.5.x's editors.

See the [README](https://github.com/alldevic/plasma-nm-vpn#readme) ([Russian](https://github.com/alldevic/plasma-nm-vpn/blob/master/README.ru.md))
for how-tos, every network request the packages make, and troubleshooting.

**Known limitations:**
- Telegram (every build) is not followed: use its networks in the list.
- Signal opened by a link runs in a process its first one started: in a direct list it follows the mode (opened from
  the menu, it goes directly).
- A Flatpak application updated while it runs, and DNS inside a Flatpak's sandbox, are not checked yet.
- System-wide subscriptions, encrypted (age) subscriptions and the AmneziaWG kernel module come later; VLESS over TCP
  with TLS is not supported.

**Licenses:** the project is MIT. The packages ship the cores unchanged: sing-box (GPL-3.0-or-later; its sources with
the Go dependencies are `sing-box-1.14.9-source.tar.xz` below), Xray (MPL-2.0), amneziawg-go (MIT) and awg (GPL-2.0;
sources in `amneziawg-tools-3.1.20260812-source.tar.xz` below). The routing lists are third-party data (GPL-3.0), and
Telegram's networks are Telegram's published list, both downloaded at run time and not part of the packages. This
project is not associated with sing-box.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Плагины VPN для NetworkManager и редакторы KDE Plasma для девяти протоколов обхода блокировок, теперь с отслеживанием
браузеров от их производителей, приложений на Electron и Flatpak в ваших списках и с формами в стиле Plasma.

**Что меняется для ваших подключений**
- Приложения в ваших списках, которые 0.5.x не мог отследить, теперь отслеживаются: браузеры от производителей
  (Google Chrome, Яндекс Браузер, Brave, Vivaldi, Opera, Microsoft Edge) и приложения на Electron (Discord, Signal,
  Element, VS Code) переходят в юнит с другим именем, и список следует за ними. **В списке «напрямую» приложение,
  за которым список последовал в новый юнит, теперь идёт напрямую ко всем сайтам**; баннер подключения один раз
  говорит об этом и называет его.
- Приложение из списка, уже запущенное при подключении, подхватывается при подключении (его открытые соединения
  сбрасываются): перезапускать его больше не нужно.
- Подписки снова загружаются в системах с systemd-resolved, когда VPN не подключён (0.5.x не мог: «Панель недоступна
  напрямую»); при неудачной загрузке теперь видна ошибка.

| Пакет | Ядро |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.9 |
| `plasma-nm-vpn-xray` | Xray 26.11.9 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261116, awg из amneziawg-tools v3.1.20260812 |

**Что нового**
- **Приложения Flatpak** в ваших списках, с пометкой «(Flatpak)», отслеживаются по их песочнице. Приложение, которому
  разрешено запускать программы вне песочницы, может из неё выйти; отправка Flatpak через VPN его не изолирует.
- **Баннер называет приложения**: приложение из списка, которое нельзя отследить (Telegram, программа из терминала) или
  которое работает вне своего юнита, названо в баннере подключения и в уведомлении; в сведениях подключения виден
  статус каждого приложения из списков.
- **Сети Telegram**: Telegram отследить нельзя (Plasma запускает его через D-Bus). **Добавить сети Telegram в этот
  список** кладёт в список его опубликованные сети; они загружаются вместе со списками маршрутизации.
- **«(авто)» в редакторе** говорит, что это автоматический выбор, и не предлагает **Отсоединить**.
- **Формы**: редакторы, окно списков и VPN-подписки сделаны по образцу форм Plasma: заголовки вместо рамок, одна колонка
  подписей, пояснения за кнопками **?**, редко нужные настройки в свёрнутом разделе **Дополнительно**; у VPN-подписок
  вкладки **Серверы**, **Новые подключения** и **Загрузка**.
- **Безопасность**: независимое ревью всего нового — в docs/design.md.

**Установка:** скачайте ниже `plasma-nm-vpn-archive-keyring_0.6.0_all.deb`, затем:

```
sudo apt install ./plasma-nm-vpn-archive-keyring_0.6.0_all.deb
sudo apt update
sudo apt install plasma-nm-vpn
```

Затем выйдите из системы и войдите снова.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем **выйдите из системы и войдите снова, прежде чем менять
профиль, списки или подписку**, и переподключитесь, чтобы применились новые правила. С 0.5.x подключения могут
оставаться поднятыми. **С 0.4.x и старее сначала отключите все подключения plasma-nm-vpn**: пока одно поднято,
обновление остановится и скажет об этом.

**Возврат к 0.5.x** не поддерживается, но безопасен: 0.5.x отклоняет с сообщением «Профиль создан более новой версией
plasma-nm-vpn» каждый профиль с приложением Flatpak или с Opera или Signal через VPN, а также файл ваших списков, как
только в списке есть приложение Flatpak. Сначала отключите такие подключения. Браузер от производителя в списке
«напрямую» снова пойдёт по режиму. Не редактируйте подключения в редакторах 0.5.x.

Подробности — в [README](https://github.com/alldevic/plasma-nm-vpn/blob/master/README.ru.md)
([английский](https://github.com/alldevic/plasma-nm-vpn#readme)): инструкции, все сетевые запросы пакетов и решение
проблем.

**Известные ограничения:**
- Telegram (любая сборка) не отслеживается: используйте его сети в списке.
- Signal, открытый по ссылке, работает в процессе, который запустил его первый процесс: в списке «напрямую» он идёт
  по режиму (открытый из меню, идёт напрямую).
- Приложение Flatpak, обновлённое во время работы, и DNS внутри песочницы Flatpak пока не проверены.
- Подписки для всей системы, зашифрованные (age) подписки и модуль ядра AmneziaWG — позже; VLESS поверх TCP с TLS не
  поддерживается.

**Лицензии:** проект под MIT. Пакеты содержат ядра без изменений: sing-box (GPL-3.0-or-later; его исходники вместе с
зависимостями Go — `sing-box-1.14.9-source.tar.xz` ниже), Xray (MPL-2.0), amneziawg-go (MIT) и awg (GPL-2.0;
исходники — `amneziawg-tools-3.1.20260812-source.tar.xz` ниже). Списки маршрутизации — сторонние данные (GPL-3.0), а
сети Telegram — опубликованный Telegram список; и то и другое загружается во время работы и не входит в пакеты. Проект
не связан с sing-box.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
