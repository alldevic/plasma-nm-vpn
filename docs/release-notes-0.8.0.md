# Release notes for 0.8.0

The text of the 0.8.0 release on GitHub, English first, then Russian.

---

Four new settings, all off by default, and fixes for subscriptions and for reaching this computer from your router's VPN.

**New settings**
- **Find computers and devices by name (mDNS)**: with the kill switch on, `computer.local`, printers and TVs in your own
  network are found again. Others on that network see this computer's name.
- **Reach private networks past the VPN**: this computer opens addresses such as 10.x.x.x and 192.168.x.x behind your
  router directly. Private networks behind the VPN server are then out of reach.
- **Send all UDP through the VPN (calls, games)**, in “Only blocked sites”: the other side of a call does not see your
  address, and UDP no longer goes past the VPN by mistake, the case left open in 0.6.3.
- **After a failure, connect to the next checked server**, for each subscription: without asking, with a notification.
  The kill switch keeps blocking meanwhile.

The first three are in a connection's settings and under **New connections**, the last one on the **Servers** tab of VPN
Subscriptions.

**Fixed**
- **“The fetch service did not answer”**: subscriptions and rule lists were no longer updated after the packages of a
  release before 0.7.0 had been purged and the computer restarted. The upgrade turns the updates on again. The same
  message no longer appears when the service is only busy.
- **This computer did not answer** ping, SSH or remote desktop from a client of your router's VPN, with **Allow the local
  network while blocked** on.
- **A locked KWallet** no longer holds up a subscription's changes. A password you changed in a subscription's connection
  now stays until the provider changes its own.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then log out and back in and reconnect your VPN. From a release
before 0.7.0, disconnect every plasma-nm-vpn connection first. Upgrades are tested from 0.7.0 and 0.6.3.
- 0.7.0 and older refuse a connection that has one of the first three settings on: turn it off before going back.
- To keep subscriptions or lists from updating, `sudo systemctl mask` the unit: `disable` no longer has an effect.

| Core | Version |
|---|---|
| sing-box | 1.14.11 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg from amneziawg-tools | v3.1.20260812 |

**Licenses:** as in 0.7.0. sing-box's sources with the Go dependencies are `sing-box-1.14.11-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Четыре новые настройки, все по умолчанию выключены, и исправления подписок и доступа к компьютеру через VPN вашего
роутера.

**Новые настройки**
- **Находить компьютеры и устройства по имени (mDNS)**: при включённом kill switch снова находятся `компьютер.local`,
  принтеры и телевизоры в вашей сети. Соседи по сети увидят имя этого компьютера.
- **Подключаться к частным сетям мимо VPN**: адреса вроде 10.x.x.x и 192.168.x.x за вашим роутером компьютер открывает
  напрямую. Частные сети за VPN-сервером тогда недоступны.
- **Пропускать весь UDP через VPN (звонки, игры)** в режиме «Только заблокированное»: собеседник не видит ваш адрес, и
  UDP больше не уходит мимо VPN по ошибке — это случай, который оставался в 0.6.3.
- **После сбоя подключаться к следующему отмеченному серверу**, у каждой подписки: без вопроса, с уведомлением. Kill
  switch всё это время блокирует.

Первые три — в настройках подключения и на вкладке **Новые подключения**, последняя — на вкладке **Серверы** в
VPN-подписках.

**Исправлено**
- **«Служба загрузки не ответила»**: подписки и списки правил переставали обновляться, если удалить пакеты выпуска
  до 0.7.0 вместе с настройками и перезагрузить компьютер. Обновление снова включает службы. То же сообщение больше не
  появляется, когда служба просто занята.
- **Компьютер не отвечал** на ping, SSH и удалённый рабочий стол клиенту VPN вашего роутера при включённом **Разрешить
  локальную сеть во время блокировки**.
- **Запертый KWallet** больше не задерживает изменения подписки. Пароль, который вы изменили в подключении подписки,
  теперь остаётся, пока провайдер не сменит свой.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем выйдите из сеанса, войдите снова и переподключите VPN. С
выпуска до 0.7.0 сначала отключите все подключения plasma-nm-vpn. Обновление проверяется с 0.7.0 и 0.6.3.
- 0.7.0 и старше не примут подключение, где включена одна из первых трёх настроек: выключите её, прежде чем
  возвращаться.
- Чтобы подписки или списки не обновлялись, используйте для службы `sudo systemctl mask`: `disable` больше не действует.

| Ядро | Версия |
|---|---|
| sing-box | 1.14.11 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg из amneziawg-tools | v3.1.20260812 |

**Лицензии:** как в 0.7.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.11-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
