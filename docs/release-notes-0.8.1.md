# Release notes for 0.8.1

The text of the 0.8.1 release on GitHub, English first, then Russian.

---

A subscription's settings now hold for all its connections, and direct routes survive a short loss of the network.

**VPN Subscriptions**
- **Connection settings** replaces **New connections**. What you set there and **Apply** holds for every connection of
  the subscription, the automatic one and new ones too.
- A connection whose own setting differs is named under that setting; **Use the Shared Setting** brings it back.
- After **Apply** the window says how many connections it covered. If your VPN is still running with the old settings, it
  offers **Reconnect**.
- The checked servers are saved with the same **Apply**; **Use the Checked Servers** is gone.

**Fixed**
- **Reach private networks past the VPN**, answers to clients of your router's VPN, and AmneziaWG's direct sites stopped
  working after the network went away for a moment, until you reconnected the VPN.
- The automatic connection did not get settings changed after it was made.
- Saving a subscription's connection in its own window stopped it from following the subscription's kill switch and
  local network settings, even with nothing changed.
- An update in the background dropped changes not applied yet.

**Upgrading:** `sudo apt update && sudo apt upgrade`, then log out and back in and reconnect your VPN. From a release
before 0.7.0, disconnect every plasma-nm-vpn connection first. Upgrades are tested from 0.8.0, 0.7.0 and 0.6.3.

The cores are those of 0.8.0.

**Licenses:** as in 0.8.0. sing-box's sources with the Go dependencies are `sing-box-1.14.11-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Настройки подписки теперь действуют для всех её подключений, а прямые маршруты переживают короткий обрыв сети.

**VPN-подписки**
- Вкладка **Настройки подключений** заменила **Новые подключения**. Всё, что вы задали там и применили, действует для
  всех подключений подписки, включая автоматическое и будущие.
- Подключение, у которого настройка своя, названо под этой настройкой; **Вернуть общую настройку** возвращает его к общей.
- После **Применить** окно говорит, скольких подключений это коснулось. Если VPN ещё работает со старыми настройками,
  окно предлагает **Переподключить**.
- Отмеченные серверы сохраняются той же кнопкой **Применить**; кнопки **Использовать отмеченные серверы** больше нет.

**Исправлено**
- **Подключаться к частным сетям мимо VPN**, ответы клиентам VPN вашего роутера и прямые сайты AmneziaWG переставали
  работать после короткого обрыва сети, пока вы не переподключите VPN.
- Автоматическое подключение не получало настройки, изменённые после его создания.
- После сохранения подключения подписки в его собственном окне оно переставало следовать общим настройкам kill switch и
  локальной сети, даже если вы ничего не меняли.
- Обновление в фоне сбрасывало ещё не применённые изменения.

**Обновление:** `sudo apt update && sudo apt upgrade`, затем выйдите из сеанса, войдите снова и переподключите VPN. С
выпуска до 0.7.0 сначала отключите все подключения plasma-nm-vpn. Обновление проверяется с 0.8.0, 0.7.0 и 0.6.3.

Ядра те же, что в 0.8.0.

**Лицензии:** как в 0.8.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.11-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
