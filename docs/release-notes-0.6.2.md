# Release notes for 0.6.2

The text of the 0.6.2 release on GitHub, English first, then Russian.

---

New cores, and a connection from one link for devices without the editors.

**What changes for you**
- **The cores are updated**: sing-box 1.14.11, Xray 26.12.22, amneziawg-go v3.1.20261221. Your profiles stay as they
  are.
- **VLESS multiplexing** moves to Xray 26.12's `settings.multiplex`: a profile whose additional parameters turn the old
  `mux` on keeps multiplexing as before, and an Xray client configuration with either form is imported. Going back to
  0.6.1 refuses a profile that uses `settings.multiplex` itself.
- **A single link from a script** (`ImportLink`, from 0.6.2): the VPN Subscriptions service on the session D-Bus makes a
  connection of yours from one link, client configuration, AmneziaWG `.conf` or `vpn://`, parsed as the editors parse
  it, with its secrets stored, so it comes up without a password prompt. It is meant for devices without System
  Settings, a TV box for instance; the README's Subscriptions section shows the call and its answer.

**Upgrading:** disconnect your VLESS connections first: Xray 26.12 no longer reads the configuration a VLESS connection
of an older release runs with, so while one is up the upgrade stops with “Disconnect it, then upgrade again”; once it
is down, `sudo apt --fix-broken install` finishes the upgrade. The other connections may stay up. Then `sudo apt update && sudo apt upgrade`, and log out and back in before you edit a
connection.

| Package | Core |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.11 |
| `plasma-nm-vpn-xray` | Xray 26.12.22 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261221, awg from amneziawg-tools v3.1.20260812 |

**Licenses:** as in 0.6.0. sing-box's sources with the Go dependencies are `sing-box-1.14.11-source.tar.xz` below.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Новые ядра и подключение из одной ссылки для устройств без редакторов.

**Что меняется для вас**
- **Ядра обновлены**: sing-box 1.14.11, Xray 26.12.22, amneziawg-go v3.1.20261221. Ваши профили остаются как есть.
- **Мультиплексирование VLESS** переходит на `settings.multiplex` из Xray 26.12: профиль, у которого в дополнительных
  параметрах включён старый `mux`, мультиплексирует как раньше, а клиентская конфигурация Xray импортируется с любой из
  двух форм. Откат на 0.6.1 отвергает профиль, который сам задаёт `settings.multiplex`.
- **Одна ссылка из скрипта** (`ImportLink`, с 0.6.2): служба VPN-подписок на сеансовой шине D-Bus делает ваше
  подключение из одной ссылки, клиентской конфигурации, `.conf` AmneziaWG или `vpn://`, разобранных так же, как в
  редакторах, с сохранёнными секретами, так что оно поднимается без запроса пароля. Это для устройств без «Параметров
  системы», например ТВ-приставки; вызов и ответ показаны в разделе README о подписках.

**Обновление:** сначала отключите подключения VLESS: Xray 26.12 больше не читает конфигурацию, с которой работает
подключение VLESS прежнего выпуска, поэтому, пока такое поднято, обновление останавливается с «Disconnect it, then
upgrade again»; когда оно отключено, обновление доделывает `sudo apt --fix-broken install`. Остальные подключения могут оставаться поднятыми. Затем `sudo apt update && sudo apt upgrade`, и,
прежде чем править подключение, выйдите из системы и войдите снова.

| Пакет | Ядро |
|---|---|
| `plasma-nm-vpn-sb` | sing-box 1.14.11 |
| `plasma-nm-vpn-xray` | Xray 26.12.22 |
| `plasma-nm-vpn-amneziawg` | amneziawg-go v3.1.20261221, awg из amneziawg-tools v3.1.20260812 |

**Лицензии:** как в 0.6.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.11-source.tar.xz` ниже.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
