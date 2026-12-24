# Release notes for 0.7.0

The text of the 0.7.0 release on GitHub, English first, then Russian.

---

One package instead of five. How the VPN works does not change.

**Upgrading:** disconnect every plasma-nm-vpn connection, run `sudo apt update && sudo apt upgrade`, then log out and
back in and connect again.
- While a connection is up, the upgrade stops with “Disconnect it, then upgrade again” and changes nothing. This is
  needed once, for the upgrade to 0.7.0. Upgrades are tested from 0.6.x and 0.5.x.
- The kill switch does not block while you are disconnected: until you connect again, traffic goes without the VPN.
- Profiles, lists and subscriptions stay as they are.

**What changes for you**
- **`plasma-nm-vpn` holds every protocol.** `plasma-nm-vpn-common`, `plasma-nm-vpn-sb`, `plasma-nm-vpn-xray` and
  `plasma-nm-vpn-amneziawg` are empty now; `sudo apt autoremove` removes those that came with `plasma-nm-vpn`. If you had
  installed only one of them, you get all the protocols, and the download is about 31 MB.
- **Going back to 0.6.3:** `sudo apt remove 'plasma-nm-vpn*'`, then install the packages from that release's page.

| Core | Version |
|---|---|
| sing-box | 1.14.11 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg from amneziawg-tools | v3.1.20260812 |

**Licenses:** as in 0.6.0. sing-box's sources with the Go dependencies are `sing-box-1.14.11-source.tar.xz` below. From
this release they come without cronet-go's prebuilt libraries, which the binary does not contain; the archive's
`NOTICE.plasma-nm-vpn` says where to find them.

Every `.deb` has a build provenance attestation: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.

---

Один пакет вместо пяти. В работе самого VPN ничего не меняется.

**Обновление:** отключите все подключения plasma-nm-vpn, выполните `sudo apt update && sudo apt upgrade`, затем выйдите
из сеанса, войдите снова и подключитесь.
- Пока хоть одно подключение поднято, обновление останавливается с «Disconnect it, then upgrade again» и ничего не
  меняет. Это нужно один раз, при обновлении на 0.7.0. Обновление проверено с 0.6.x и 0.5.x.
- Пока вы отключены, kill switch не блокирует: до нового подключения трафик идёт без VPN.
- Профили, списки и подписки остаются как были.

**Что меняется для вас**
- **В `plasma-nm-vpn` теперь все протоколы.** `plasma-nm-vpn-common`, `plasma-nm-vpn-sb`, `plasma-nm-vpn-xray` и
  `plasma-nm-vpn-amneziawg` теперь пустые; `sudo apt autoremove` удалит те, что пришли вместе с `plasma-nm-vpn`. Если у
  вас стоял только один из них, вы получите все протоколы, а скачать нужно будет около 31 МБ.
- **Вернуться на 0.6.3:** `sudo apt remove 'plasma-nm-vpn*'`, затем поставьте пакеты со страницы того релиза.

| Ядро | Версия |
|---|---|
| sing-box | 1.14.11 |
| Xray | 26.12.22 |
| amneziawg-go | v3.1.20261221 |
| awg из amneziawg-tools | v3.1.20260812 |

**Лицензии:** как в 0.6.0. Исходники sing-box вместе с зависимостями Go — `sing-box-1.14.11-source.tar.xz` ниже. С этого
выпуска в них нет готовых библиотек cronet-go, которых нет и в бинарнике; где их взять, сказано в файле
`NOTICE.plasma-nm-vpn` в архиве.

У каждого `.deb` есть аттестация происхождения сборки: `gh attestation verify <file> --repo alldevic/plasma-nm-vpn`.
