# Acceptance of 0.6.0 (milestone 12.22)

The criteria are those of [design.md](design.md), “Acceptance criteria for 0.6.0”, with those of 0.5.0, 0.4.0, 0.3.0,
0.2.0 and the MVP for all nine protocols, and the owner's remarks of 12.16. The checks are automated: in the VM, in CI
(the test repository's, the owner's push of master pending), and on the desktop by the scripted checks
(`tests/desktop/run`) in the local VM's Plasma session.

**Under test** (Debian forky, 2026-12-14): plasma-nm 4:6.7.4-2+b1, NetworkManager 1.58.1-1+b1, KF6 6.32.0, Qt
6.11.2+dfsg-8, systemd 262.2-1, kernel 7.3.6, Flatpak 1.18.6; Chromium 156, Google Chrome 159, Signal 8.37,
Chromium 158 from Flathub. [#6](https://github.com/alldevic/plasma-nm-vpn/issues/6) still applies: forky has no
plasma-nm 6.7.5 yet. Cores: sing-box 1.14.9 (12.16), xray 26.11.9, amneziawg-go v3.1.20261116 and awg from
amneziawg-tools v3.1.20260812.

**Runs** cited below, in the test repository: the release pipeline on the tagged candidate `1fdbf50` (49259079189):
build, attest, `upgrade.yml` from 0.5.1 (main 8, routing 24 minutes), 0.5.0 (9, 23), 0.4.1 and 0.3.0, sign and
publish; fuzz 49259278221 on `1fdbf50`, all 19 targets, 30 minutes each under ASan and UBSan, no findings; integration
49271933124 with every case (`full`) on `a71ec19`, the candidate plus the test guest without systemd-timesyncd
(nothing packaged differs): main 252 passed in each DNS mode, system 82, routing 141, apps 114; one rerun of the apps
job, whose `test_through_the_tunnel_only` failed once as the bench's server could not look the panel's name up (“use
of closed network connection” in its DNS client right after the session started), and passed on its rerun and three
times in a row in the VM. The candidate's first full run (49259272180) failed for its environment only: the runner's
apt (a 403 from packages.microsoft.com) and systemd-timesyncd's queries in a capture (12.21). In the VM: the applications' and subscriptions' cases after each change (12.11–12.18), test_80 (12.19),
test_99 against the published 0.5.1; the desktop: `tests/desktop/run`, 94 items (12.20); `apt upgrade` from the test
repository's 0.5.0 in a clean VM (12.21).

| Criterion | How it was verified | Result | Reference |
|---|---|---|---|
| **0.5.0's and the earlier criteria, nine protocols** | The main, system, routing and apps suites in both DNS modes, all cases. | Met | integration run, test_30–test_99 |
| **The vendors' applications** | On the desktop, started by KIO as Plasma starts them: Google Chrome and Signal (Electron) through the VPN in “only blocked sites” (the neutral site, which the mode sends directly, only through the forced TUN; each of their units probed) and directly in the full tunnel, their moved scopes too. The others by 12.6's survey of where each process and socket goes at launch and 12.11's cases of the move (moved at once and late, launched in turn, an orphan, the next session, a scope seen first at a scan); a unit name never matches two listed ids (unit test over the alias table). | Met for Chrome and Signal on the desktop; the others by survey and cases | `kinds`, `directs` (12.20); test_67_move; 12.6 |
| **Flatpak** | Chromium from Flathub listed through the VPN: the neutral site only through the forced TUN, each of its sandbox's scopes probed, a name looked up inside its sandbox through the VPN; 0.5.x refuses a profile with a Flatpak entry (schema 6); the picker offers Flatpak's applications from the user's and the system's installations, one entry each, “(Flatpak)”. | Met; a Flatpak updated while it runs not checked | `kinds` (12.20); test_68_flatpak; test_99's downgrade |
| **Adoption at Connect** | A listed unit's open flow on the uplink before Connect, none after, the flow reset; Signal started before Connect goes through the VPN from Connect on, not restarted. | Met | test_69_adopt; `kinds` (12.20) |
| **The banner** | A forced entry that cannot be followed (Telegram) or a scope placed by neither its origin nor its name is named in the banner and a notification, translated; the status line in the connection's details. | Met | test_69_adopt, test_69_notifications; `kinds` (12.20) |
| **“(auto)” in its editor** | “(auto)”'s editor says it is the automatic choice with no Detach; the subscription's connection to the same server shows “Managed by” and Detach. | Met | `choice` (12.20); test_hysteria2_editor (the marker kept) |
| **0.5.0's left-overs** | Clear and Connect under a block, pressed in Plasma's popup. | Met | `offer_clear` (12.3, 12.20) |
| **Upgrades and downgrades** | From the published 0.5.1 and 0.5.0 with a session of each core up; from 0.4.1 refused while its session is up and done once it is down; the downgrade to the published 0.5.1 refuses the schema-6 profiles (Opera through the VPN, a Flatpak entry); `apt upgrade` from 0.5.0 in a clean VM. | Met | the release pipeline's upgrade jobs; 12.21 |
| **Desktop** | The pickers with Flatpak and the vendors' applications by keyboard; one of each kind forced from Plasma; a new user following README's “A messenger through the VPN”, 15 steps. | Met: 94 items, #6 known | `tests/desktop/run`, `tests/ui-checklist.md` (12.20) |
| **CI** | Each integration job within 30 minutes start to end. | Met: main 12:59 and 13:34, system 16:26 and 16:02, routing 15:38, apps 13:54 start to end | integration run |
| **The owner's remarks (12.16)** | A subscription fetched directly with systemd-resolved (the resolved job's case); the forms as decided, seen at 1280×800, Tab through them with the help buttons. | Met | test_65_fetch_dns; `a11y`, `pickers`, `apps` (12.20) |
| **The security review (12.18)** | Every finding fixed with its case or recorded with its reason. | Met | design.md, “The security review of 0.6.0” |

## The downgrade table against the schema's diff

`git diff v0.5.0` of `common/profile/` and the packages' data: the alias table gains `opera` and `signal-desktop`
(forced only, `.since = 6`, so a profile listing them through the VPN needs schema 6, which 0.5.x refuses) and
`google-chrome`, `vivaldi-stable` (their own names, `.added = 6`, matched by 0.6.0 only); a `flatpak:<app id>` entry
(schema 6; the lists file version 4); Telegram marked as not followed (runtime only); the overlap check per schema,
which keeps a 0.5.x profile that the new aliases would make overlap working; three banner lines, which 0.5.x's notifier
does not receive after a downgrade, its daemon taking the sessions over. Outside the profile: “(auto)”'s marker in
`user-name`, the daemon's `[applications] moved` in its root-only cache, `lists.conf`'s `[telegram]` and the fetch
service's unit, package files. Every addition is a row of design.md's table, so the table covers the whole diff;
test_99's downgrade case checks its profile rows against the published 0.5.1.

## Not checked

- **The vendors' browsers other than Google Chrome on the desktop with 0.6.0's daemon** (Yandex Browser, Brave,
  Vivaldi, Microsoft Edge, Opera) and Electron's other applications (Discord, Element, VS Code): checked by where their
  processes and sockets go (12.6) and by the move's cases, not by a capture of their traffic with this release.
- **A Flatpak application updated while it runs**: Flathub is not reachable from the bench.
- **The status line's resends under systemd-resolved**: checked under resolvconf only (12.20).
- **Real hardware**: as before, everything ran in the VM and in CI.
