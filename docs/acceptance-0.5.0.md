# Acceptance of 0.5.0 (milestone 11.23)

The criteria are those of [design.md](design.md), “Acceptance criteria for 0.5.0”, with those of 0.4.0, 0.3.0, 0.2.0
and the MVP for all nine protocols. The checks are automated: in the VM, in CI, and on the desktop by the scripted
checks (`tests/desktop/run`) in the local VM's Plasma session.

**Under test** (Debian forky, 2026-12-09): plasma-nm 4:6.7.4-2+b1, NetworkManager 1.58.1-1+b1, KF6 6.32.0, Qt
6.11.2+dfsg-8, systemd 262.2-1, kernel 7.3.6, Chromium 156. [#6](https://github.com/alldevic/plasma-nm-vpn/issues/6)
still applies: forky has no plasma-nm 6.7.5 yet. Cores as in 0.4.1: sing-box 1.14.8, xray 26.11.9, amneziawg-go
v3.1.20261116 and awg from amneziawg-tools v3.1.20260812.

**Runs** cited below: all on `4c424ec` (master; the candidate is it plus its `debian/changelog` entry and
`RELEASE_SCHEMA`): integration 48279430964 with every case (`full`): main suite 332 passed, 238 skipped in each DNS
mode, 26.1 and 25.4 minutes of cases, the jobs 27.6 and 27.9 minutes start to end; routing suite 179 passed, 20.9
minutes of cases, 22.3 start to end; `upgrade.yml` 48279436480 from the published 0.4.1 and 48279443431 from 0.4.0 (17
passed, 3 skipped each), 48279450805 from 0.3.0 (2 passed, 18 skipped: from a release before 0.4.0 only the refusal and
the upgrade with its connections down run, 11.1); fuzz 48279456955 (all 19 targets, the changed parsers' among them, 30 minutes each under ASan and UBSan, no findings; the `extra` target's first attempt was cancelled at the job's 50-minute limit with its fuzzing still running past libFuzzer's 30-minute total, its log not kept, and its rerun passed in 30.5 minutes); build 48279293877. The rehearsal release
48279632759 in the test repository (11.22). In the VM: every case with the release's packages and the test build, 546
passed, 23 skipped (11.18); test_99 against the published 0.4.1, 18 passed, 2 skipped (11.19). Desktop:
`tests/desktop/run` in the local VM, 80 items (11.20, 11.21, 11.23).

| Criterion | How it was verified | Result | Reference |
|---|---|---|---|
| **0.4.0, 0.3.0, 0.2.0 and MVP criteria, nine protocols** | The main and routing suites in both DNS modes, all cases. | Met | test_30–test_70, test_80, test_90–test_98 |
| **Applications through the VPN** | For each core with the path, in “all except Russian sites” and “only blocked sites”: a listed application of the owner reaches a direct-listed site, a Russian site and the bench's “internet” only through the tunnel, by an uplink capture showing none of its flows; its DNS through the tunnel, IPv6 rejected off it in a session without IPv6; another program's MARK or CONNMARK does not clear the tag; an alias scope (Chromium's) is followed; every row of the life-cycle table (a give-up with and without the kill switch, the daemon's `kill -9`, NM's restart, the user's disconnect, a reconnect, logout and login while blocked, uncertainty past the cap or with no slice) with the block said in the kill switch's banner and a notification; several sessions and the precedence table; a connection for all users, a never-default one and a core without the path refuse the profile; AmneziaWG keeps its path through the first list (11.18); nothing left after cleanup. On the desktop, Chromium launched from Plasma goes only through the VPN, a program in Konsole's scope follows the mode, the picker of a list through the VPN by keyboard, Flatpak offered as not available; logout and login with the connection up (every session of the user ended, the user manager and `app.slice` new): a listed application's unit in the new slice still only through the VPN. | Met, but for the vendors' browsers and Electron (below) | test_66_forced, test_66_forced_life, test_66_apps, test_64, unit `test-profile`, `test-routing-block`, `test-banner`, fuzz `profile`, `user-lists`, `appmatch`; desktop `forced`, `pickers`, `forced_wait`, `forced_relogin` |
| **Measure through the session** | With a session of the user's up in “only blocked sites”, for a Hysteria2 and a VLESS session: the server at the bench's second address measured, nothing of the probe on the uplink, the fetch service's journal says so; a QUIC server through an xray session refused with its sentence (11.18); refused while only another connection routes by a mode; direct with none up. The probe's sandbox is a unit systemd starts from the core's probe socket; from the fetch service's sandbox, `systemd-run`, the system bus and systemd's varlink socket fail (11.18). | Met | test_59, test_80; 11.18's results |
| **The offer and the server in use** | A failed connection of a subscription brings one notification naming the next candidate, which stays down; for a failed “(auto)” the next candidate of its protocol; the action checks again when pressed, the text escaped and capped (unit-checked code, 11.18). On the desktop: “In use” in the module, and Connect pressed in Plasma's popup connects the candidate. | Met; Clear and Connect under a block not pressed on the desktop | test_69; desktop `choice`, `offer` |
| **The automatic choice** | Off by default; turned on, “(auto)” follows the bench's server that answers, in both split modes, with no probe on the uplink; it waits with no session of the user's and says so; not rewritten while up or activating (held by a test hook), rewritten once down with the user's keys kept; never weaker than it is (a relaxed certificate check or a changed key held back with a notice, 11.18); turned off, it asks and removes the connection. | Met | test_67_auto, test_68, unit `test-merge`; desktop `choice` |
| **Upgrades and downgrades** | From the published 0.4.1 and 0.4.0 with a session of each core up; from 0.3.0 refused while its session is up and done once it is down; the downgrade to the published 0.4.x refuses or keeps in the tunnel each new key, and takes the forced path down (11.19). In the test repository's VM, `apt upgrade` from 0.4.1 and from 0.4.0 to the candidate: six packages at 0.5.0, no new package, the timer, the fetch socket and both probe sockets active, a profile of the older release accepted. The downgrade table against the schema's whole diff: below. | Met | `upgrade.yml`, test_99, test_80; 11.22's rehearsal |
| **User-visible** | The new degraded states (uncertainty, the forced applications blocked, the listing under the full tunnel, the choice paused) in the connection's banner, the kill switch's banner, the form or the module, and as notifications where 11.8's table says so; all translated (465 of 465, no fuzzy entries). | Met | test_66_forced_life, test_64, test_68, test_69, unit `test-banner`, `test-routing-block`; desktop `forced_wait`, `choice` |
| **Desktop** | The lists dialog's two pickers, the forced Chromium, the offer pressed and the module's choice, with every check of 0.4.0: 80 of 80 items, #6 known. | Met | `tests/desktop/run`, `tests/ui-checklist.md` (11.20, 11.21) |
| **CI** | Each integration job within 30 minutes start to end. | Met: 27.6, 27.9 and 22.3 minutes; no fourth job (11.3) | integration run |

## The downgrade table against the schema's diff

`git diff v0.4.1` of `common/profile/` adds one key, `proxied-apps` (any protocol, `.since = 5`, so 0.4.x refuses the
profile as `schema-too-new`), and one check that only refuses more: an application in both `proxied-apps` and
`direct-apps`, aliases included (`PNV_E_APP_BOTH`). The lists file takes a version 3, written only when a list through
the VPN holds applications, which 0.4.x refuses as newer. No allowlist under `data/` changed, and no key that 0.4.x
accepts loosely takes anything new. The updater's state gains `measured`, `successes` and `auto`, which 0.4.x's updater
drops at its next save; `guard-status` gains `forced`, which 0.4.x's readers skip. Every addition is a row of
design.md's table, so the table covers the whole diff; test_99's downgrade cases check its rows against the published
0.4.1.

## Not checked

- **Chromium-based browsers from their vendors** (Google Chrome, Yandex Browser and the others 11.8 names) **and
  Electron applications**, forced: Debian ships none, and fetching a vendor's package into the VM was not allowed in
  this autonomous run. Only Chromium's alias is built; a vendor's browser that moves its browser process into a scope
  of another name would follow the mode. The release notes and the README say how to check one.
- **Clear and Connect under a block**, pressed on the desktop: the integration cases check the offer's text under a
  block, the guard's Clear is 0.3.0's.
- **Real hardware**: as at 0.4.0, everything ran in the VM and in CI.
