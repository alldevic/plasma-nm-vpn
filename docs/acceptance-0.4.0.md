# Acceptance of 0.4.0 (milestone 10.27)

The criteria are those of [design.md](design.md), “Acceptance criteria for 0.4.0”, with those of 0.3.0, 0.2.0 and the
MVP for all nine protocols. The checks are automated: in the VM, in CI, and on the desktop by the scripted checks
(`tests/desktop/run`) in the local VM's Plasma session.

**Under test** (Debian forky, 2026-12-07): plasma-nm 4:6.7.4-2+b1, NetworkManager 1.58.1-1+b1, KF6 6.32.0, Qt
6.11.2+dfsg-8, systemd 262.2-1, kernel 7.3.6, Chromium 156. [#6](https://github.com/alldevic/plasma-nm-vpn/issues/6)
still applies: forky has no plasma-nm 6.7.5 yet. Cores as in 0.3.0: sing-box 1.14.7, xray 26.11.9, amneziawg-go
v3.1.20261116 and awg from amneziawg-tools v3.1.20260812.

**Runs** cited below: all on `dc213b5` (master; the candidate is it plus its `debian/changelog` entry): integration 47800298472 (main suite 332 passed, 193 skipped in each DNS mode, 25.3 and 26.0 minutes of cases; routing suite 162 passed, 13.9 minutes); `upgrade.yml` 47800311958 from the published 0.3.0, 47800317071 from 0.2.0 and 47800322742 from 0.1.0; fuzz 47800305173 (all 19 targets, the five new ones included, 30 minutes each under ASan and UBSan, no findings); build 47800297154. The run before on `4832964` (47788725016) failed three latency cases only: the probe wanted the user's runtime directory, which CI's user has no session for; fixed in `dc213b5`. The rehearsal release 47773449615 in the test repository (10.26). Desktop: `tests/desktop/run` in the local VM, 64 items (10.25).

| Criterion | How it was verified | Result | Reference |
|---|---|---|---|
| **0.3.0, 0.2.0 and MVP criteria, nine protocols** | The main and routing suites in both DNS modes, with VMess and VLESS's new transports in the per-protocol cases. | Met | test_30–test_70, test_80, test_90–test_98 |
| **Protocols** | VLESS over TLS on XHTTP, WebSocket, gRPC and HTTPUpgrade and over gRPC with Reality, and VMess over each transport with TLS or none: connect with TCP, UDP and DNS through the tunnel, no leak, IPv6, the nmcli attack vectors, a core crash (VMess; xray's crash and liveness cases run on its other transports, the core being the same); a self-signed certificate refused without `tls-insecure` (VLESS cannot turn the check off; VMess only by the profile, which an import shows and a subscription update never turns on); links, client JSON and Clash import, export. The panels' share: 29 of 30 link servers usable (20 at 0.3.0), 47 of 49 with the configurations (10.12). | Met | test_52, test_53, test_67 (`tls-insecure` held back), unit `test-import`, `test-export`, `test-subscription` (`/subscription/panels`); 10.12's results |
| **Lists' export and import** | Round trip of an exported file (0600); hostile files (too large, too deep, malformed, a newer version, duplicate or bad names, a public suffix) refused with their sentence; merge by default, replace on request; direct coverage past `lists.conf`'s bounds only with the confirmation; nothing saved before Save. On the desktop, through KDE's file dialogs. | Met | unit `test-routing-block`, `/profile/user-lists`, fuzz `user-lists`; desktop `export` |
| **Domain rules for AmneziaWG** | By the bench's oracle: a direct name goes direct only at its resolved addresses, and not at an address the lists send through the tunnel; a proxied or blocked name through the tunnel at its address; a CNAME's target does not count; a full set turns the session to the full tunnel with the banner; a killed resolver comes back, and one that keeps failing gives the full tunnel with the profile's DNS; no queries seen is said and cleared; a killed daemon and every cleanup leave nothing. A browser's DoH and DoT go through the tunnel in “only blocked sites” (fixed in 10.27: the proxy cores' DoH endpoints were missing from AmneziaWG's sets). Root parses no DNS; the resolver's answers, its records and the compiled names are fuzzed. | Met | test_63, test_65, unit `test-resolver-dns`, `test-resrules`; fuzz `dns`, `reslink`, `names` |
| **Direct routing by application** | A listed application of the connection's owner goes direct with each core, the rest as the mode, also in “only blocked sites”; the same unit name outside the owner's `app.slice` does not; a connection for all users ignores the list and says so; a kill switch block stops it, also after the daemon's `kill -9`; past the watcher's cap new applications follow the mode with the banner (a test hook, added in 10.27); nothing left after cleanup. On the desktop, Chromium launched from Plasma's task manager goes directly. The matcher is fuzzed. | Met | test_66, unit `test-resrules` (`/resrules/apps`), fuzz `appmatch`; desktop `apps_browser` |
| **Latency on demand** | Measured only on the button (the updater's `Measure`); each core measures through a short-lived core with the server as its only outbound; by an uplink capture nothing but the server leaves, DNS included; an unreachable server and a private address give an error. On the desktop, the module's button fills the column. | Met | test_59; desktop `latency` |
| **Upgrades and downgrades** | From the published 0.3.0, 0.2.0 and 0.1.0 with sessions up (`upgrade.yml`); from 0.1.0 refused while a 0.1.0 session is up and done once it is down; the downgrade to the published 0.3.0 refuses or keeps in the tunnel each new key. The downgrade table against the schema's whole diff: below. In the test repository, `apt upgrade` from 0.3.0 and 0.2.0 to the candidate (10.26). | Met | `upgrade.yml`, test_99 (`test_upgrade_from_010_waits_for_its_sessions`, `test_downgrade_to_the_published_release`); 10.26's rehearsal |
| **User-visible** | The new degraded states (domain rules off, a full set, no queries, applications ignored or past the cap) in the connection's banner, read back from NM; each banner line becomes a notification, read back by a notification sink in CI and on the desktop from plasmashell; all translated (435 of 435, no fuzzy entries). | Met | test_65, test_66, test_69; desktop `notifications` |
| **Desktop** | The new forms (AmneziaWG's hint, VLESS's TLS fields, VMess), the lists dialog with its Tab order and the applications, export and import through KDE's file dialogs, latency, Chromium launched from Plasma, the notifications, with every check of 0.3.0: 64 of 64 items, #6 known. Found and fixed on the way: Tab kept in multi-line fields, the lists dialog's Tab order, the latency column past the table's edge. | Met | `tests/desktop/run`, `tests/ui-checklist.md` (10.24, 10.25) |
| **CI** | Each integration job within 30 minutes. | Met: 25.3, 26.0 and 13.9 minutes of cases (the jobs' 34–35 minutes with the VM's boot and the packages' build, as at 0.3.0) | integration run |

## The downgrade table against the schema's diff

`git diff v0.3.0` of `common/profile/schema.c` adds, each with `.since = 4` (so 0.3.0 refuses the profile as
`schema-too-new`): `direct-apps` (any protocol), `direct-domains` and `proxied-domains` (AmneziaWG), and VLESS's
`security`, `tls-alpn`, `tls-pin-sha256`, `ws-path`, `ws-host`, `grpc-service`, `httpupgrade-path` and
`httpupgrade-host`; VLESS's `transport` takes `ws`, `grpc` and `httpupgrade` from schema 4 (`later_since`), which 0.3.0
refuses as `bad-enum`. VMess is a new service type that 0.3.0's packages have no `.name` for. One requirement is
relaxed: `reality-pbk` is no longer required, which matters only with `security=tls`, itself schema 4. No key that
0.3.0 accepts loosely (`routing-lists`, `extra`, `xhttp-extra`) takes anything new, and the allowlists under `data/`
are unchanged. Every addition is a row of design.md's table, so the table covers the whole diff; test_99's downgrade
case checks its rows against the published 0.3.0.

## Not checked

- **An application's IPv6**: the session marks an application's IPv6 only when it carries IPv6 (10.20's rules); no case
  runs an application in a session with IPv6.
- **A session kept up through `apt upgrade` in the VM**: the rehearsal's sessions had no server to reach and stopped at
  the liveness check before the upgrade; `upgrade.yml` keeps sessions of each core up through the upgrade on the bench.
- **Domain rules against a geo-DNS keyed on the resolver's address** (a real server abroad), as for 0.3.0's lists.
- **The subscription parts on a second desktop user's session**: covered by the 9.8 prototype's scripts, not by the
  desktop checks.
- **The applet's own drawing of a banner**: plasma-nm's applet shows none of ours; the banners are read from NM and
  checked in a form on the desktop (`banner`).
