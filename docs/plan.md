# Work plan: stages and milestones

Revised 4 December 2026 (stage 10 laid out for version 0.4.0 and revised after two rounds of three reviews; stage 9 laid out on 2 December 2026 and revised after two rounds of three reviews). Based on [design.md](design.md). Each milestone is described in detail in a separate file in the [milestones/](milestones/) directory.

- **Durations** are working days of a single developer; no milestone is longer than 2 days.
- **Every milestone** ends with a verifiable result (the “Done when” column). If a milestone does not fit its duration, it is split rather than stretched.
- **Network experiments** are done only in the test VM, in CI or on a separate hardware test machine, not on the work machine.
- **Files** are named `SS.MM-slug.md`, the stage and milestone numbers padded to two digits so that they list in order (`08.10` after `08.09`); the text keeps the plain numbers (8.10).
- **Order:** stages go one after another, and so do the milestones within a stage, unless stated otherwise. The backend order (Hysteria2 → AmneziaWG → xray) and the rule “UI only after the tunnels come up reliably via nmcli” come from the design.

## Summary

| Stage | Content | Milestones | Days |
|------|------------|-----|------|
| 0 | Test bench and prototypes: remove the remaining technical risks | 8 | 11 |
| 1 | Infrastructure: repository, packages, release pipeline, CI | 5 | 9 |
| 2 | Shared library and Hysteria2 via nmcli | 7 | 14 |
| 3 | AmneziaWG via nmcli | 2 | 4 |
| 4 | VLESS XHTTP Reality via nmcli | 2 | 4 |
| 5 | Kill switch, inherited block, block status, liveness check, reconnection, network changes and sleep | 8 | 15 |
| 6 | plasma-nm editors, kill switch banner, import and export | 9 | 16 |
| 7 | MVP release | 3 | 5 |
| **MVP** | | **44** | **≈ 78 days (≈ 15.5 weeks)** |
| 8 | Version 0.2.0: IPv6 inside the tunnel, per-core isolation, TUIC, AnyTLS, ShadowTLS, AmneziaVPN `vpn://` and client JSON import | 24 | 42 |
| 9 | Version 0.3.0: rule-based routing, subscriptions, VLESS over TCP with Vision, the probe of the server's IPv6 egress, sing-box 1.14.7; prototypes of the desktop checks and of the AmneziaWG kernel module | 28 | 46 (planned 41 + 3 slack; 9.16a and 9.16b added 5 days) |
| 10 | Version 0.4.0: more protocols for subscriptions (VMess, VLESS over more transports), domain rules for AmneziaWG, direct routing by application, latency on demand, export and import of the user's lists | 28 | 40 (+4 slack) |
| 11 | Later: system-wide and age-encrypted subscriptions, an automatic server choice, applications forced through the VPN, the AmneziaWG kernel module | — | estimated after 0.4.0 |

## Stage 0. Test bench and prototypes

The goal is to verify everything the design rests on before writing any product code. Prototype code is thrown away; only the conclusions carry over into the product, and `design.md` is updated based on the results of the stage. Two exceptions: the server bench scripts from 0.3 become the product test bench, and the plugin prototype from 0.7 serves as a temporary payload for the CI test (1.4) and is removed in 2.7.

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [0.2 Test VM](milestones/00.02-test-vm.md) | 1 | A VM with Debian forky and KDE Plasma 6 (libvirt/QEMU), a snapshot of the clean state | The VM reverts to the snapshot with a single command |
| [0.3 Server bench](milestones/00.03-server-bench.md) | 2 | Scripts that bring up servers in a network namespace: hysteria2 on sing-box, VLESS XHTTP Reality on xray, AmneziaWG on amneziawg-go; veth to the “client” side | Each server is brought up and stopped by a script; a manually run client reaches it |
| [0.4 Cores without root](milestones/00.04-cores-without-root.md) | 2 | sing-box, xray and amneziawg-go started via `systemd-run` as an unprivileged user in a sandbox; for amneziawg-go, `/run/amneziawg` via tmpfiles.d and `awg setconf` as root | All three cores attach to a daemon-created persistent TUN and pass traffic to the bench; a core restart keeps the interface and its routes |
| [0.5 Core lifetime](milestones/00.05-core-lifetime.md) | 1 | The process moves itself into a transient scope; a core unit and a guard unit (`Type=oneshot`, `RemainAfterExit=yes`, root `ExecStop`, core `After=` guard) with `BindsTo=` on the scope, created over D-Bus with `LoadCredential=` | `kill -9` of the “daemon” stops the core first, then the guard unit's `ExecStop` runs as root; the config is read from credentials |
| [0.6 xray TUN](milestones/00.06-xray-tun.md) | 1 | xray ≥ v26.10.21: TUN inbound, `sockopt.interface`, default route through the TUN, attaching to a daemon-created persistent TUN | No loop; TCP and UDP (DNS) pass through VLESS XHTTP |
| [0.7 Minimal NM plugin](milestones/00.07-minimal-nm-plugin.md) | 2 | A daemon on `NMVpnServicePlugin` with `.name` and a D-Bus policy; starts sing-box in a unit with the scope from 0.5 and hands over Config (`TUNDEV`, `gateway`, `CAN_PERSIST`) and `Ip4Config`; the `STARTING` cycle → handing over the configuration again | `nmcli connection up` brings up the tunnel; after `STARTING` the connection returns to ACTIVATED with updated routes and DNS; moving the daemon out of the NetworkManager cgroup does not interfere with NM; the deactivation reasons for `down`, re-activation and an NM restart are recorded |
| [0.8 Minimal editor](milestones/00.08-minimal-editor.md) | 1 | An empty `VpnUiPlugin` outside the plasma-nm tree, built against headers from tag 6.7.4 | The entry is visible in the “Add VPN” list, the form opens, the profile is saved |
| [0.9 Flat repository](milestones/00.09-flat-apt-repo.md) | 1 | A test GitHub repository: draft release, assets with `+` in the name, a signed `InRelease` | `apt update` and `apt install` succeed in the VM; the asset naming rules are confirmed |

**Stage outcome:** all “Verify on a prototype (stage 0)” items in `design.md` are closed or reworked in the design, except the `/dev/vhost-vsock` item, which milestone 1.4 closes.

## Stage 1. Infrastructure

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [1.1 Repository skeleton](milestones/01.01-repo-skeleton.md) | 2 | Directory layout, CMake for the daemons (C) and editors (C++), LICENSE (MIT), README and `SECURITY.md` stubs, vendored plasma-nm headers; CI builds everything in a forky container; actions pinned by SHA, minimal token permissions | Empty daemon and editor build in CI on every PR |
| [1.2 Packages](milestones/01.02-packages.md) | 2 | `debian/` for `plasma-nm-vpn-common`, the three core packages, the metapackage and `plasma-nm-vpn-archive-keyring`; repackaging of sing-box and xray with sha256 verification against `.dgst` and the `digest` from the API; building amneziawg-go and `awg` from tags | CI produces all .deb files; they install in the VM and are removed without leftovers (except the system user `plasma-nm-vpn`, as is customary in Debian) |
| [1.3 Release pipeline](milestones/01.03-release-pipeline.md) | 2 | Signing in a GitHub Environment with manual approval, a flat repository in the release assets, attestations, publication of the GPL core sources | A test release in the test repository from 0.9 (with the test key) installs in the VM via `plasma-nm-vpn-archive-keyring` and `apt install plasma-nm-vpn` |
| [1.4 Integration test bench in CI](milestones/01.04-ci-integration-bench.md) | 2 | A forky VM under KVM on a GitHub runner (or a privileged container with systemd) and the server bench from 0.3 | The test “the 0.7 prototype brings up a tunnel via nmcli” passes in CI |
| [1.5 Upstream watch](milestones/01.05-upstream-watch.md) | 1 | A scheduled CI job: compares the plugin headers with plasma-nm in sid and tracks new versions of sing-box, xray, amneziawg-go and amneziawg-tools | An issue is created automatically when the headers diverge or a new core version appears |

## Stage 2. Shared library and Hysteria2

The largest stage: this is where everything the other cores later reuse gets built.

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [2.1 Daemon skeleton](milestones/02.01-daemon-skeleton.md) | 2 | The `plasma-nm-vpn-common` library: a class on `NMVpnServicePlugin`, `--bus-name`, protocol detection from `vpn.service-type`, a shared `need_secrets` mechanism, states, `Failure` with an `NM_VPN_PLUGIN_FAILURE_*` code (the reason goes to the journal), logging; `.name` (`org.freedesktop.NetworkManager.pnv.hysteria2`) and the D-Bus policy | The daemon registers, accepts `Connect`/`Disconnect`, requests missing secrets and reports errors correctly |
| [2.2 Schema and field validation](milestones/02.02-profile-schema-validation.md) | 2 | Profile schema (`schema=1`), validators (hosts, ports, base64, lengths, control characters), allowlists as data; unit tests and a fuzzing harness | Known vectors in the tests (newlines, paths in `extra`) are rejected; fuzzing runs on a schedule |
| [2.3 Core launch](milestones/02.03-core-launch.md) | 2 | On `Connect`: orphan cleanup (inactive units only; waiting for a still-active previous instance; TUN name collision check), the daemon scope, the guard unit, the transient core unit (user, capabilities, sandbox, `LoadCredential=`, `BindsTo=`, `CollectMode=inactive-or-failed`), waiting for the TUN via netlink with a timeout, synchronous stop | The core starts and stops; `kill -9` of the daemon leaves no processes and no TUN; re-activating a profile does not kill its live previous instance |
| [2.4 Network parameters](milestones/02.04-network-parameters.md) | 2 | Resolving the server (IPv4 preferred, 5 s timeout) and the cache in `/var/lib/plasma-nm-vpn/<uuid>` (server value + IP, written only after success, `m:90d`), the persistent TUN, a /30 subnet from 198.18.0.0/15 under a lock, Config (`TUNDEV`, `gateway`, `CAN_PERSIST`), `Ip4Config` (address; DNS defaults 1.1.1.1 and 9.9.9.9 only for default-route tunnels, /32 routes for explicit DNS with never-default), binding to the VPN's parent device | NM sets the address on the TUN, the route to the gateway and DNS |
| [2.5 sing-box config](milestones/02.05-singbox-config.md) | 2 | A Hysteria2 config generator (port hopping, Salamander, TLS) for the pinned sing-box version 1.14.x, the secrets `password` and `obfs-password`, allowlisted `extra`, golden tests | Golden tests pass; `sing-box check` accepts the generated config |
| [2.6 DNS and IPv6 guard](milestones/02.06-dns-ipv6-guard.md) | 2 | Table `inet plasma_nm_vpn` with per-UUID chains on the `output` and `forward` hooks: reject IPv6 and DNS that bypass the tunnel when it carries the default route; loopback and core traffic are not affected; chains installed only after the guard unit runs; ICMPv6 ND allowed to any address; removal on `Disconnect`, and by `plasma-nm-vpn-guard --daemon-gone` from the guard unit if the daemon crashed | In the VM, a capture on the physical interface shows no DNS and no IPv6 while the tunnel is up |
| [2.7 Hysteria2 integration tests](milestones/02.07-hysteria2-tests.md) | 2 | CI tests: connection, traffic, DNS and IPv6 leaks, cleanup after `Disconnect` and after `kill -9` of the daemon, `kill -9` of the core before success (give-up), known attack vectors via the profile (newlines, paths in `extra`) through `nmcli`; removing the 0.7 prototype from CI | The suite is green in CI |

**Stage outcome:** Hysteria2 works via `.nmconnection` and `nmcli`.

## Stage 3. AmneziaWG

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [3.1 AmneziaWG daemon](milestones/03.01-awg-daemon.md) | 2 | Generating the config for `awg setconf` from profile fields, an allowlist of AWG 3.1 parameters (data), the secrets `private-key`, `preshared-key`, `awg-headerprotectionkey`, running amneziawg-go in a unit, `ReadWritePaths=/run/amneziawg`, a minimal `Ip4Config` (the first IPv4 from `address`), a handshake check after activation | The tunnel to the bench comes up, the handshake succeeds |
| [3.2 Routes and tests](milestones/03.02-awg-routes-tests.md) | 2 | `AllowedIPs` → routes in `Ip4Config` per the AmneziaWG rules in `design.md`, DNS (with defaults) and MTU; integration tests modeled on 2.7 | The suite is green in CI |

## Stage 4. VLESS XHTTP Reality

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [4.1 xray config](milestones/04.01-xray-config.md) | 2 | Generator: VLESS (with `encryption`), XHTTP, Reality, TUN inbound, `sockopt.interface`; allowlists for `extra` and `xhttp-extra`; golden tests | Golden tests pass; `xray run -test` accepts the config |
| [4.2 xray daemon and tests](milestones/04.02-xray-daemon-tests.md) | 2 | A daemon on the shared library, the `uuid` secret, integration tests, including UDP (DNS) through the tunnel | The suite is green in CI |

## Stage 5. Resilience

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [5.1 Kill switch chains](milestones/05.01-kill-switch.md) | 2 | Per-UUID kill switch chains (only for default-route tunnels; exceptions: loopback, all our `pnv-*` tunnels, DHCP, DHCPv6, ND to any address, MLD, core traffic, local networks with `allow-lan=yes`; DNS rejected to every non-tunnel destination incl. the LAN); success marker; explicit disconnect via `USER_DISCONNECTED`/`CONNECTION_REMOVED`, give-up flag, fail closed after success, a session that never succeeded removes its chains; the kill switch part of `--daemon-gone` | After success, `kill -9` of the daemon lets no traffic out directly; a session that never reached success (a core that fails to start, a daemon held before ACTIVATED by a test-build hook) leaves no chains; a kill switch profile and a second connection pass traffic through each other's tunnels; an NM restart keeps the block; DNS to the LAN router is rejected while blocked |
| [5.2 Inherited block and takeover](milestones/05.02-inherited-takeover.md) | 2 | The “inherited block” marker: an attempt on leftover chains installs none of its own, works under them, swaps them atomically on success (or removes them if the profile no longer qualifies), keeps them on failure and on explicit disconnect; the cache rules for such attempts; re-activation (takeover) detected via libnm or the takeover marker, as found in 0.7 | Leftover chains survive a failed attempt and an explicit disconnect; a successful attempt replaces them; a normal re-activation keeps the kill switch without a window and without a banner |
| [5.3 Block status and clearing](milestones/05.03-block-status.md) | 1 | `/run/plasma-nm-vpn/guard-status` (format fixed here), entries written by the daemon and by `--daemon-gone`; `plasma-nm-vpn-guard --clear [<uuid>]` that re-executes itself via `pkexec`, and its polkit action | `guard-status` reflects blocks, including after a daemon crash; `--clear` from a regular user asks for administrator credentials and removes the chains; a reboot leaves nothing |
| [5.4 Liveness check](milestones/05.04-liveness-check.md) | 2 | A DNS query through the TUN to the profile's first DNS server for sing-box and xray, the handshake (and its age) for AmneziaWG; the success marker only after the check; a periodic check every 60 s, three failures in a row → reconnect cycle (until 5.5: give-up) | A wrong password or a dead server → give-up, no kill switch chains left; a server stopped while connected is detected within about three minutes (five to six for AmneziaWG) |
| [5.5 Reconnection](milestones/05.05-reconnect.md) | 2 | Tracking the parent device via libnm and sleep via logind, the cycle `STARTING` → recreating the core unit on the persistent TUN with the per-core post-start step (`awg setconf` for AmneziaWG) → handing over Config and `Ip4Config` again → liveness check, retries from step 1 or 2; waiting for a device within the cycle timeout (value fixed here); give-up via `nm_vpn_service_plugin_failure`; a crashed core after success goes through the same cycle | In the VM, the tunnel recovers after a parent device change and after an S3 suspend; with `kill-switch=no` no IPv4 leaves directly during the cycle; with the server stopped, the cycle gives up after the timeout |
| [5.6 Kill switch tests](milestones/05.06-kill-switch-tests.md) | 2 | Updating the 2.7/3.2/4.2 core-kill suites (after success → recovery); integration tests: kill switch after success on a daemon crash, a failed first connection leaves no block, NM restart keeps the block, profile deletion, DNS to the LAN rejected while blocked, ND with the kill switch and an IPv6-only server | The suite is green in CI |
| [5.7 Block and connection tests](milestones/05.07-block-connection-tests.md) | 2 | Integration tests: an inherited block survives a failed attempt and an explicit disconnect, re-activation (takeover), `--clear` with and without UUID, liveness detection (wrong password, stopped server), two simultaneous connections including a never-default one whose liveness check to 1.1.1.1 does not take over the other's DNS | The suite is green in CI |
| [5.8 Network change and sleep tests](milestones/05.08-network-sleep-tests.md) | 2 | Integration tests on a bench with two parent devices (emulated Wi-Fi and veth): parent device change, sleep (S3 suspend woken by `rtcwake`), core crash after success → recovery; measuring the recovery time over several runs | The suite is green in CI; the acceptable recovery time is recorded in the MVP acceptance criteria |

## Stage 6. plasma-nm editors

The parsers from milestone 6.6 do not depend on the editors and can be written earlier, once 4.1 is done (they use the allowlists of 2.5, 3.1 and 4.1), in parallel with stage 5. The import UI (6.7) and the later milestones require the finished editors from 6.3–6.5.

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [6.1 Shared widgets](milestones/06.01-shared-widgets.md) | 2 | Shared form blocks in `plasma-nm-vpn-common` (server, TLS, authentication, protection, advanced) using the 2.2 validator library (allowlists included), rendering the validator message codes via ki18n (6.7 adds the parser codes, 6.8 the export codes), strings via ki18n, metadata with `X-NetworkManager-Services` | The widgets build and are covered by simple tests |
| [6.2 Kill switch banner](milestones/06.02-kill-switch-banner.md) | 1 | A shared widget in `plasma-nm-vpn-common`: reads `guard-status`, lists all active blocks with profile names (via NetworkManagerQt), “Clear” runs `plasma-nm-vpn-guard` (pkexec), refreshes | The “Kill switch block active” banner appears while a block exists and disappears after “Clear” |
| [6.3 Hysteria2 editor](milestones/06.03-hysteria2-editor.md) | 2 | The form, secrets via `PasswordField` with flags (“Not required” for `obfs-password`), `vpn.persistent=yes` on every save, the banner from 6.2 | A profile created in plasma-nm connects from the applet |
| [6.4 VLESS XHTTP Reality editor](milestones/06.04-vless-editor.md) | 2 | The same for VLESS, with its own Reality and XHTTP blocks and the value lists (fingerprints, XHTTP modes) from the 4.1 data | The same |
| [6.5 AmneziaWG editor](milestones/06.05-awg-editor.md) | 2 | Interface and Peer, an allowlist-based parameter table, `HeaderProtectionKey` as a secret (“Not required” for optional secrets) | The same |
| [6.6 Import parsers](milestones/06.06-import-parsers.md) | 2 | Parsers for `hysteria2://`/`hy2://`, `vless://`, `.conf` with all the AmneziaWG rules (dropping wg-quick keys, `dns` left empty when the `.conf` has none); message codes added to the shared C list (rendered later in 6.7); unit tests including attack vectors; fuzz targets in CI | All parser tests pass; fuzzing runs on a schedule |
| [6.7 Import UI](milestones/06.07-import-ui.md) | 2 | A “Paste link or config” field and an “Open file” button, the list of unsupported or dropped parameters, wiring into the three editors with confirmation before replacing filled-in fields | Links and `.conf` files from the bench fill in the forms of all three editors |
| [6.8 Export](milestones/06.08-export.md) | 2 | An “Export” button in the editors, generators for the same formats, export message codes with their ki18n entries, secrets only by explicit choice (file with mode 0600 or the clipboard) | Export → import preserves every field the format carries |
| [6.9 UI check](milestones/06.09-ui-check.md) | 1 | A check that plasma-nm's stock “Import VPN connection” and “Export” load our plugin without side effects and that it declines; the manual UI checklist, including the banner | The checklist is passed |

## Stage 7. MVP release

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [7.1 Documentation and translation](milestones/07.01-docs-translation.md) | 2 | README in English and Russian with installation instructions (including restarting the session after an upgrade and the “No internet after a VPN failure” section), core license information and the vendored LGPL headers, UI translation and `Name[ru]`/`Description[ru]` in the metadata | A person with no context installs the packages in a clean VM following the README (from the test repository) |
| [7.2 Acceptance](milestones/07.02-acceptance.md) | 2 | Running all MVP acceptance criteria from `design.md` on a clean VM installed from the test repository; Wi-Fi ↔ Ethernet switching on the hardware test machine (over ssh), if it is available; fixes | All criteria are met, except installation from the public repository, which is checked in 7.3 |
| [7.3 Publication](milestones/07.03-publication.md) | 1 | Release 0.1.0 under the package names settled in 7.1 | The release is published, installation from the public repository works |

## Stage 8. Version 0.2.0

Laid out on 29 November 2026, after the 0.1.0 release, and revised after two reviews the same day. The scope is the phase 2 items that do not wait on open design questions: IPv6 inside the tunnel, per-core isolation, TUIC, AnyTLS, ShadowTLS, and import of AmneziaVPN `vpn://` links and client JSON configs. Rule-based routing, subscriptions and the AmneziaWG kernel module move to stage 9.

Order and reasons:

- **Upgrade safety first (8.1, 8.2).** A session of 0.1.0 running during the upgrade keeps using our data files, binaries and chains, so every later change must keep it working, and CI must prove it.
- **Prototypes before code.** The two items with the most unknowns start with a prototype in the manner of stage 0: IPv6 (8.3, 8.4) and isolation (8.9). Each ends with a go/no-go recorded in design.md.
- **IPv6 before the new protocols**, so they are built with it.
- **Isolation before the new protocols**, so they are written against the new core units. If 8.9 is a no-go without a fallback, 8.10 and 8.11 are dropped and 8.12 follows 8.8 directly.

The acceptance criteria are in design.md, “Acceptance criteria for 0.2.0”.

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [8.1 Upgrade compatibility](milestones/08.01-upgrade-compatibility.md) | 2 | The rule that a release keeps what a running session of the previous one uses readable and safe; data loaded once per session; chains of both releases exempt cores of both; the guard, helpers and templates compatible; the widget library's soname per release | Unit and golden tests of the compatibility rules pass |
| [8.2 Upgrade job in CI](milestones/08.02-upgrade-ci.md) | 2 | A CI job on a fresh VM (`upgrade.yml`): the published release's packages, a connection up, an upgrade to the packages under test, then the old session's failure paths; run when a tag is released, before signing, and by hand | An upgrade from 0.1.0 with a connection up survives a core crash, a parent change, a give-up, a `kill -9` of the old daemon and an NM restart |
| [8.3 IPv6 prototype: cores](milestones/08.03-ipv6-prototype-cores.md) | 2 | Bench IPv6 egress; sing-box with a ULA /64, xray in fd mode, amneziawg-go with IPv6 `AllowedIPs`, by hand; a server over IPv6 with the IPv6 default route through the tunnel | IPv6 TCP, UDP and ping pass through each core, or the reason is recorded |
| [8.4 IPv6 prototype: NetworkManager](milestones/08.04-ipv6-prototype-nm.md) | 2 | `HAS_IP6` and `Ip6Config`; the reconnect cycle and stepping aside; `ipv6.method` of plasma-nm profiles; IPv6 DNS priority; address selection | The rules for 8.5–8.8 and the go/no-go are in design.md |
| [8.5 IPv6 schema and pool](milestones/08.05-ipv6-schema-pool.md) | 2 | Schema 2, DNS by family with at least one IPv4 server, MTU of at least 1280 with IPv6; the ULA prefix and per-profile /64 | Unit tests of the schema, validator and pool pass |
| [8.6 IPv6 in the daemons](milestones/08.06-ipv6-daemons.md) | 2 | The templates, `Ip6Config` and `HAS_IP6`, IPv6 DNS only in `Ip6Config`; the reconnect cycle and stepping aside; cleanup | `nmcli connection up` of each protocol with IPv6 on → IPv6 reaches the bench through the tunnel |
| [8.7 IPv6 leak protection](milestones/08.07-ipv6-leak-protection.md) | 2 | The guard and kill switch checked with IPv6 through the tunnel; `allow-lan` for IPv6; captures that exclude only ND and MLD; a CI budget | CI green: nothing leaks with IPv6 on or off |
| [8.8 IPv6 in the editors and import](milestones/08.08-ipv6-editors-import.md) | 1 | “IPv6 through the VPN” for the proxy editors; AmneziaWG IPv6 fields, import and export; the UI checklist | A `.conf` with IPv6 entries is imported, saved and connected with IPv6 through the tunnel |
| [8.9 Isolation prototype](milestones/08.09-isolation-prototype.md) | 2 | `DynamicUser=` core units; the exemption by an `NFTSet=` set; a TUN with no owner; `/run/amneziawg`; cross-core access before and after; old and new sessions side by side | Go or no-go with the fallback, recorded in design.md |
| [8.10 Isolation: core units](milestones/08.10-isolation-units.md) | 2 | The chosen scheme, exemption, TUN and xray's helper in the daemons and rules | The integration suite is green with isolated cores |
| [8.11 Isolation: AmneziaWG, packaging, upgrade](milestones/08.11-isolation-packaging.md) | 2 | `/run/amneziawg`; sysusers and tmpfiles; the guard for both schemes; cross-core and upgrade cases | Cross-core access fails in CI; the upgrade job passes with isolation |
| [8.12 sing-box package for several protocols](milestones/08.12-sb-multi-protocol.md) | 2 | The generator places `extra` by outbound tag; golden naming; a sing-box fingerprint list; packaging for several service types; the CI budget for new protocols | The Hysteria2 suites pass unchanged on the reworked package |
| [8.13 TUIC daemon](milestones/08.13-tuic-daemon.md) | 2 | TUIC keys, template, allowlist, tests; a TUIC server on the bench | `nmcli connection up` → traffic and DNS through TUIC to the bench |
| [8.14 AnyTLS daemon](milestones/08.14-anytls-daemon.md) | 1 | The same for AnyTLS | The same |
| [8.15 ShadowTLS daemon](milestones/08.15-shadowtls-daemon.md) | 2 | ShadowTLS v3 over Shadowsocks: the two-outbound chain, UDP over TCP required, the method list | The same, UDP (DNS) and the liveness check included |
| [8.16 Editors for the new protocols](milestones/08.16-new-editors.md) | 2 | Three editors from the shared blocks; metadata, translations, the UI checklist | A profile of each created in plasma-nm connects from the applet |
| [8.17 Links for the new protocols](milestones/08.17-new-links.md) | 2 | Import and export of `tuic://` and `anytls://`; fuzz targets | Export → import keeps every field the format carries |
| [8.18 `vpn://`: decoding and AmneziaWG](milestones/08.18-vpn-link-awg.md) | 2 | Decoding, the two-level JSON with limits, the container choice, the AmneziaWG mapping; fixtures built from the client's source | AmneziaWG `vpn://` links fill the editor |
| [8.19 `vpn://`: Xray, refusals, fuzzing](milestones/08.19-vpn-link-xray.md) | 1 | The Xray mapping, the refusals, a fuzz target | Xray links fill the VLESS editor; full-access links and API keys are refused |
| [8.20 Client JSON import](milestones/08.20-client-json-import.md) | 2 | xray client JSON and sing-box client JSON, with cycle and depth limits | A config of each kind fills the right editor |
| [8.21 Documentation and release rehearsal](milestones/08.21-docs-rehearsal-0.2.md) | 1 | A second-release rehearsal in the test repository; README; the Russian catalog; design.md | A person upgrades and installs 0.2.0 from the test repository following the README |
| [8.22 Acceptance: protocols, IPv6, import](milestones/08.22-acceptance-protocols.md) | 2 | The criteria for the six protocols, IPv6 and import on a clean VM from the test repository | These items of the record are met |
| [8.23 Acceptance: upgrade, isolation, UI](milestones/08.23-acceptance-upgrade.md) | 1 | The upgrade from the published 0.1.0, isolation, the UI checklist | The acceptance record is complete |
| [8.24 Publication of 0.2.0](milestones/08.24-publication-0.2.md) | 1 | Release 0.2.0; installation and upgrade checks | The release is published; installation and `apt upgrade` from 0.1.0 work on clean VMs |

**Stage outcome:** release 0.2.0.

## Stage 9. Version 0.3.0

Laid out on 2 December 2026, after the 0.2.0 release, and revised the same day after two rounds of three independent reviews (security, feasibility, users; then consistency, security, feasibility with users). The scope is the rest of phase 2 that the research made ready: rule-based routing, subscriptions with background updates (user-owned), VLESS over TCP with Vision (the main protocol of the panels subscriptions come from), the probe of the server's IPv6 egress, sing-box 1.14.7 ([#7](https://github.com/alldevic/plasma-nm-vpn/issues/7)); and prototypes of the desktop checks (for what 0.2.0 left unchecked) and of the AmneziaWG kernel module (for stage 10).

The decisions are in design.md, “Decided for 0.3.0”.

Order and reasons:

- **The core update and upgrade safety first (9.1, 9.2)**: routing is written against sing-box 1.14.7, and sessions of 0.2.0 and 0.1.0 must survive the upgrade.
- **The desktop prototype early (9.3)**, so that its go or no-go is known before UI work; no milestone but 9.22 depends on it: the editors and the module are tested through offscreen drivers.
- **Criteria before prototypes (9.4)**: the leak criteria for split traffic, the amended Goals and threat model, and the decisions the prototypes share (forced-proxy fetches, how degraded states are shown, the CI layout).
- **Prototypes before code (9.5–9.8)**, each ending with a go or no-go in design.md.
- **VLESS Vision (9.10) before subscriptions**, and **routing (9.11–9.15) before subscriptions (9.16–9.20)**, so that subscription profiles get both from the start.
- **The kernel module prototype (9.23) last**: it serves stage 10.
- **Slack**: three days, spent first on acceptance (9.25).

No-go branches:

- 9.5 no-go: no routing in 0.3.0 (9.6, 9.7, 9.11–9.15, the exemption split and the lists' parts of 9.21 move to stage 10); subscriptions go ahead: `pnv-fetch` (9.11's first task) moves into 9.18, and 9.19 drops the mode and the lists from the subscription's defaults.
- 9.6 no-go: 9.13 moves; 9.7 no-go: 9.14 moves and 9.11 drops the AmneziaWG sets.
- 9.8 no-go: its fallback design if it has one, otherwise 9.16–9.20 and the subscription parts of 9.21 and 9.22 move, and 0.3.0 ships routing and Vision.
- 9.3 no-go: 9.22 moves, and the 0.2.0 “Not checked” items stay.
- 9.23 is cut or no-go: nothing else changes.

If the stage runs late, cut in this order: 9.23, then 9.22, then 9.17, then 9.7 and 9.14 (with 9.11's AmneziaWG sets).

The acceptance criteria are in design.md, “Acceptance criteria for 0.3.0” (written in 9.4).

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [9.1 sing-box 1.14.7](milestones/09.01-sing-box-1.14.7.md) | 1 | The pin and golden configs ([#7](https://github.com/alldevic/plasma-nm-vpn/issues/7)); 0.2.0's golden configs kept for `check-golden`; the rootless checks; whether 0.2.x releases go out early | CI green on 1.14.7; #7 closed |
| [9.2 Upgrade compatibility](milestones/09.02-upgrade-compat-0.3.md) | 1 | Upgrades from 0.2.0 and 0.1.0: data loaded once per session verified, nft templates only grow, the 0.1.0 exemption kept; the upgrade job from both | `upgrade.yml` green from 0.1.0 and 0.2.0 |
| [9.3 Prototype: desktop checks](milestones/09.03-desktop-prototype.md) | 1 | Plasma in the VM logged in by script; one check of kded6's prompt; AT-SPI against QEMU input and screenshots; a local release check | Go or no-go, recorded in design.md |
| [9.4 Threat model and criteria for 0.3.0](milestones/09.04-threat-model-0.3.md) | 1 | Goals, threat model, the leak oracle as an allowlist, forced-proxy fetches, one mechanism for degraded states, the CI layout, the 0.3.0 criteria | design.md has them |
| [9.5 Prototype: routing in sing-box](milestones/09.05-routing-prototype-sing-box.md) | 2 | Direct traffic bound to the parent device; the nft exemption split per profile; generator invariants per mode with a JSON-walking test; fetches by source; a first connect without lists; the rule-set format; the IPv6 probe's send path; a list mirror on the bench | Go or no-go with the design, recorded in design.md |
| [9.6 Prototype: routing in xray](milestones/09.06-routing-prototype-xray.md) | 1 | The same for xray without capabilities; lists applied at reconnect | Go or no-go, recorded in design.md |
| [9.7 Prototype: routing for AmneziaWG](milestones/09.07-awg-routing-prototype.md) | 2 | An nft set and a mark at the real lists' size; the exemption in older chains; two profiles; upgrades | Go or no-go, recorded in design.md |
| [9.8 Prototype: subscriptions](milestones/09.08-subscriptions-prototype.md) | 2 | An updater in the Plasma session (or a user service); user-owned connections and their lifecycle; the fetch path; `pnv-fetch`; libraries; the marker | Go or no-go with the design, recorded in design.md |
| [9.9 The server's IPv6 egress](milestones/09.09-ipv6-probe.md) | 1 | A query to the profile's IPv6 DNS server through the tunnel before `Config`; IPv4-only without an answer; on reconnect too | The reason shown; under 1 s added; in CI |
| [9.10 VLESS over TCP with Vision](milestones/09.10-vless-vision.md) | 2 | Transport raw with Reality and `xtls-rprx-vision` in the profile, generator, editor, import and export; the bench | A Vision link connects to the bench; CI green |
| [9.11 Rule lists](milestones/09.11-rule-lists.md) | 2 | `pnv-fetch`; text lists fetched and checked in a sandbox, compiled by us; caps and freshness; root only copies and renames; through the tunnel only | Lists update in the VM through the tunnel; a broken, hostile or rolled-back list is never used |
| [9.12 Routing in sing-box](milestones/09.12-routing-sing-box.md) | 2 | Schema 3; validation of the keys; the generator and the nft split; cases in the routing job; upgrade cases | Each mode routes as it says with no leak, within the budget |
| [9.13 Routing in xray](milestones/09.13-routing-xray.md) | 2 | The same for VLESS (XHTTP and Vision) | The same |
| [9.14 Routing for AmneziaWG](milestones/09.14-routing-awg.md) | 2 | IP lists by 9.7's design; cleanup; upgrade cases | The same, for IP lists; setup under 2 s |
| [9.15 Routing in the editors](milestones/09.15-routing-editors.md) | 2 | The “Routing” group; the user's named lists expanded into profiles; the lists' state and degraded states | A profile made in its form routes as its mode says |
| [9.16 Subscription parser](milestones/09.16-subscription-parser.md) | 2 | Share links, sing-box and xray JSON; headers; limits; identity; what is never taken; fuzzing; the usable share of each panel's servers | Fixtures parse; untrusted input refused or dropped; the share recorded |
| [9.16a Trojan](milestones/09.16a-trojan.md) | 3 | Trojan in sing-box over TCP, WebSocket and gRPC, with TLS or Reality: service, keys, generator, links, editor, bench (decided 2026-12-03 from 9.16's share) | Each transport connects with no leak; the panels' Trojan servers parse |
| [9.16b Shadowsocks](milestones/09.16b-shadowsocks.md) | 2 | Shadowsocks 2022 and AEAD in sing-box, the same parts | Each method family connects with no leak; the panels' Shadowsocks servers parse |
| [9.17 Clash and Mihomo subscriptions](milestones/09.17-subscription-yaml.md) | 1 | `proxies:` of YAML through the same mapping | Fixtures parse |
| [9.18 Subscription fetch](milestones/09.18-subscription-fetch.md) | 2 | `pnv-fetch` for subscriptions; the path; HWID; state; notifications; a blocked panel; the bench panel as a CI fixture | Fetches through the tunnel and directly; the trust rules hold |
| [9.19 Subscription merge](milestones/09.19-subscription-merge.md) | 2 | The user picks servers; create and update in place; the user's choices and the leak keys kept; tombstones; “Managed by” | The bench panel's changes keep the chosen connections in step |
| [9.20 Subscriptions in System Settings](milestones/09.20-subscriptions-kcm.md) | 2 | The module: add, defaults, servers, state, traffic and expiry; plain-text provider text; search keywords | A subscription added through its driver lists its chosen connections in `nmcli` |
| [9.21 Packaging](milestones/09.21-packaging-0.3.md) | 1 | The lists' unit and timer, the updater, the KCM, dependencies, the soname; removal | Packages install, upgrade and remove cleanly; test_80 covers the new parts |
| [9.22 Desktop checks](milestones/09.22-desktop-checks.md) | 2 | On 9.3's go: kded6's prompt, the keychain, the applet, the routing group and the module, by scripts | The 0.2.0 “Not checked” items and the new UI pass |
| [9.23 Prototype: AmneziaWG kernel module](milestones/09.23-awg-kmod-prototype.md) | 1 | DKMS build in the VM, a handshake with amneziawg-go, the known bugs, autoload, a measurement | Go or no-go for stage 10, recorded in design.md |
| [9.24 Documentation and release rehearsal](milestones/09.24-docs-rehearsal-0.3.md) | 1 | README in both languages, the catalog, design.md; a rehearsal from 0.1.0 and 0.2.0 | The rehearsal passes; README, catalog and design.md complete |
| [9.25 Acceptance](milestones/09.25-acceptance-0.3.md) | 2 | The 0.3.0 criteria with the method of each | `docs/acceptance-0.3.0.md` complete |
| [9.26 Publication of 0.3.0](milestones/09.26-publication-0.3.md) | 1 | Release 0.3.0; installation and upgrade checks | Published; installation and `apt upgrade` from 0.2.x and 0.1.0 work |

**Stage outcome:** release 0.3.0.

## Stage 10. Version 0.4.0

Laid out on 4 December 2026, after the 0.3.0 release, and revised the same day after two rounds of three independent reviews (security, feasibility, users; then consistency, security, feasibility with users) and a third, holistic one. The owner chose the stage's candidates; after the reviews the same day, four of them moved to stage 11. These were system-wide subscriptions, whose connections members of `netdev` and `sudo` may read and edit on Debian, and age-encrypted subscriptions, which no known panel serves. They also included the automatic server choice and forcing an application through the VPN, the two parts that fail open most easily. 9.23's no-go moved the AmneziaWG kernel module. Kept: VMess and VLESS over more transports for subscriptions, domain rules for AmneziaWG, direct routing by application, latency on demand, and export and import of the user's lists. Upgrades are supported from 0.3.0 and 0.2.0, and from 0.1.0 with no 0.1.0 session up: the apt source follows the latest release, so 0.1.0 installations go straight to 0.4.0, and a `preinst` refuses while a 0.1.0 session is up, since 0.1.0's files are dropped as `compat/README.md` promised (decided 2026-12-04).

The decisions go to design.md, “Decided for 0.4.0” (started in 10.3).

Order and reasons:

- **Upgrade safety and 0.3.0's leftovers first (10.1, 10.2)**, with room made in CI (the main suite already takes about 25 of its 30 minutes a job) and fuzzers runnable in the dev VM.
- **Criteria before prototypes (10.3)**: DNS-filled sets, applications as cgroups and latency probes each change the threat model; the first review found that the draft's DNS design let any `.ru` name send any address direct.
- **Prototypes before code (10.4–10.7)**, each ending with a go, a partial go or a no-go in design.md, within its days.
- **A re-plan gate at the end of 10.7**: the prototypes' estimates are summed and the gate passes only if they fit the stage's 40 days, the slack kept for acceptance; if not, the owner cuts by the cut order before any code.
- **Protocols (10.8–10.12) first among the features**: a third of the panels' servers are still unusable, which users meet first. VLESS comes before VMess, whose xray settings, if 10.4 puts it on xray, build on VLESS's; each is split into its core and its editor and bench, as Trojan took three days in 9.16a.
- **The lists' export (10.13)** next: cheap, independent and never cut.
- **Domain rules for AmneziaWG (10.14–10.18), then applications (10.19–10.21), then latency (10.22)**, so that the cut order drops from the end.
- **CI checkpoints** after 10.12 and after the last of 10.14–10.21 kept: the batch is pushed when the owner decides, and all suites run on it.
- **Each feature's README section is written in its milestone**; 10.25 completes and checks them.
- **Slack**: four days, spent first on acceptance (10.27).

| Milestone | Days | What gets done | Done when |
|------|------|-------------|---------------|
| [10.1 Upgrade and downgrade compatibility](milestones/10.01-upgrade-compat-0.4.md) | 1 | 0.4.0~dev; upgrades from 0.3.0 and 0.2.0, and from 0.1.0 with a `preinst` refusing while its session is up; templates only grow; new behaviour only in new keys; a downgrade table; the module beside an older updater | `upgrade.yml` green from 0.3.0, 0.2.0 and 0.1.0 (refused with a session); the downgrade table started. |
| [10.2 0.3.0's leftovers and the CI budget](milestones/10.02-leftovers-0.3.md) | 1 | Purge without stopping others' amneziawg-go; the entry named “VLESS”; notifications read back; a CI layout for 0.4.0; fuzzers in the dev VM | Each leftover closed; the CI layout leaves room for 0.4.0's suites; the fuzzers run locally. |
| [10.3 Threat model and criteria for 0.4.0](milestones/10.03-threat-model-0.4.md) | 2 | The Goals amended; “Decided for 0.4.0” started; the threat model; rules for DNS-filled sets, applications and probes; the new degraded states; the criteria with their oracles | design.md has the threat model, the rules, “Decided for 0.4.0” started and the criteria for 0.4.0. |
| [10.4 Prototype: more protocols for subscriptions](milestones/10.04-protocols-prototype.md) | 1 | VMess and VLESS over WebSocket, gRPC, HTTPUpgrade, XHTTP and TLS: core, keys, refusals, insecure TLS with a warning, a 3-point share rule | Go or no-go per protocol and transport, with the core, the keys, the share and an estimate of 10.8–10.12, recorded in design.md. |
| [10.5 Prototype: domain rules for AmneziaWG](milestones/10.05-awg-domains-prototype.md) | 2 | A sandboxed resolver; root decides by the name asked; the ranges never added; a conntrack mark; compiled names; the oracle cases | Go, a partial go (proxied names only: the blocked list and the user's proxied names, no direct set filled from DNS) or no-go, with an estimate of 10.14–10.18, recorded in design.md. |
| [10.6 Prototype: direct routing by application](milestones/10.06-per-app-prototype.md) | 2 | The root watcher of the owner's app scopes; a mark and a per-session table for every core; applications in the user's lists, direct only | Go or no-go, with an estimate of 10.19–10.21, recorded in design.md. |
| [10.7 Prototype: latency on demand, and the re-plan gate](milestones/10.07-latency-prototype.md) | 1 | Latency on demand over an authenticated path; the re-plan gate | Go or no-go for the measurement, recorded in design.md; the gate passed or the cuts made. |
| [10.8 VLESS over more transports: the core](milestones/10.08-vless-transports-core.md) | 2 | On 10.4's go: keys, validators, generator, links, client JSON, fuzzing | Unit tests and fuzzing green; golden configs checked. |
| [10.9 VLESS over more transports: the editor and the bench](milestones/10.09-vless-transports-editor.md) | 2 | The Transport and TLS groups; bench inbounds; a case per transport, certificates refused, attack vectors | Each transport 10.4 took connects with no leak, in the VM. |
| [10.10 VMess: the core](milestones/10.10-vmess-core.md) | 2 | On 10.4's go: keys, validators, generator, links, client JSON, fuzzing | Unit tests and fuzzing green; golden configs checked. |
| [10.11 VMess: the editor and the bench](milestones/10.11-vmess-editor.md) | 1 | The editor and its translations; the bench; the protocol cases | VMess over each transport 10.4 took connects with no leak, in the VM. |
| [10.12 Subscriptions take the new protocols](milestones/10.12-subscription-protocols.md) | 1 | The parser and the Clash mapping; the share measured again; the first CI checkpoint | The fixtures parse; the share recorded; CI green at the checkpoint. |
| [10.13 Export and import of the user's lists](milestones/10.13-lists-export.md) | 1 | A versioned file; merge by default; what changes shown; broad direct entries confirmed; fuzzing | A list exported and imported round-trips; hostile files are refused or confirmed with sentences. |
| [10.14 Domain rules for AmneziaWG: the resolver](milestones/10.14-awg-domains-resolver.md) | 2 | On 10.5's go: the resolver's unit, sandbox and fallback; fuzzing of answers | Unit tests and fuzzing green; a session's resolver answers through the tunnel in the VM. |
| [10.15 Domain rules for AmneziaWG: the root side and the sets](milestones/10.15-awg-domains-sets.md) | 1 | The socket and its checks; the sets and the conntrack mark; NM's DNS in both modes | A session fills its sets from answers, and refuses what the rules refuse, in the VM. |
| [10.16 Domain rules for AmneziaWG: the compiled names](milestones/10.16-awg-domains-names.md) | 1 | The blocked list's names compiled for the resolver; the store's upgrade | The resolver matches the compiled names in the VM; fuzzing green. |
| [10.17 Domain rules for AmneziaWG: cleanup and the cases](milestones/10.17-awg-domains-cases.md) | 2 | Cleanup on every path; the oracle cases; the new degraded states | Each mode routes by domains as 10.5 decided, with no leak; the oracle cases pass. |
| [10.18 Domain rules for AmneziaWG: the editor](milestones/10.18-awg-domains-editor.md) | 1 | Domain entries for AmneziaWG; existing profiles; the README section | A profile made in its form routes by domains. |
| [10.19 Direct routing by application: the watcher](milestones/10.19-per-app-watcher.md) | 1 | On 10.6's go: keys, the ownership check, the hardened watcher, fuzzing | Unit tests and fuzzing green; the watcher tracks emulated scopes in the VM. |
| [10.20 Direct routing by application: the mark and the table](milestones/10.20-per-app-direct.md) | 2 | Marks and tables for every core; the kill switch; cleanup; the cases | Listed applications go directly, the others as the mode; no leak; in the VM. |
| [10.21 Direct routing by application: the lists dialog and the editor](milestones/10.21-per-app-lists.md) | 2 | The picker in the lists dialog, the hints, a `version: 2` lists file, the README section; the second CI checkpoint | A profile made in its form routes a listed application directly; CI green at the checkpoint. |
| [10.22 Latency on demand](milestones/10.22-latency.md) | 1 | On 10.7's go: the button, the column, the cases | The measurement follows the bench's servers; nothing leaves directly that the user did not ask for. |
| [10.23 Packaging](milestones/10.23-packaging-0.4.md) | 1 | The resolver and the watcher; dependencies; removal; test_80 | Packages install, upgrade and remove cleanly; test_80 covers the new parts. |
| [10.24 Desktop checks: the new UI](milestones/10.24-desktop-checks-0.4.md) | 2 | The new forms and dialogs by the scripts | The new UI's items pass by the scripts, recorded in `tests/ui-checklist.md`. |
| [10.25 Desktop checks: the browser and the notifications](milestones/10.25-desktop-checks-browser.md) | 1 | A browser launched from Plasma; the notification popups | The items pass by the scripts, recorded in `tests/ui-checklist.md`. |
| [10.26 Documentation and release rehearsal](milestones/10.26-docs-rehearsal-0.4.md) | 1 | README and release notes in both languages, the catalog, design.md, SECURITY.md; a rehearsal from 0.3.0 and 0.2.0 | The rehearsal passes; README, release notes, catalog and design.md complete. |
| [10.27 Acceptance](milestones/10.27-acceptance-0.4.md) | 2 | The 0.4.0 criteria with the method of each | `docs/acceptance-0.4.0.md` complete. |
| [10.28 Publication of 0.4.0](milestones/10.28-publication-0.4.md) | 1 | Release 0.4.0; installation and upgrade checks | The release is published; installation and `apt upgrade` from 0.3.x, 0.2.x and 0.1.0 work on clean VMs. |

**Stage outcome:** release 0.4.0.

No-go branches:

- 10.4 no-go for a protocol or transport: its milestones drop it; 10.12 takes what remains. A VLESS transport xray deprecates would need a new sing-box service, a branch decided there.
- 10.5 partial go: proxied names only (the blocked list and the user's proxied names), no direct set filled from DNS; no-go (also when undecided in its days): 10.14–10.18 move to stage 11.
- 10.6 no-go: 10.19–10.21 move to stage 11; the lists keep domains and subnets.
- 10.7 no-go: 10.22 moves to stage 11.

If the stage runs late, cut in this order: 10.22, then 10.19–10.21, then 10.14–10.18. The lists' export (10.13) stays.

The re-plan gate (10.7, 2026-12-04): all four prototypes went (10.4 with VLESS over TCP with TLS left out), and their estimates kept the plan's days: 10.8–10.12 8, 10.14–10.18 7, 10.19–10.21 5, 10.22 1, with half a day of CI fixes counted at each checkpoint. The stage fits its 40 days with the four days of slack kept for acceptance: passed, nothing cut.

The acceptance criteria are in design.md, “Acceptance criteria for 0.4.0” (written in 10.3).

## Stage 11. Later

Estimated after 0.4.0.

| Milestone candidate | Estimate | Depends on |
|-----------------|----------------|------------|
| System-wide subscriptions (a sandboxed system updater; the parser and an unprivileged NM writer separated; polkit; leak and routing keys restored on every update against local users with `settings.modify.system`) | 4–5 milestones | the 0.4.0 reviews' findings (2026-12-04) |
| An automatic server choice for a subscription (never switching a connection in use; only chosen servers without held-back notices) | 2 milestones | 10.22 |
| Applications forced through the VPN in a split mode (a second inbound or TUN per session, failing closed) | 2–3 milestones | 10.19–10.21 |
| age-encrypted subscriptions (the format on OpenSSL's primitives with the C2SP test vectors, or the `age` tool) | 2 milestones | a provider that serves them |
| The AmneziaWG kernel module as an opt-in backend | 2–3 milestones | 9.23's conditions: #222 and #227 fixed upstream, a measured gain |
