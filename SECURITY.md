# Security

## Reporting a vulnerability

Report vulnerabilities privately through GitHub:
[Security → Report a vulnerability](https://github.com/alldevic/plasma-nm-vpn/security/advisories/new).
Do not open public issues for them. Reports in English or Russian are welcome. You will get an answer within a week;
a fix is released as a new version, and the advisory is published with it.

## What counts

The VPN daemons run as root, started by NetworkManager, and they read profiles that an unprivileged user may create.
So we treat these as vulnerabilities:

- anything that lets a profile, an imported link or `.conf`, or data from a VPN server make the daemons or the cores
  run code, read or write files, or change the system beyond the connection itself (privilege escalation);
- secrets (passwords, UUIDs, keys) reaching places other users can read: logs, `vpn.data`, files with wide
  permissions;
- traffic or DNS leaving past the tunnel when the kill switch says it should not, or IPv6 or DNS leaks with a tunnel
  that routes all traffic;
- a way for an unprivileged user to clear another profile's kill switch block without administrator credentials;
- a subscription's provider, or anyone who can change its responses, changing a connection's DNS, routes, kill switch,
  local-network or IPv6 setting, relaxing its TLS check or Reality key without it being shown, or reaching a file, a
  script or another user's connections through the updater;
- the subscription fetch service (`plasma-nm-vpn-fetch`) letting a user reach anything but an HTTPS address on the
  public Internet within its limits, sending a subscription's headers to another site, or revealing a session's
  credentials;
- the rule lists, downloaded at run time, getting past their checks (hashes and bounds) to route traffic around the
  tunnel, or the lists' update running code or writing outside its store;
- a subscription's address, or the provider's data, reaching logs or files other users can read;
- AmneziaWG's resolver (a dynamic user without privileges): a DNS answer, from the profile's servers or anyone on
  their path, making it or root run code, read or write files, or put an address in the session's sets for a name
  other than the one asked (what a name resolves to is trusted by design: docs/design.md), or the resolver reaching
  anything but those servers through the tunnel;
- the applications' watcher sending another user's traffic, or a connection's for all users, past the tunnel, or
  following anything outside its owner's own units (one user's programs naming their units as a listed application's
  is expected: see README);
- a latency probe reaching anything but the server measured and its DNS query, an address in a private range, or
  leaving the server's credentials in files other users can read; from 0.5.0, a probe through a session reaching
  anything but that session's fetch inbound, its unit's sandbox starting anything else, the session's fetch
  credentials reaching a user, or the fetch service (`plasma-nm-vpn-fetch`) starting a unit or reaching systemd or the
  system bus;
- an application you send through the VPN (from 0.5.0) reaching anything past the tunnel but the local network you
  allowed, while the connection is up, while it reconnects, or under its kill switch's block after a give-up or the
  daemon's death; one user's list, or a connection's, changing where another user's programs go;
- the automatic server choice or the offer (from 0.5.0) probing a server directly, rewriting a connection other than
  its “(auto)” connection, changing that connection's mode, lists, kill switch, local-network or IPv6 setting,
  relaxing its certificate check or key without it being shown, rewriting it while it is connecting, connected or
  blocked, or connecting anything without your press; a provider's text in a notification doing more than showing
  as text;
- the lists' import (your lists from a file) changing anything before you press Save, or sending more past the VPN
  than its preview showed.
- following an application into a unit of another name (from 0.6.0): a unit that came from one through the VPN going
  past it, “directly” passed to anything but the process the session manager started for a listed unit, or a
  Flatpak entry matching another application's sandbox;
- Telegram's networks (from 0.6.0) getting past their bounds into your list, or their update writing outside the
  lists' store; the fetch service reaching anything under `/run` but the sessions' state, the probe sockets and the
  system's resolver, or signalling another process;
- `plasma-nm-vpn-guard --release` (from 0.9.0), which needs no password from the owner of a connection in an active
  session, removing anything but the block a change of network left for that connection: another user's, one left by a
  failure or by the daemon's death, or the protection of a connection that is up;
- **Check** (from 0.9.0) asking anything of Cloudflare past the VPN, or its report holding a name, an address or a secret;
- a provider's text in the editors, the lists dialog or System Settings → VPN (their help buttons included) doing more than
  showing as text.

Bugs in the cores themselves (sing-box, Xray, amneziawg-go, awg) belong to their projects; tell us too if our
packages ship an affected version. The rule lists' content (which sites are listed) belongs to runetfreedom and its
sources.

## Supported versions

Only the latest release gets fixes.
