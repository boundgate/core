# OpenVPN (design, internal)

Status (2026-11-30): built and tested on the lab (section 8). Target: os-policy on OPNsense 26.7.10 / FreeBSD 15.1,
OpenVPN 2.7.9 (stock package), stock OpenVPN MVC model (core 26.7).

**Scope (user decision 2026-11-30): "OpenVPN is OpenVPN".** The page models OpenVPN's own concepts (instances: server
or client, remote access or site to site, TUN or TAP; client specific overrides), in our page style. The reference
firewall's SSL-VPN portal concept was built first and then dropped: its web mode ("Agentless VPN" since 7.6.3) is a
different product and a **separate later item**, not OpenVPN. The engine stays the stock OpenVPN: no own protocol code.

Related: [ipsec-design.md](ipsec-design.md), WireGuard (VPN > WireGuard, same integration patterns),
[users-auth.md](users-auth.md) (firewall users, "Firewall Users" authentication server, identity store).

---

## 1. Stock components and limits (OPNsense 26.7, OpenVPN 2.7.9)

| Part | Files | Notes |
|---|---|---|
| Model | `models/OPNsense/OpenVPN/OpenVPN.xml` + `.php` (Instances, Overwrites = client specific overrides, StaticKeys) | `generateInstanceConfig()` writes `/var/etc/openvpn/instance-<uuid>.conf` |
| Service | `ovpn_service_control.php` (configd `openvpn configure`), `plugins.inc.d/openvpn.inc` | devices `ovpns<vpnid>` / `ovpnc<vpnid>`, group `openvpn`, `openvpn_csc_conf_write()` |
| Events | `ovpn_event.py` -> `user_pass_verify.php` (deferred auth), `client_connect.php` (CSO from Overwrites when no auth), `client_disconnect.sh`, learn-address | |
| Status | `ovpn_status.py`, `kill_session.py` | management socket `/var/etc/openvpn/instance-<uuid>.sock`, **one client at a time** |
| Export | `library/OPNsense/OpenVPN/PlainOpenVPN.php` | .ovpn from `getInstanceById()` + trust store |
| Pages | VPN > OpenVPN: Instances, Client Specific Overrides, Client Export, Connection Status, Log File | in To Sort (PolicyUi/Menu); managed instances / overrides are visible there |

Limits: one address pool per server instance; client specific settings per common name (Overwrites) or from the
authentication backend; **no static-key (shared secret) mode** - OpenVPN 2.7 removed `--secret`, the stock model has
no such mode either, so site to site uses certificates (an optional tls-auth / tls-crypt key protects the control
channel only); no login lockout; no SAML / OIDC (core issue opnsense/core#9451).

---

## 2. Pages (built)

```
VPN
  IPsec Tunnels (10) | WireGuard (20) | OpenVPN (30)
  OpenVPN = /ui/policy_ovpn, tabs Instances (#instances) / Client Overrides (#overrides), like VPN > WireGuard;
            editors #new-instance, #edit-instance=<uuid>, #new-override, #edit-override=<uuid>
Dashboard (all VPN monitors and the VPN map)
  IPsec Monitor (33) | OpenVPN Monitor (34, /ui/policy_ovpn/monitor) | WireGuard Monitor (35) | VPN Location Map (36)
```

Former URLs: /ui/policy_ovpn/settings -> #instances, /ui/policy_ovpn/portals -> #overrides, #monitor -> the Dashboard
page. ACLs: `VPN: OpenVPN Instances`, `VPN: OpenVPN Client Overrides` (each also allows ui/policy_ovpn; the page
shows only the tabs whose API the administrator may use), `Dashboard: OpenVPN Monitor` (End Session also needs VPN
read-write). Read-only profiles: disabled inputs, no Save / Create / End Session; the client download is a read (no
secrets in it).

### 2.1 Instances (list + editor)

List: Name, Role / Type (Server · Remote access · TUN ...), Listen on / Server, Tunnel Network, Interface
(name + device), Description; views List / By role; delete refused while the instance's interface is referenced
(Policy\References, kind interface).

Editor, sections shown only when they apply:
- **General**: Enabled, Name (also the interface name), Role (Server / Client), Type (Remote access / Site to site;
  clients are always site to site), Device (TUN routed / TAP layer 2, help explains bridging), Description.
- **Connection**: server: Listen on Interface(s) (Local-In rows), Protocol, Port, Server Certificate, Idle logout
  (remote access), advanced: Require client certificate, Authentication timeout (auth-gen-token lifetime), Login
  attempt limit / Block duration, One connection per user. Client: Remote server(s) (one per row, host[:port]),
  Port, Client Certificate.
- **Authentication** (remote access): User Group (one firewall user group, section 5).
- **Tunnel** (servers): TUN: IPv4 / IPv6 tunnel networks; TAP: firewall address + client range (server-bridge), or
  empty = bridged into another network (Network > Interfaces > Bridge; clients use that network's DHCP, no routes
  pushed).
- **Networks**: remote access: Client traffic Split / Full tunnel, Networks (address objects host / network or CIDRs,
  FQDN entries left out; pushed per client at sign-in, so no redeploy problem); site to site: Local networks (pushed
  to the peers), Remote networks (routed here, gateway-less like IPsec / WireGuard tunnels), Peer certificate name.
- **DNS** (remote access): This firewall (its tunnel addresses) / Specify (up to 4) / None, DNS suffix.
- Aside: Download client configuration (remote access servers), how it works, related pages.

### 2.2 Client Overrides (list + editor)

Applies to: User group, User (remote access) or Certificate name (site to site peer); Instances (empty = all server
instances); Block; Additional networks (union with the instance's); Networks behind the peer (certificate names);
DNS Same as server / Specify; fixed IPv4 / IPv6 tunnel address (user / certificate name). User and group overrides
are evaluated at every sign-in (all matching overrides apply, networks add up, the first DNS setting wins);
certificate name overrides are written as stock client specific overrides by the apply (iroute of the peer's
networks).

### 2.3 Dashboard > OpenVPN Monitor

One row per connected user / peer of each server, one row per client instance, servers without clients as
"Listening"; columns Instance, Status, User / Peer, User Groups, Remote Host, Tunnel IP (v4 + v6), Authentication,
Duration, Bytes In / Out (hidden: Cipher); views By instance / List; End Session (management `client-kill <cid> HALT`:
the client exits instead of reconnecting; identity rows removed at once); refresh every 10 s.

---

## 3. Engine integration (built)

- **Model** `//OPNsense/PolicyOvpn` 1.1.0: `instances.instance` (role, type, device, listen, certificates, sources,
  groups, pools, TAP address / range, tunnel mode, networks, remote networks, peer CN, DNS, managed `stock`, `ifkey`,
  `overwrite`), `overrides.override`. Migration M1_1_0 turned the earlier settings / portals / mapping into one remote
  access instance "OpenVPN" (same stock instance and interface opt5, so policies kept working) and one group override
  per mapping row with the portal's routes.
- **Apply** (`library/PolicyOvpn/Apply.php`, configd `policy_ovpn apply`, run by every save / delete): per instance
  one managed stock instance (remote access: authentication through "Firewall Users", username as common name,
  auth-gen-token, pushed inactive; site to site server: client certificates required, push of the local networks,
  routes of the remote networks; client: remote(s), client certificate, routes; TAP: server-bridge), one assigned
  interface named after the instance (TAP with an address: static address on it), managed stock Overwrites for the
  peer and certificate name overrides; instances / interfaces / overrides no longer ours are removed (state file
  `/var/db/ospolicy_ovpn/applied.json`). Then stock `openvpn configure`, interface registration, interface reconfigure
  (TAP), filter and route reload.
- **Network > Interfaces**: instance interfaces nested under their first listen / outgoing interface
  (`PolicyOvpn::tunnelInterfaces()` in `PolicyNet\InterfaceInventory`, type "OpenVPN").
- **Local-In**: one row per listen interface of every managed server instance (`OpenVPN-UDP-1194` ...), with reply-to;
  other stock instances keep the generic any-interface row.
- **Sign-in** (`Auth/PolicyUsers.php` + `library/PolicyOvpn/Session.php`, remote access only): lockout per client
  address; password check (`PolicyUser\Authenticator`); user source must be one of the instance's sources; user must
  be in an allowed group; blocking override refuses; client specific settings (full tunnel `redirect-gateway def1
  [ipv6]` or the networks of the instance + overrides, DNS, suffix, fixed address) handed to the stock
  `user_pass_verify.php` as auth property `ovpn_cso` (stock change: 4 lines in `parse_auth_properties()`).
- **Identity** (`scripts/policy_ovpn/session.py`, from the stock `ovpn_event.py`, 2 guarded calls): remote access
  only; learn-address -> `identity.seen_logon()` source `openvpn` with method / server / groups, both tunnel addresses
  one device (`ovpn-<client id>`); delete / disconnect / End Session remove rows; `session.py sync` (cron every minute
  while a remote access instance is enabled) follows `status 3`. TAP remote access users are not mapped (learn-address
  reports MAC addresses there) - gap.

---

## 4. VPN provider as WAN (client role, built)

- Type **VPN provider (WAN)** for clients. Instances list: **Import Provider Profile** (.ovpn with inline `<ca>`,
  `<cert>` + `<key>`, `<tls-auth>` / `<tls-crypt>`; remote(s), proto, port, dev, cipher / data-ciphers, auth):
  library `PolicyOvpn\Import` creates the trust store CA (and client certificate), a stock static key and a disabled
  provider instance (API `instances/import`); external file references, tls-crypt-v2 and compression are reported
  and left out. The editor then takes user name / password (the password is never returned by the API; empty
  keeps it).
- Nothing the provider pushes changes the routing table: `pull-filter ignore` for redirect-gateway, route, route-ipv6,
  dhcp-option, block-outside-dns, dns (option "Accept routes from the provider" off by default). Not `route-nopull`:
  it would also drop route-gateway, and the gateway address is needed. Stock hook: `OpenVPN::generateInstanceConfig()`
  calls `PolicyOvpn\Apply::extraOptions()` before writing the file (4 lines).
- Gateway: the stock dynamic gateway of assigned OpenVPN client interfaces, `<NAME>_VPNV4` / `_VPNV6`, address from
  the link-up script; for topology subnet without pushed routes the stock script found no address, so
  `ovpn-linkup` falls back to the first address of the tunnel network (stock change, 4 lines). Usable in static
  routes, policy routes, SD-WAN members / health checks and Central SNAT (the interface is a normal assigned interface).
- The interface gets the **WAN role** (PolicyNet interface meta). Management and the default route never move: the
  default gateway is unchanged, only explicit routes / policy routes send traffic into the tunnel.

## 5. Remote access authentication: one user group (built, user direction)

A remote access instance selects **one user group** (User & Authentication > User Groups). Sign-in
(`PolicyOvpn\Session::authenticate`, reusing `PolicyUser\Authenticator`): a user with a user record (local member, or a
remote user of User Definition) is checked as usual and must end up in the group; any other name is checked only
against the LDAP / RADIUS servers of the group's remote entries, in order (`Authenticator::authenticateInGroup`), the
entry's group filter decides. Client overrides by group match all resolved groups of the user (e.g. LDAP memberOf
mapped to Lab-AD-Staff). Migration 1.1.1: an instance with exactly one allowed group keeps it, others are disabled
until a group is selected (syslog).

## 6. Single sign-on (OIDC, built)

User decision: ship openvpn-auth-oauth2 (MIT, maintained) from our package repository, plugin mode.

- **Package**: `boundgate/ports/openvpn-auth-oauth2/` (package.json, build.sh, build_pkg.py) packages the upstream
  FreeBSD amd64 release artifact (sha256 pinned, equal to the release's checksums.txt) as `openvpn-auth-oauth2-2.3.4`
  (daemon `/usr/local/sbin/openvpn-auth-oauth2`, plugin `/usr/local/lib/openvpn/plugins/openvpn-auth-oauth2.so`,
  licences), same name / origin as the FreeBSD port (whose package has no plugin). Reproducible (two builds, identical
  sha256 ae02deb3...). `PLUGIN_DEPENDS += openvpn-auth-oauth2` in os-policy/Makefile; board note on "Custom package repo".
- **Instance**: remote access, TUN, Authentication method *User name and password* / *Single sign-on (OIDC)*; issuer
  URL, client ID, client secret (write only: never returned, empty keeps it), scopes (one per row), group claim
  (default `groups`), sign-in port (HTTPS, default 9443; Local-In row on the listen interfaces). The info panel shows the
  redirect URI to register (`https://<server address>:<port>/oauth2/callback`).
- **Engine** (`PolicyOvpn\Sso`, `Apply::extraOptions`): the stock instance gets `plugin <so> "tcp://127.0.0.1:<19000+vpnid>"
  "<password file>"`, `auth-user-pass-optional`, `auth-gen-token <auth timeout> 0 external-auth` (the plugin needs the
  session id), no password script; one daemon per instance (daemon(8), config `/var/etc/openvpn-auth-oauth2/<stock>/`,
  0600 files: config.yaml, plugin password, cookie secret, client secret, TLS certificate + key of the instance's server
  certificate), started by the apply and at boot (`policy_ovpn_configure` bootup).
- **Stock change found necessary**: the plugin is a Go shared library; its runtime threads do not survive OpenVPN's
  own `daemon` fork (plugin socket accepted but never answered: one thread left). SSO instances therefore run without
  the `daemon` option (logging with `syslog <name>`), and the stock `ovpn_service_control.php` starts an instance whose
  configuration has no `daemon` line under `/usr/sbin/daemon -f` (6 lines). Stop / status are unchanged (writepid).
- **Groups**: the daemon's `validate.groups` = the instance's **user group name**: the identity provider must put that
  name into the group claim (proposal built: by group name; mapping IdP group values through the user group's remote
  rows - a pseudo server "SSO" - needs the User Groups editor and is left for later). On the firewall the SSO user's
  groups are the instance's user group (the IdP vouched for it), so overrides / policies by that group apply.
- **client-connect** (`scripts/policy_ovpn/sso_connect.php`): policy check (section 6.1), client overrides and the
  instance's networks / DNS written to OpenVPN's dynamic client config, the sign-in record for the identity store
  (method `sso`, server = issuer host); learn-address maps the tunnel addresses like password users.
- **Clients**: the download adds `auth-user-pass` (any user name / password) and `setenv IV_SSO openurl,webauth` and the
  page notes the clients: openvpn-gui 2.6+, Tunnelblick 4, Viscosity, openvpn3 (Linux); OpenVPN Connect partly; not
  NetworkManager-openvpn; plain `openvpn` 2.6 receives the URL (log / management) but opens no browser.

## 6.1 Users in no OpenVPN policy are refused (built, user decision)

At sign-in (password users) and in client-connect (SSO users) a remote access user is accepted only if an enabled
**accept** policy has the instance's interface as incoming interface (or "any") and its source admits the user:
source users / groups contain the user or one of its groups, or the policy has no users (**address-only source
counts as allowing every user** - decision taken). Otherwise refused with the log line "no enabled firewall policy
from interface <name> (<optN>) admits user <user> (groups: ...)". Site to site and client instances are exempt. The
instances list shows a warning icon and the editor a warning panel while no policy uses the interface.

## 6.2 Default ports of new instances (built, user decision)

A new instance starts as UDP 443 when no OpenVPN server uses UDP 443 (UDP 443 is free on the lab box: the web GUI
and DNS over HTTPS use TCP), otherwise 1194 or the next free port; switching a new instance to site to site / client
suggests 1194 / the next free port. Existing instances keep their ports.

## 7. Test plan and results (2026-11-30, lab)

Client the Linux test host (openvpn 2.6.19 from Ubuntu .debs fetched outside the proxy, hashes checked against the Ubuntu index).

| Test | Result |
|---|---|
| Migration 1.0 -> 1.1 (server + portals + mapping -> instance "OpenVPN" + 2 group overrides) | same stock instance, interface opt5, policy untouched |
| Remote access TUN, local user `test-user` (Lab-OVPN) | connects, 10.255.20.x + fdab:255:20::x, group override route 192.0.2.178/32 + 2001:db8:...::178/128 and DNS pushed, ping v4 + v6 through the user-group policy |
| Remote access, AD user `multiuser` (LDAP AD, Lab-AD-Staff) | refused while AD was not a user source (logged), connects after adding AD |
| User outside the allowed groups (`ovpn-test2`, temporary) | refused, logged "in none of the user groups" |
| Lockout | 2 failures -> address blocked 60 s |
| End Session (monitor API) | client halts, identity rows removed |
| Site to site TUN, firewall server (`lab-s2s`, UDP 1195), the Linux test host client with certificate CN ovpn-lab-peer | up; firewall reaches 10.255.26.1 behind the peer (route + iroute), local network pushed to the peer |
| TAP (`lab-tap`, UDP 1196, firewall 10.255.27.1/24, range .100-.150, not bridged) | up, the Linux test host tap0 10.255.27.100, firewall pings it |
| Firewall as client (`lab-client`) to the Linux test host server UDP 1197 | up after allowing UDP 1197 in the Linux test host's ufw; 10.255.28.2, firewall reaches 10.255.29.1 via the remote network route |
| Monitor | all four instances: Listening / Connected with peer, remote host, tunnel IP, bytes |
| Network > Interfaces | ovpns1/2/3 and ovpnc4 nested under port1 (LAN), type OpenVPN |

| Provider: profile import (CA, client cert + key, tls-crypt, remote, cipher, auth) as `lab-prov`, the Linux test host server UDP 1198 pushing redirect-gateway def1, a route and DNS | instance up (10.255.24.2); the pushes are "removed by filter"; no 0/1, 128/1 or 10.255.25.0/24 route; default route unchanged (WAN) |
| Provider gateway | LAB-PROV_VPNV4 10.255.24.1 online, offered in the policy route / static route gateway pickers |
| Policy route + SNAT | the Windows test host -> 10.255.25.1 policy-routed into lab-prov, firewall policy LAN -> lab-prov, Central SNAT to the interface address: ping replies, pf state shows 10.255.24.2 as source |
| One user group (VPN-Users = test-user + AD entry limited to FW-Staff) | local and AD user connect (group overrides still apply), local user outside the group refused ("not in user group VPN-Users") |

| SSO package | built twice (identical sha256), `pkg add` on the box: daemon 2.3.4 + plugin |
| SSO instance `lab-sso` (new: UDP 443 suggested and used, issuer https://accounts.google.com with a dummy client id for the lab, user group VPN-Users) | plugin loads, daemon connects to it (after the foreground fix), discovery of the issuer works, HTTPS sign-in listener 9443 + Local-In row |
| openvpn 2.6 client without web auth | refused cleanly: "OpenVPN Client does not support SSO authentication via webauth" |
| openvpn 2.6 client with `IV_SSO openurl,webauth` | AUTH_PENDING, `WEB_AUTH::https://192.0.2.1:9443/oauth2/start?state=...`; opening it redirects (302) to the provider's authorize endpoint with our client id, PKCE, nonce and redirect URI `https://192.0.2.1:9443/oauth2/callback` |
| Daemon down | client gets AUTH_FAILED, plugin logs the missing management client; the next apply restarts the daemon |
| End to end with a real IdP | **not tested**: no identity provider in the lab (Keycloak / Dex not available as packages for the Linux test host without the proxy); the sign-in after the IdP (callback, group claim, client-connect) is untested |
| Policy check | user in Lab-OVPN refused while the only policy from opt5 admitted Lab-AD-Staff ("no enabled firewall policy ... admits user test-user"); admitted again after restoring; with the policy disabled the instance shows the warning |
| Interface names | descriptions now stock-safe (`lab_s2s`, `lab_prov`, ...), gateways `LAB_PROV_VPNV4`, `LAB_CLIENT_VPNV4`, `LAB_S2S_GW`; the policy route uses the interface (dynamic gateway) and kept working |

Earlier phase (still valid): TCP 10443 works; TCP 443 on LAN failed in the lab (unbound DoH on 192.0.2.1:443, a
reset on the IPv6 LAN address; TCP 443 is meant for WAN listeners, untested there).

Screenshots: `vm/shots/ovpn-inst/` (instances, editors remote access / site to site / client, overrides, override
editor, monitor, interfaces), earlier `vm/shots/ovpn-pages*`, `ovpn-tabs*`, `ovpn-dash`.

---

## 8. Phases

| Phase | Content | State |
|---|---|---|
| 1 | Instances (all roles / types / devices), client overrides, apply, interfaces + nesting, Local-In, sign-in checks, identity, monitor, End Session, download | **built, tested** |
| 2 | VPN provider client (section 4), one user group per remote access instance (section 5) | **built, tested** |
| 2b | tls-crypt key option for our servers; per-user client certificates; TAP remote access identity (from status); provider health checks configured by default | open |
| 4 | SSO (section 6), policy check (6.1), default ports (6.2) | **built**; SSO end to end with an IdP open |
| later | Agentless (web) VPN as its own product | separate item |
| decided | policy-derived split routes: moot (instances push their own networks, overrides add per group) | dropped |

## 9. Open decisions for the user

1. **SSO group mapping**: by group name (built) or through remote rows of the user group (pseudo server "SSO"), which
   would also allow mapping several IdP groups to one user group.
2. **SSO end-to-end test**: provide a test IdP (e.g. Keycloak on a lab VM) or a test tenant (Entra ID / Google).
