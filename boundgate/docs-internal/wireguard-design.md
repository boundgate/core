# WireGuard VPN (design, internal)

Status (2026-11-30): design written, phase 1 built (section 12 lists what was built, tested and left open).
Target: os-policy on OPNsense 26.7.10 / FreeBSD 15.1 (`if_wg.ko` in the kernel, `wireguard-tools` `/usr/bin/wg`).

The reference firewall has no WireGuard. The pages follow the reference look of our **VPN > IPsec Tunnels**
([ipsec-design.md](ipsec-design.md): list + full page editor in sections + monitor, tunnel interface nested under
its outgoing port in Network > Interfaces, routes without gateway, Local-In rows, SD-WAN member later); the content
is our design. Engine: the **stock OPNsense WireGuard** in core (models `OPNsense/Wireguard`, configd actions,
`wg-service-control.php`), wrapped, no own protocol code.

---

## 1. Stock component inventory

| Part | Files | What it does |
|---|---|---|
| Models | `models/OPNsense/Wireguard/General.xml` (`//OPNsense/wireguard/general`: `enabled`), `Server.xml` (`//OPNsense/wireguard/server/servers/server`), `Client.xml` (`//OPNsense/wireguard/client/clients/client`), field types `ServerField` (virtual `interface` = `wg<instance>`, `cnfFilename`, `statFilename`), `ClientField` (virtual back reference `servers`) | Instance: enabled, name (1-64 `[0-9a-zA-Z._-]`), instance (AutoNumber -> device `wgN`), pubkey, privkey, port, mtu, dns (unused by the engine), tunneladdress (list, CIDR), disableroutes, gateway, carp_depend_on, peers (relation, multiple), debug; peer generator defaults `endpoint`, `peer_dns`, `allowed_ips`. Peer: enabled, name, pubkey (unique per serveraddress+serverport), psk, tunneladdress (= AllowedIPs, list, CIDR required), serveraddress / serverport (= Endpoint), keepalive, **privkey** ("peer generator storage": the stock generator can already keep a client private key) |
| API | `controllers/OPNsense/Wireguard/Api/{General,Server,Client,Service}Controller.php` | CRUD; `server/key_pair` and `client/psk` (configd `wireguard gen_keypair` / `gen_psk`); `client/get_server_info` (next free address per family of an instance); `client/add_client_builder` (peer generator save); `service/reconfigure` (interface registration, template reload, `wireguard configure`), `service/show` (`wg show all dump` without private keys / PSKs, peer name, handshake age, online if <= 300 s) |
| Generation | `service/templates/OPNsense/Wireguard/wireguard-server.conf` -> `/usr/local/etc/wireguard/wgN.conf` (0600) | `[Interface] PrivateKey, ListenPort`, per enabled peer `[Peer] PublicKey, PresharedKey, Endpoint, AllowedIPs, PersistentKeepalive` |
| Runtime | `scripts/wireguard/wg-service-control.php` (configd `wireguard start|stop|restart|configure [uuid]`) | creates `wgN` (group `wireguard`), `wg syncconf`, interface addresses (`ifconfig alias`), MTU, debug; **routes**: unless `disableroutes`, one `route add -interface wgN` per enabled peer AllowedIPs (0/0 split into two halves, the instance's own subnets skipped); with `disableroutes` + `gateway` only a host route to the gateway; `configure` reloads in place (`syncconf`) when only peers changed, else flushes addresses and restarts; stop destroys the device; CARP: interface down while BACKUP |
| Plugin | `etc/inc/plugins.inc.d/wireguard.inc` | services per instance, syslog facility `wireguard`, interface group `wireguard` ("WireGuard (Group)"), devices `^wg` (assignable, volatile), `newwanip` -> `wg syncconf`, `vpn` -> `wireguard configure`, XMLRPC section |
| Other scripts | `gen_keypair.py`, `reresolve-dns.py` (cron "Renew DNS for WireGuard"), `wg_show.py` | |
| Pages | `/ui/wireguard/general` (Instances, Peers, Peer generator with QR via the bundled `jquery.qrcode.js` / `qrcode.js`), `/ui/wireguard/diagnostics`, log file, dashboard widget `Wireguard.js` | |
| Ours already touching it | `Policy/LocalInCompiler.php` (one Local-In row per enabled instance, interface "any"), `PolicyNet/InterfaceInventory.php` (kind tunnel, label "WireGuard") | |

Limits of the stock engine:

- No listen address: an instance listens on every address (`wg` has no bind option). The "interface" of an
  instance is ours (Local-In row, nesting, endpoint default); answers leave by routing (see 5.3).
- One AllowedIPs list per peer: tunnel addresses and networks behind the peer are the same list; we split it for
  display (host routes /32 and /128 = tunnel addresses, the rest = networks behind the peer).
- No per peer up/down; only the instance (`wireguard stop|start <uuid>` destroys / recreates the device). Single
  peers are switched by enabling / disabling them (`syncconf`, no restart).
- No user concept, no identity; handshake data only from `wg show`.
- Stock API returns `privkey` and `psk` to anyone with the stock WireGuard privilege (also the server private key);
  see 8.3.
- `dns` on the instance is stored but unused by the engine.

---

## 2. Concept

- **Peers first.** Every peer is a normal WireGuard peer: own key pair, own tunnel address(es) IPv4 and/or IPv6.
  One device = one peer. A peer has an optional **User** (a firewall user record: local, LDAP/AD or RADIUS user of
  User & Authentication > User Definition), so the firewall knows whose device it is. A user with three devices has
  three peers. Peers without a user (site to site, unassigned) are matched by address only.
- **WireGuard interfaces** = stock instances (`wgN`), each assigned automatically as an interface (description =
  instance name), nested under its outgoing port, usable in policies, Local-In, central SNAT, routes, SD-WAN later.
- The pages edit the **stock records** (no copy of the engine data). Our extra data lives in a small side model
  `//OPNsense/PolicyWireguard` keyed by the stock uuids (user link, device settings, parent interface, allowed
  groups, suspension marker). Stock pages keep working on the same records (moved to To Sort automatically: VPN is
  a MIXED section in `PolicyUi/Menu`, only our pages stay).

---

## 3. Pages

### 3.1 Menu

```
VPN
  IPsec Tunnels          (other agent)
  WireGuard              /ui/policy_wireguard   tabs: Peers | Interfaces (#monitor redirects to the Dashboard page)
Dashboard
  WireGuard Monitor      /ui/policy_wireguard/monitor   (order 35, after IPsec 33 / OpenVPN 34, before VPN Location Map 36)
  VPN Location Map       (other agent; WireGuard peers later through the shared monitor contract)
To Sort > VPN: WireGuard: Instances, Peers, Peer generator, Status, Log File (stock, unchanged)
```

Privileges `page-policywireguard` "VPN: WireGuard" (area VPN) and `page-policywireguard-monitor` "Dashboard:
WireGuard Monitor" (area Dashboard). Read-only profiles see lists, editors (disabled) and
the monitor, never a secret (section 8).

### 3.2 Peers tab (default)

List like IPsec Tunnels (OSP.List): grouped **by interface** (default view) or flat. Columns: **Peer** (name +
endpoint/sub line), **User** (linked user or "-"), **Type** (Remote access device / Site to site), **Tunnel
Address** (one per line, IPv4 first), **Networks** (behind the peer; hidden for devices), **Status** (Up = handshake
<= 180 s, Idle, Never, Disabled, Suspended: <reason>), **Last Handshake**, **Ref.** (hidden), Comments (hidden).
Toolbar: **Create New** (split: Add device (QR) / Add peer / Pair a firewall), **Import** (paste / file / picture /
camera), Refresh. Row actions: Edit, Clone, Delete, Enable / Disable, **Show QR / Download .conf** (device peers
with a stored private key, admins with write access only), Rotate keys.

### 3.3 Peer editor (full page, `#new-peer`, `#edit-peer=<uuid>`)

| Section | Field | Stock / ours | Notes |
|---|---|---|---|
| (top) | Name | stock `name` | 1-64 `[0-9a-zA-Z._-]` (stock rule) |
| | Status | stock `enabled` | suspended peers show the reason |
| | Comments | ours | |
| Peer | Interface | stock `servers` relation (one) | WireGuard interface the peer belongs to |
| | Type | ours `kind` | Remote access device / Site to site |
| | User | ours `user` (PolicyUser user uuid) | remote access only; picker of local, LDAP and RADIUS user records |
| Keys | Public key | stock `pubkey` | required; **Generate key pair on this firewall** (device: keeps the private key) |
| | Private key | stock `privkey` | never shown: "Stored on this firewall" / "Not stored"; actions Show QR, Download .conf, Rotate |
| | Pre-shared key | stock `psk` | switch + Generate; "stored", never shown except inside the .conf/QR |
| Addresses | Tunnel addresses | stock `tunneladdress` (host part) | multitext, one per row; **Next free** fills the next address of each instance subnet (stock `get_server_info` logic) |
| | Networks behind the peer | stock `tunneladdress` (rest) | multitext; site to site: routed to the interface ("Add route") |
| | Endpoint / Port | stock `serveraddress` / `serverport` | optional (peers that connect to us need none) |
| | Persistent keepalive | stock `keepalive` | |
| Device configuration (remote access) | DNS servers | ours `client_dns` | default: the interface's device DNS |
| | Allowed IPs | ours `client_mode` (full / split) + `client_allowed` | full = 0.0.0.0/0, ::/0; split = networks, one per row |
| | Endpoint | ours `client_endpoint` | default: the interface's public endpoint |

Overlap check on save: a tunnel address or network may not overlap another peer of the same interface, the
interface's own address (only as host route inside its subnet), or the management LAN of the session.

### 3.4 Interfaces tab and editor (`#new`, `#edit=<uuid>`)

List: **Name**, **Interface Binding** (parent port), **Listen Port**, **Tunnel Address**, **Peers** (count, up),
**Status** (Up / Down / Disabled) with Bring Up / Bring Down, **Public Key** (hidden), **Ref.**.

Editor sections: **General** Name, Status, Comments; **Network** Interface (outgoing port: Local-In row, nesting,
default endpoint), Listen port (51820), Tunnel addresses (own address with prefix, IPv4 and IPv6, one per row), MTU
(advanced), **Add route** (stock `disableroutes` inverted: networks behind the peers are routed to the interface);
**Keys** Public key (shown, copy), Private key (generated on create, "Stored", **Rotate** with a warning that every
peer needs the new public key); **Remote access defaults** Public endpoint (host name or address the devices dial,
default the interface's address), DNS servers for devices (one per row), Allowed IPs for devices (Full tunnel /
Split + networks), Persistent keepalive for devices (25), **Allowed user groups** (one per row: only users in these
groups may own an active peer; empty = any linked user).

### 3.5 Dashboard > WireGuard Monitor (user decision 2026-11-30: all VPN monitors in the Dashboard)

Built like Dashboard > IPsec Monitor: summary cards (handshake age, peer status; a legend entry filters the list),
peers grouped by interface. Privilege "Dashboard: WireGuard Monitor" (`ui/policy_wireguard/monitor`,
`api/policy_wireguard/monitor/*`); Bring Up / Bring Down also need VPN Read-Write (`$ospWriteAlso`). Original plan:

One row per peer (grouped by interface): Peer, User, Tunnel address, Endpoint (current outer address:port), Latest
handshake (age), Received / Sent bytes, Status; interface header rows with Bring Up / Bring Down. Refresh every 5 s
while visible. Data: `configctl policy_wireguard status` (`wg show all` handshakes / endpoints / transfer, no keys).
Shared monitor contract of ipsec-design 4.14 (`{tunnel, kind, peers: [{id, user, outer, inner, state, bytes,
since}]}`) is the shape of the status endpoint, so the VPN Location Map can plot WireGuard peers later.

### 3.6 Add device (QR)

"Create New > Add device": a short form (Interface, Name, User, DNS / Allowed IPs prefilled from the interface,
pre-shared key on by default). Save generates the client key pair **on the firewall**, the next free tunnel
addresses, stores the peer and opens the **Device configuration** dialog: QR code (bundled `qrcode.js`, error
correction M) + `.conf` text + **Download** (`<peer>.conf`). For remote access peers the firewall keeps the client
private key, so the dialog can be opened again later (Show QR), or the keys rotated (old key immediately invalid).

---

## 4. Identity integration

- Collector daemon `scripts/policy_wireguard/wgidentity.py` (`daemon(8)`, service "WireGuard user mapping") runs
  while at least one enabled peer has a user. Every 10 s: `wg show all latest-handshakes` + `endpoints` (no
  `dump`: it carries private keys and PSKs), map file `/var/db/ospolicy_wireguard/peers.json` (0600, written by
  apply: public key -> peer, interface, user, groups of the user record, LDAP server and remote name).
- A peer with a handshake younger than **180 s** (WireGuard's REJECT_AFTER_TIME: older session keys can not carry
  traffic) maps **each tunnel address** (host entries only, networks never) to its user:
  `identity.seen_logon(user, ip, groups, source='wireguard', method='peer-key', server='<interface>/<peer>',
  ttl = 180 - age + 15)`, replacing another WireGuard user on that address. Stale peers' rows expire by their TTL;
  rows of peers that lost their user or vanished are removed at once. `sync_tables()` after a change, so policies
  with users / groups match within one tick.
- Groups: local users: groups listing the user record; LDAP users: memberOf via the LDAP server of the record
  (`logon_ad.Groups`, cached 10 min, fail closed), turned into firewall groups like `Authenticator::groupsOf()`.
  RADIUS users: groups listing the record (no live Class without a login).
- User Monitor: source **WireGuard**, method **Peer key (<interface>/<peer>)**; IPv4 + IPv6 of one peer are one
  device row (identity.py `device_rows()` groups WireGuard rows by peer instead of MAC/address).
- Log & Report attribution works through the identity history (no change).
- Recommendation in the device config: `PersistentKeepalive = 25`, so an idle device keeps a fresh handshake and
  the mapping does not lapse (without it, the first packets after an idle period are matched before the next tick).

### 4.1 Disabling users (designed; proposed rule, decision 3)

A user-linked peer is **active** only while: the user record exists, is enabled, not expired, and (when the
interface lists Allowed user groups) the user is in one of them. Otherwise apply **suspends** the peer: stock
`enabled = 0` plus our marker `suspended = <reason>` (user deleted / disabled / expired / not in an allowed group);
when the reason goes away the peer is re-enabled automatically (only peers we suspended). The list shows
"Suspended: <reason>". Checks run on every apply, every minute in the collector (it calls `configctl
policy_wireguard sync` when a user's state or LDAP groups changed) and on user / group saves (hook in the
PolicyUser save path, later). Deleting a user does not delete peers (the device may move to another user).

---

## 5. Interface, policy, route integration

### 5.1 Interface assignment and nesting

- Apply assigns every enabled stock instance automatically (optN, `if = wgN`, description = instance name, enabled,
  no IPv4/IPv6 configuration type: the stock engine sets the tunnel addresses), records the keys in
  `general.managed_ifs`, and removes assignments of deleted instances that it created (never others).
- `PolicyNet\InterfaceInventory` gets a small hook like the IPsec one: `PolicyWireguard\Interfaces::tunnelInterfaces()`
  -> devices `wgN` kind `tunnel`, parent = the instance's interface (port), name = instance name. Status = interface
  up and at least one peer with a recent handshake ("up"), else "down".
- Existing stock instances already assigned by hand keep their assignment (apply adopts it, does not rename).

### 5.2 Policies, NAT, Local-In

- Policies use the WireGuard interface like any port; deny by default (no automatic allow rules for tunnel
  traffic). Policies by **user / group** match device peers through the identity tables (section 4).
- Central SNAT: nothing implicit; remote access to the internet needs a policy wg -> WAN with SNAT.
- Local-In: the existing WireGuard row becomes per instance on its interface (with reply-to like other per-interface
  rows), service `WireGuard <name>`, UDP listen port, read-only with the owner "WireGuard <name>". Instances without
  an interface keep the old row on "any".

### 5.3 Routes

- **Add route** (stock routing, default on): networks behind the peers (AllowedIPs except the instance's own
  subnets) are routed to `wgN` (`route add -interface`), no gateway, like the reference's IPsec "Add route".
- Static Routes to a WireGuard interface without gateway: `PolicyRoute::tunnels()` hook (phase 2): WireGuard is
  point-to-multipoint, so a static route also needs the destination in a peer's AllowedIPs (cryptokey routing);
  the route editor checks it and says which peer carries it.
- Outer traffic (UDP to the peers) follows the routing table; replies to a peer that came in on WAN2 leave by the
  default route unless policy routing / SD-WAN force-gateway rules cover the firewall's own traffic (phase 3,
  multi-WAN).

### 5.4 SD-WAN (hook)

`Interfaces::tunnelInterfaces()` returns `remote` (a peer tunnel address when the interface has exactly one peer)
so `PolicySdwan\Members::resolve()` can later use a site-to-site WireGuard interface as member (health check
through the tunnel to the remote tunnel address). Not built.

---

## 6. QR and import

### 6.1 Libraries (bundled, no CDN, no fetch from the browser)

| Use | Library | Version | Licence | File |
|---|---|---|---|---|
| QR generate | `qrcode.js` (Kazuhiko Arase, QR Code Generator) + `jquery.qrcode.js` wrapper | as shipped by OPNsense core (stock `www/js/`) | MIT | stock, reused |
| QR decode | **jsQR** (cozmo/jsQR) | 1.4.0 (npm `jsqr`, integrity sha512-dxLob7q6...U/A==, tarball sha1 8efb8d0a7cc6863cb6d95116b9069123ce9eb2d1) | Apache-2.0 | `www/js/policy_wireguard/jsQR.js` + `jsQR.LICENSE` |
| QR decode (fast path) | the browser's `BarcodeDetector` (Chromium, Safari) when present | - | - | - |

jsQR is stable but not actively developed (last release 2021); alternatives if it must be replaced: zxing-js/library
(Apache-2.0, maintenance mode), zxing-cpp WebAssembly build (Apache-2.0, active). Decision 6.

### 6.2 Import sources

Import dialog (list toolbar): **Paste / file** (`.conf` text or a `.conf` file, read with FileReader), **Picture**
(PNG/JPEG of a QR, decoded in the browser), **Camera** (`getUserMedia`, back camera preferred; the GUI is HTTPS,
so browsers allow it; the stream stops when the dialog closes). Nothing leaves the browser until the review is
saved; the text is never logged (the save request is a normal POST; the API never logs bodies).

### 6.3 Import kinds and review

Parser (browser) reads wg-quick syntax: `[Interface]` PrivateKey, Address, DNS, ListenPort, MTU; `[Peer]` PublicKey,
PresharedKey, AllowedIPs, Endpoint, PersistentKeepalive; our pairing comments (6.4).

- **Client device config** (has `[Interface] PrivateKey` and one `[Peer]` that is this firewall): import as a
  remote access peer: public key derived from the private key **on the firewall at save** (`wg pubkey`, stdin, no
  configd), tunnel addresses = `Address` (as host entries), device DNS / allowed IPs / endpoint from the file, PSK
  kept, private key kept (it is the device's), optional user link. The review warns when the file's server public
  key is not one of our interfaces.
- **Peer list only** (`[Peer]` blocks, e.g. exported from another system): one peer per block, AllowedIPs split into
  tunnel addresses / networks.
- **Pairing config of another firewall** (6.4): creates the peer (its public key, endpoint, tunnel address, networks
  behind it) on the chosen local interface, adds the interface's own tunnel address from the pairing subnet when the
  interface has none, Add route on; then shows **our** pairing QR for the other box.
- Review screen: every value that will be saved, keys shown as "present" (never in clear), conflicts (overlapping
  addresses / networks, public key already used) as errors, the target interface and user selectable.

### 6.4 Pairing two firewalls (no private key leaves a box)

Box A, "Create New > Pair a firewall": shows a pairing QR / text:

```
# WireGuard pairing v1
[Peer]
PublicKey = <A public key>
Endpoint = <A public endpoint>:<port>
AllowedIPs = <A tunnel address>/32, <A tunnel address v6>/128, <networks behind A>
# TunnelNetwork = 10.255.19.0/30, fd00:255:19::/64
# Name = <A host name>
```

Box B imports it: peer "A" on B's chosen interface (AllowedIPs as above, endpoint A, keepalive 25), B's interface
gets the next free address of `TunnelNetwork` if it has none, then B shows its own pairing QR; A imports it the same
way. Each box keeps its own private key; a pre-shared key is optional and then exchanged out of band (typed on both).

---

## 7. Model `//OPNsense/PolicyWireguard`

```
general: managed_ifs (assigned interface keys we created), stale_after (180 s)
instances/instance: server (stock uuid, unique), interface (parent port key), comments, endpoint (public host),
    client_dns (one per row), client_mode (full | split), client_allowed (networks), client_keepalive (25),
    allowed_groups (user group names, one per row)
peers/peer: client (stock uuid, unique), kind (device | site), user (PolicyUser user uuid), comments,
    client_dns, client_mode (inherit | full | split), client_allowed, client_endpoint, suspended (reason, managed)
```

Side records of stock records that are gone are dropped on the next save / apply. Stock fields are edited through
the stock models (`Server`, `Client`) inside the same config lock, validated by the stock model, then ours.

---

## 8. Key storage and read-only handling

### 8.1 Storage

- Instance private key: stock `server.privkey` (config.xml), generated on the firewall.
- Device private key (remote access peers created by Add device or imported with a key): stock `client.privkey`
  (config.xml), same protection as the server key (config.xml is root only; backups contain it like every other
  secret; encrypted backups recommended in the help).
- PSK: stock `client.psk`.
- Site peers created on this firewall for a third-party box: the private key is kept only until the config was
  shown once (option "Keep private key", default off for site peers).

### 8.2 Never shown

- Our API never returns `privkey` / `psk` / server `privkey`: `get_*` returns `privkey_set` / `psk_set` ("Stored").
  Editors post an empty value = keep.
- **API Preview** masks key fields (`(stored)` / `(hidden)`), also for imported keys not saved yet.
- Read-only views (profiles without VPN Read/Write) show "Stored"; **Show QR**, **Download .conf**, **Rotate**,
  **Generate** call `client_config` / `rotate_*` / `generate_*`, declared as write actions (`$ospWriteActions`), so
  read-only administrators get the 403 "Read only access"; the buttons carry `data-osp-write`.
- No logging: configd is not used for keys (key generation and `wg pubkey` run via `proc_open` with stdin in PHP);
  the collector never runs `wg show ... dump`; syslog messages name peers, never keys.
- The .conf / QR are built in the browser from the `client_config` answer (text) and never stored in the browser
  (no localStorage), the download is a Blob URL revoked after the click.

### 8.3 Stock pages (gap, decision 4)

The stock WireGuard API (`client/get_client`, `server/get_server`) returns private keys and PSKs to every user with
the stock privilege "VPN: WireGuard: Configuration", and the stock grid shows a QR action for stored client keys.
Our privilege model maps stock privileges to areas, so a VPN Read profile could read them through the stock API.
Proposal: a small core patch that blanks `privkey` / `psk` in the stock get actions when
`PolicyAdmin\Access::isReadOnly()` (or always, keeping "stored" semantics), plus marking the stock pages "(replaced)".

---

## 9. Test plan

| # | Test | Lab |
|---|---|---|
| 1 | Create interface `wg-ra` (port LAN, 51820, 10.255.10.1/24, fd00:255:10::1/64), check assignment optN nested under port LAN in Network > Interfaces, Local-In row on LAN UDP 51820 | firewall |
| 2 | Add device (the Linux test host) with user `wgtest` (local), QR + .conf; .conf copied to the Linux test host, `wg-quick up`: handshake, ping 10.255.10.1 and fd00:255:10::1, monitor shows handshake / bytes / endpoint / user | the Linux test host |
| 3 | User Monitor: one device row `wgtest`, source WireGuard, IPv4 + IPv6; policy with source user group `wg-lab` (wg-ra -> LAN, ping 192.0.2.1) matches, a deny below catches others; `wg-quick down` -> row expires after 180 s | firewall + the Linux test host |
| 4 | Disable user `wgtest` -> peer suspended, handshake fails; enable -> peer back | firewall |
| 5 | Site to site: interface `wg-s2s` (10.255.19.1/30, fd00:255:19::1/64), peer the Linux test host with network 10.255.18.0/24 + fd00:255:18::/64 (dummy on the Linux test host), route installed, ping across with IPv4 and IPv6, policy on the interface | the Linux test host |
| 6 | Import: paste the device .conf as a new peer (review screen, key derived), picture import of a QR PNG, camera dialog opens (headless: permission path only) | browser |
| 7 | Read-only profile: list and editor show "Stored", Show QR answers 403 | firewall |
| 8 | Bring interface down / up from the monitor | firewall |
| 9 | Stock pages still list and edit the same records | firewall |

Lab objects are listed with their removal in section 12.

---

## 10. Phased plan

| Phase | Content | Size |
|---|---|---|
| 1 | Side model, Peers / Interfaces lists + editors (User field), auto assignment + nesting, Local-In rows per interface, Add route, identity collector + User Monitor, QR show / download, import (text, picture, camera) with review, monitor tab with up/down, read-only handling, tests 1-9 | L |
| 2 | Suspension on user / group changes from the PolicyUser save path, LDAP group removal via the collector, static routes to WireGuard interfaces (`PolicyRoute::tunnels()` hook + AllowedIPs check), References (policies / routes on the interface block delete), pairing flow polish (two-way wizard), rotation reminders | M |
| 3 | SD-WAN member (site-to-site WireGuard interface with one peer), multi-WAN replies (force gateway for UDP from the listen port), Dashboard monitor + widget, VPN Location Map peers, Events in Log & Report (handshake up / stale per peer from the collector) | M |
| 4 | Retire / mark the stock pages "(replaced)", stock API key masking patch upstream proposal, docs | S |

---

## 11. Open decisions for the user

1. **One page with tabs** (Peers | Interfaces | Monitor) under VPN > WireGuard (built), or separate menu entries
   "WireGuard Peers" / "WireGuard Interfaces" + "Dashboard > WireGuard Monitor".
2. **Directory users without a user record**: the User field offers user records only (local, LDAP, RADIUS records).
   Also allow "LDAP server + account name" without a record (groups from memberOf)? Recommendation: records only;
   an LDAP record is created in two clicks and gives the account an explicit place.
3. **Disabling users** (4.1): suspend the user's peers (stock enabled = 0 + marker, re-enabled automatically) -
   recommended - vs only removing the identity mapping (traffic still flows, matched by address only).
4. **Stock API keys** (8.3): patch the stock get actions to blank keys for read-only profiles (recommended) or mark the
   stock pages replaced and remove the stock privilege from non-super profiles.
5. **Handshake window**: 180 s (protocol limit, recommended) vs a configurable idle timeout (longer keeps a mapping
   for a device that stopped talking; never shorter than 180 s makes sense).
6. **QR decoder**: jsQR 1.4.0 (Apache-2.0, small, unmaintained but stable) - bundled - vs a zxing-cpp WebAssembly
   build (Apache-2.0, maintained, larger, needs a WASM build step in our tree).
7. **Site peers' private keys**: keep only when asked (recommended) vs always keep like device peers.
8. **Multi-WAN**: phase 3 forcing of the firewall's own WireGuard UDP replies to the arriving WAN (like the IPsec
   SD-WAN zone design) vs relying on the routing table (single WAN sites).

---

## 12. Phase 1 as built and tested (2026-11-30)

Files (module PolicyWireguard, all new unless noted):
`models/OPNsense/PolicyWireguard/{PolicyWireguard.xml,PolicyWireguard.php,ACL/ACL.xml,Menu/Menu.xml}`,
`library/OPNsense/PolicyWireguard/{Apply,Interfaces,Keys}.php`, `controllers/OPNsense/PolicyWireguard/{IndexController.php,Api/WireguardController.php}`,
`views/OPNsense/PolicyWireguard/index.volt`, `www/js/policy_wireguard/{wireguard.js,jsQR.js,jsQR.LICENSE}`, `www/css/policy_wireguard.css`,
`scripts/policy_wireguard/{apply.php,wgstatus.py,wgidentity.py,wgidentity.sh}`, `service/conf/actions.d/actions_policy_wireguard.conf`,
`etc/inc/plugins.inc.d/policy_wireguard.inc`. Small edits in shared files: `PolicyNet/InterfaceInventory.php` (WireGuard
hook: nesting + name), `Policy/LocalInCompiler.php` (WireGuard row on the instance's interface), `PolicyUser/LogonDetection.php`
(`ldap()` public), `scripts/policy_user/identity.py` (`device_rows()`: WireGuard rows grouped per peer),
`www/js/policy_user/monitor.js` + `views/OPNsense/PolicyReport/report.volt` (labels WireGuard / Peer key).

Deviations from the design: the Local-In row keeps the stock service name `WireGuard-<port>`; instance names are limited
to 15 characters `[A-Za-z][A-Za-z0-9_-]` in our editor (stock allows 64 with dots); "Bring down" is `ifconfig wgN down`
(runtime only: the next apply / configure brings it up again); the collector runs while any peer is linked to a user
(also suspended ones, its minute sync resumes them) and ends all WireGuard mappings at once when none is left.

Tests on the lab (the Linux test host with wireguard-tools 1.0.20210914 from the Ubuntu archive, sha256 checked against apt):

| # | Result |
|---|---|
| 1 | `wg-ra` created via API: wg0 up with 10.255.10.1/24 + fd00:255:10::1/64, assigned opt6, nested under port1 (LAN) in Network > Interfaces; Local-In `pass in quick on vtnet0 proto udp ... port 51820` (and 51821 for wg-s2s) |
| 2 | Device `the Linux test host-ra` with keys generated on the firewall + PSK; `client_config` .conf installed on the Linux test host, wg-quick up, handshake; QR in the dialog decoded with the bundled jsQR = byte-identical to the served .conf (hash compare) |
| 3 | User Monitor: one row wgtest, WireGuard, Peer key (wg-ra/the Linux test host-ra), 10.255.10.2 + fd00:255:10::2; policy "WG lab: wg-lab to DC" (source group wg-lab) table filled, DNS to the DC over IPv4 and IPv6 and ping (v4) through the tunnel pass, before the policy the traffic was blocked by the default deny; after wg-quick down the mapping ended "expired" (history) and left the pf table |
| 4 | User disabled -> peer suspended (removed from wg0, mapping removed at once, log "suspended (user disabled)"); user enabled -> resumed by the collector's sync, handshake and mapping back |
| 5 | Site to site `wg-s2s` (10.255.19.1/30, fd00:255:19::1/64) with peer the Linux test host-site (networks 10.255.18.0/24, fd00:255:18::/64): routes to wg1 installed (Add route), ping both families to the site network, policy wg-s2s -> LAN from the site network: DNS to the DC passes |
| 6 | Import in the browser (Windows, headless Firefox): pasted [Peer] text -> review -> saved as `imported-test`; picture and camera paths built, not run headless (no file upload / camera in the shot tool) |
| 7 | Read only: `clientConfig`, `rotatePeer`, `up` classified as write actions also on GET (PolicyAdmin\Access); not run with a live read-only account |
| 8 | Monitor tab: handshake age, endpoint, bytes per peer, interface header with state; up / down buttons present (not exercised) |
| 9 | Stock API `search_server` / `search_client` / `service/show` and the stock page list the same records |

Screenshots: `vm/shots/wg-ref-ipsec/` (our IPsec list, the look reference), `wg-ui/` (Peers, Interfaces, Monitor, Network
> Interfaces nesting), `wg-ui2/` (peer editor, Add device, interface editor, QR dialog, import), `wg-import*/` (review),
`wg-stock/`.

Open in phase 1 (next): pairing import creating the interface address from `TunnelNetwork`, the `site` private key
option (8.1), picture / camera import tested in a real browser, LDAP group checks for Allowed user groups in the
collector, References block on peer delete, static routes to WireGuard interfaces, stock API key masking (decision 4).

---

## 13. Round 3 (2026-11-30): user decisions built and tested

### 13.1 Owners: local, LDAP / AD and RADIUS users (decision 2 answered)

- Peer fields `user_source` (local | ldap | radius), `user` (local record), `user_server` + `user_name` (account of an
  authentication server, no record needed). Editor: User Source toggle; LDAP / AD: server + type-ahead search with the
  server's bind account (`directory_search`, sAMAccountName / uid / cn / displayName, 20 results, disabled accounts
  marked); RADIUS: server + typed name (format check only, RADIUS has no directory).
- Groups for policies: local = local groups; LDAP / AD = memberOf of the account plus nested groups (AD:
  LDAP_MATCHING_RULE_IN_CHAIN), mapped to firewall user groups exactly like logged-on users (`logon_ad.Groups`),
  read by the collector every 15 minutes, on every apply (SIGHUP) and when the set of accounts changes, stored in
  `/var/db/ospolicy_wireguard/directory.json`; RADIUS = no groups are knowable without a login (WireGuard has no
  user authentication): policies by user name match; groups only when the administrator adds the name as RADIUS user
  in User Definition and to groups (or lists the whole server in a group). The editor says so.
- Suspension: local as before; LDAP / AD: account disabled (userAccountControl ACCOUNTDISABLE) or not found ->
  suspended on the periodic check, resumed when active again; server unreachable -> the last known state is kept
  (never a suspension because of a network error) and the editor shows "server unreachable since ..., last known
  state kept"; RADIUS: nothing automatic (state unknowable), noted in the editor. Allowed user groups apply to all.
- Identity rows: source WireGuard, method peer key, server = the LDAP / RADIUS server name (empty for local users);
  the device key (IPv4 + IPv6 as one device in the User Monitor) is the `mac` column `wg-<peer>` like the OpenVPN
  rows (`identity.py` is unchanged again).

### 13.2 Device networks in three levels, DNS like the DHCP server, address objects

- Levels added up: **Global** (Interfaces tab > Global Settings, `#new-settings`), **interface**, **this device**
  ("Additional networks for this device"); full tunnel at any level wins, lower levels show a note. The device
  editor shows "This device gets" with the level of every entry and the merged AllowedIPs (covered entries dropped).
- DNS: Global This firewall / Specify / None (default None); interface Same as global (default) / This firewall
  (its tunnel addresses) / Specify; device Same as interface (default) / Same as global / Specify. The resolved
  view names the level.
- Network lists (global, interface, device extras, site peer networks, DNS) take typed networks / addresses or
  address objects through the shared picker; offered and accepted: subnet (alias type network), host and range (type
  host without host names) and groups whose members are all such objects (DNS: host objects of single addresses
  only); no host names, countries, feeds or dynamic objects. Objects are resolved on every QR / download (ranges to
  exact CIDRs, groups to members); site peer networks are resolved into the stock AllowedIPs on save and every
  apply. Where-used: References providers `wginstance`, `wgpeer`, `wgglobal` (Ref. and delete protection).
- Out of date: the hash of the configuration last shown / downloaded (built with the device's public key, never the
  private key) is kept per peer (`config_hash`); peer list and WireGuard Monitor show "Device config out of date:
  re-deploy" when global, interface or device settings changed it. WireGuard can not push changes (editor help).
- Migration (apply): a peer's old split list minus the interface list became its extras; full tunnel under a split
  interface kept as extras 0.0.0.0/0, ::/0 (logged). In the lab no peer needed that.

### 13.3 VPN provider (upstream)

- Instance role `server` | `upstream`. Created by importing the provider's client configuration (Import > Use as:
  VPN provider): the firewall's key and addresses from [Interface], provider public key / PSK / endpoint / AllowedIPs
  from [Peer], provider DNS kept as information only.
- No routes from the provider's AllowedIPs (stock disableroutes), no listen port (empty = random source port, so no
  Local-In row), no identity mapping. The interface is assigned, gets the WAN role, nested under its outgoing port.
- Gateways: router files `/tmp/wgN_router[v6]` -> stock dynamic gateways `<DESCR>_TUNNELV4` / `_TUNNELV6`
  (`Routing/Gateways.php`: `wg` added to the tunnel naming patch); next hops configurable, default the first
  address of the tunnel subnet (a /32: of its /24); IPv4 host route by the stock gateway field, IPv6 host route by
  the apply. The gateways appear in the gateway list and the SD-WAN member picker; static routes, policy routes and
  central SNAT work like on any WAN.

### 13.4 Tests

| Test | Result |
|---|---|
| AD owner fwadmin1 (lab AD): directory read, groups Lab-AD-Admins (FW-Admins, nested query), identity row server AD, one device row, policy with group Lab-AD-Admins: table filled, DNS to the DC through the tunnel passes | ok |
| Allowed group wg-lab only: AD owner suspended "not in an allowed user group"; adding Lab-AD-Admins resumes | ok |
| AD account disabled (win.sh Disable-ADAccount) -> peer suspended, mapping removed; re-enabled -> resumed | ok (account enabled again) |
| LDAPS blocked briefly on the DC (Windows firewall rule, removed): state kept, not suspended, note "server unreachable since ..." | ok (rule removed) |
| RADIUS owner NPS fwuser1: identity row source WireGuard, method peer key, server NPS, no groups; with allowed groups set it is suspended (no groups) as designed | ok |
| Three levels: global 192.0.2.254 + interface win_test_DC + device Private_IPv4_Ranges merged and covered entries dropped; out-of-date flag after the change | ok (lab values reverted) |
| Validation: unknown object / host name refused; DNS with a subnet object refused | ok |
| References: win_test_DC used by WireGuard interface wg-ra, Private_IPv4_Ranges by peer the Linux test host-ra | ok |
| VPN provider: the Linux test host as provider (wgprov 10.255.22.1, test net 10.255.23.0/24): imported, no 0/0 routes (default route unchanged), gateways WG_PROV_TUNNELV4/V6 online, SD-WAN member picker lists them, role WAN, policy route DC -> 10.255.23.0/24 via the gateway + central SNAT to 10.255.22.2: ping from the DC answered through the tunnel (re-run after the OpenVPN overlap window) | ok |
| Interface editor IPv6 PING on wg-ra (coordinator check): Local-In rule `pass in quick on wg0 inet6 ... echoreq`, ping from the device to fd00:255:10::1 answered, unticked again: rule gone | ok |

Found and fixed: the interface editor refuses descriptions with "-" (letters, digits, "_" only), so instance names
like `wg-ra` made the WireGuard interfaces unsavable there; the apply now writes the description with "_"
(`wg_ra`), the name stays `wg-ra` (the list shows "wg-ra (wg_ra)"; gateway names follow the description). IPsec
tunnel names with "-" likely have the same problem (other agent).

### 13.5 Interface names of VPN tunnels (follow-up)

- The refusal came from the stock assignment model (`Interfaces/NetworkInterface.xml`: descr `^[a-z_0-9]{0,255}$`,
  the stock Interfaces page also strips other characters); our InterfaceForm mirrors it. Not relaxed (stock rule).
- Instead: the stored description stays stock-safe (`wg_ra`), every page shows the VPN name: PolicyNet
  `InterfaceInventory::vpnName()` (IPsec `vpn`, WireGuard `wg`, OpenVPN `ovpn` hooks) feeds the list's alias, the
  editor's alias field and `names()` (pickers). Saving the editor of a VPN tunnel keeps the stored description and
  turns a description with other characters into its stock-safe form (IPsec `lab-lx` -> `lab_lx`, OpenVPN `lab-s2s`
  -> `lab_s2s`). Tested: editor save (IPv4 PING on/off) for lab-lx (IPsec), wg-ra (WireGuard), lab-s2s (OpenVPN).
  Gateway names follow the stored description (`WG_PROV_TUNNELV4`).
- Needed in the other VPN modules: IPsec (`PolicyVpn\Apply` line 168) and OpenVPN apply should write the stock-safe
  description (as `PolicyWireguard\Apply::ifDescr()`), otherwise their next apply writes "-" again and the stock
  Assignments page refuses to save those rows.
- Peer editor "Unsaved changes" on load: fixed (state re-taken once the widgets settled, until the first input).
- Provider IPv6 next hop: `Apply::upstreamRoutes()` is called by the stock `wg-service-control.php` after it
  started a device (small hook), so the route survives stock restarts (tested `configctl wireguard restart`).
