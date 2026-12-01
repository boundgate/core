# IPsec VPN (design, internal)

Status (2026-11-30): phases 0-2 done, phase 3 (remote access / dial-up) built and tested (see section 11 for results and
deviations from this design). Target: os-policy on OPNsense 26.7.10 / FreeBSD 15.1-p7,
strongSwan 6.1.0 (`strongswan-6.1.0`, `py313-vici-6.0.3`, OpenSSL 3.5 with the legacy provider installed).
Scope: the reference firewall's **IPsec** (VPN Tunnels, VPN Wizard, VPN Location Map, IPsec aggregate, the
monitor). Not in scope: the IPsec concentrator, ADVPN / hub-and-spoke shortcuts, the secure internet access
template. OpenVPN and WireGuard come later and get extension points here (section 4.14).

Sources: the reference 7.6.5 (eval VM 192.0.2.254, read only, dialogs and wizards opened and cancelled,
CLI `get` on new entries that were then aborted, `show` checked empty afterwards), its public documentation
and community articles (noted where used), the stock OPNsense sources in `core/` and read-only inspection of
our lab firewall.

Screenshots and CLI dumps (`vm/shots/`):

| Folder | Content |
|---|---|
| `ref-ipsec1/` | VPN menu (VPN Tunnels, IPsec Concentrator, VPN Wizard, VPN Location Map) |
| `ref-ipsec-list/01` | VPN Tunnels list (empty): Tunnel, Interface Binding, Status, Ref.; Create new; View tunnel connections |
| `ref-ipsec-wiz/02` | Create new menu: Custom IPsec tunnel, IPsec tunnel from template, IPsec aggregate |
| `ref-ipsec-list/03` | VPN Location Map: "Unable to load VPN map from server" (needs the vendor's online map service) |
| `ref-ipsec-edit/01`, `ref-ipsec-edit2/01` | Custom tunnel editor, static remote gateway, advanced network settings open (tall) |
| `ref-ipsec-edit2/02` | Custom tunnel editor, Dialup user |
| `ref-ipsec-edit2/03`, `ref-ipsec-wiz/01` | VPN Wizard start page: four templates |
| `ref-ipsec-wiz2/01`, `ref-ipsec-wiz3/*`, `ref-ipsec-wiz4/*` | Site to Site wizard steps 1 to 3 |
| `ref-ipsec-wiz2/02`, `ref-ipsec-wiz5/*` | Remote Access wizard step 1 |
| `ref-ipsec-dash/02` | Network > Interfaces grouped by type (Tunnel Interface group) |
| `ref-ipsec-cli/phase1-defaults.txt`, `phase2-defaults.txt` | `get` of new phase1-interface / phase2-interface |
| `ref-ipsec-cli/proposals-help.txt` | `set proposal ?` / `set dhgrp ?` (phase 1 and 2) on the eval |
| `ref-ipsec-cli/aggregate.txt` | `config system ipsec-aggregate` attributes and algorithms |
| `ref-ipsec-cli/tunnel-intf-sslroot.txt` | attributes of a tunnel-type interface (ssl.root, as a stand-in) |

Not captured: the Dashboard IPsec monitor (the eval's Dashboard menu did not expand in the headless browser; the
monitor is described from the documentation and from the stock OPNsense status pages), the tunnel interface
editor and the static route editor with a real tunnel (both need a tunnel on the reference, see 8.1).

---

## 1. Reference inventory

### 1.1 Menu and list

VPN section (7.6.5): **VPN Tunnels**, IPsec Concentrator (out of scope), **VPN Wizard**, **VPN Location Map**.
The IPsec monitor is a dashboard view (Dashboard > Network > IPsec widget, expandable to a full page).

VPN Tunnels list (`ref-ipsec-list/01`): columns **Tunnel** (name, grouped by type: site-to-site / dial-up /
aggregate), **Interface Binding** (the outgoing interface), **Status** (up / down arrow, per phase 2 selector
when expanded), **Ref.** (references: policies, routes, aggregates); search; **Create new** split button
(Custom IPsec tunnel, IPsec tunnel from template = the wizard, IPsec aggregate); **View tunnel connections**
(the monitor). Row actions: Edit, Delete (blocked while referenced), Bring up / Bring down (per phase 2 or all),
Locate on VPN map. Dial-up tunnels list their connected users below the tunnel in the monitor, not here.

### 1.2 Tunnel editor (Custom IPsec tunnel, `ref-ipsec-edit2/01`, `/02`)

Name (max 15 characters: it becomes the interface name), Comments.

**Network**: IP version (IPv4 / IPv6); Remote gateway (Static IP address / Dialup user / Dynamic DNS); IP address
(static) or FQDN (dynamic DNS); Interface (outgoing interface, can not be an SD-WAN zone); Local gateway (toggle:
primary / secondary / specify address); Mode config (toggle: client address range, subnet, DNS, split include);
Transport (UDP / Auto = UDP with TCP fallback on `ike-tcp-port` 443); Use vendor encapsulation (proprietary, not
carried over); NAT traversal (Enable / Disable / Forced); Keepalive frequency (10 s); Dead peer detection (toggle
on, On Idle / On Demand, retry count 3, retry interval 20 s); Forward error correction (egress / ingress,
proprietary, not carried over); EMS serial number verification (vendor client management, not carried over).
Advanced network settings: Add route (enable: routes to the remote selectors / dial-up client addresses are added
automatically), Auto discovery sender / receiver / forwarder (ADVPN, out of scope), Exchange interface IP,
Device creation (`net-device`: one interface per dial-up peer instead of one shared), Aggregate member.

**Authentication**: Method (Pre-shared Key / Signature = certificate), Pre-shared key, IKE (Version 1 / Version 2;
the GUI defaults to **Version 2**, the CLI default of a new entry is still 1); dial-up adds **Accepted peer ID**
(any / specific) and **Remote gateway matching**; **EAP** toggle (IKEv2: EAP identity request vs IKEv2 IDi
payload, user group); IKEv1 shows Mode (Main / Aggressive) and **XAUTH** (Disabled / PAP / CHAP / Auto server,
user group / inherit from policy); Network overlay (proprietary ID, not carried over).

**Phase 1 proposal**: up to 10 rows "Encryption - authentication" (each a cipher dropdown and an integrity / PRF
dropdown), Diffie-Hellman groups (checkboxes 1 2 5 14 15 16 17 18 19 20 21 27 28 29 30 31 32; **20 and 21
checked** by default), Post-quantum additional key exchanges (list of transform type + KE groups, up to 7),
Key lifetime **86400 s**, Local ID.

**Phase 2 selectors**: table Name, Local Address, Remote Address, Comments; each selector: local / remote address
(subnet, range, address object or group, 0.0.0.0/0), advanced: proposals, Enable replay detection (on), Enable
perfect forward secrecy (on), DH groups, Local port / Remote port / Protocol, Auto-negotiate (off), Autokey keep
alive (off), Key lifetime **43200 s** (seconds / kbytes / both).

CLI attributes beyond the GUI (`phase1-defaults.txt`, documentation): `type static|dynamic|ddns`, `peertype any|one|
dialup|peer|peergrp`, `peerid`, `localid` / `localid-type`, `authusrgrp`, `eap`, `eap-identity use-id-payload|
send-request`, `eap-exclude-peergrp`, `eap-cert-auth`, `mode-cfg`, `assign-ip-from range|usrgrp|dhcp|name`,
`ipv4-start-ip` / `ipv4-end-ip` / `ipv4-netmask`, `dns-mode manual|auto`, `ipv4-dns-server1..3`,
`ipv4-split-include`, `ipv4-split-exclude`, `save-password`, `client-auto-negotiate`, `client-keep-alive`,
`idle-timeout`, `reauth`, `rekey`, `fragmentation` (on, MTU 1200), `childless-ike`, `nattraversal`, `keepalive`,
`dpd`, `dpd-retrycount`, `dpd-retryinterval`, `negotiate-timeout` (30), `add-gw-route`, `monitor` (backup tunnel:
come up only when the monitored tunnel is down), `aggregate-member`, `aggregate-weight`, `ppk`, `qkd`, `kms`,
`transport udp|auto|tcp`, `ike-saml-server`. Global: `config system settings` `ike-port 500`, `ike-tcp-port 443`;
`config system global` `auth-ike-saml-port 1001`.

### 1.3 Algorithms on the reference

Full lists (licensed unit, 7.6.5 CLI reference; the eval offers only the DES / NULL subset, see 1.10):

- Phase 1 `proposal`: `des-`, `3des-`, `aes128-`, `aes192-`, `aes256-`, `aria128-`, `aria192-`, `aria256-`, `seed-`
  each with `md5 | sha1 | sha256 | sha384 | sha512`; AEAD: `aes128gcm-`, `aes256gcm-`, `chacha20poly1305-` each with
  `prfsha1 | prfsha256 | prfsha384 | prfsha512`. (The full phase 1 list is from the documentation index of the CLI
  reference and older guides; the 7.6.5 page did not render its option table. Confirm on a licensed unit or with
  the user before freezing the GUI list.)
- Phase 2 `proposal` (7.6.5 CLI reference, verbatim set): `null-{md5,sha1,sha256,sha384,sha512}`, `des-`, `3des-`,
  `aes128-`, `aes192-`, `aes256-`, `aria128-`, `aria192-`, `aria256-`, `seed-` each with
  `null | md5 | sha1 | sha256 | sha384 | sha512`, plus `aes128gcm`, `aes256gcm`, `chacha20poly1305`.
- `dhgrp` (phase 1 and 2): 1 2 5 14 15 16 17 18 19 20 21 27 28 29 30 31 32 (eval CLI help confirms the list).
- Defaults on a licensed unit (documentation): phase 1 `aes128-sha256 aes256-sha256 aes128gcm-prfsha256
  aes256gcm-prfsha384 chacha20poly1305-prfsha256`, DH 20 21; phase 2 `aes128-sha1 aes256-sha1 aes128-sha256
  aes256-sha256 aes128gcm aes256gcm chacha20poly1305`, PFS on, DH 20 (GUI 20 21), replay on, keylife 43200 s.
  On the eval the defaults are `des-md5 des-sha1` (phase 1) and empty (phase 2).
- The GUI shows the names in upper case (AES256, SHA256, AES256GCM, PRFSHA384), DH groups as bare numbers. No
  "weak" marking was seen (only DES is visible on the eval, so this needs the licensed-unit check above).

### 1.4 VPN Wizard (`ref-ipsec-wiz*`)

Start page: Tunnel name + one of four templates: **Site to Site** (remote peer: the reference / a third party),
**Hub and Spoke with ADVPN** (out of scope), **Remote Access** (clients: own client, Apple native, Android /
Windows native, Cisco-compatible), **Secure Internet Access** (own client, out of scope). Custom tunnels are
"Create new > Custom IPsec tunnel". After the wizard the tunnel can be converted to custom.

Site to Site, step by step (a strip at the top shows Remote Site / VPN Tunnel / Local unit):
1. VPN tunnel: Authentication method (Pre-shared key / Signature), Pre-shared key, IKE (Version 2 default /
   Version 1), Transport (UDP / Auto), NAT traversal (Enable), Keepalive frequency 10.
2. Remote site: device type (same vendor / third party), Remote site device (Accessible and static / Behind NAT or
   dynamic), IP/FQDN, Route this device's internet traffic through the remote site (toggle), Remote site subnets
   that can access VPN (list).
3. Local site: Outgoing interface that binds to tunnel, **Create and add interface to zone** (on), Local interface
   (internal interfaces), Local subnets that can access VPN (list), Allow remote site's internet traffic through
   this device (toggle).
4. Review (summary of the objects below) and Submit.

Remote Access, step 1 (`ref-ipsec-wiz5/01`): VPN client type (icons), Authentication method (**Pre-shared key**
default / Signature), Pre-shared key, IKE (**Version 2** default), Transport (Auto), NAT traversal, Keepalive, **EAP
peer identification** (IKEv2 IDi payload / **EAP identity request** default), **User authentication method**
(Phase 1 interface + user group / Inherit from policy + user group), DNS Server (Use System DNS / Specify).
Then: remote endpoint options (client address range, DNS, split tunnelling: subnets the clients reach,
"Enable IPv4 split tunnel"), local side (incoming interface, local interface, local addresses), endpoint options
(save password, auto connect, always up), review.

Objects the wizard creates (documentation and community articles; same for both templates, names prefixed with
the tunnel name): phase1-interface + phase2-interface (comment "VPN: <name> (Created by VPN wizard)"), the
**tunnel interface** (and the zone "<name>_zone" when "add interface to zone" is on), **address objects**
`<name>_local_subnet_1..n`, `<name>_remote_subnet_1..n` (remote access: `<name>_range` for the client pool) and
**address groups** `<name>_local` / `<name>_remote`, **static route** remote group -> tunnel interface, a
**blackhole route** for the same destinations with administrative distance 254 (traffic is dropped, not
leaked to the default route, while the tunnel is down), **firewall policies** `vpn_<name>_local` (internal ->
tunnel, local group -> remote group, all services, accept) and `vpn_<name>_remote` (tunnel -> internal), for
remote access one policy tunnel -> local interface with the user group as source; with "route internet traffic"
also a policy tunnel -> WAN with NAT. All generated objects are ordinary objects afterwards.

### 1.5 Dial-up / remote access (IKEv2, the reference's current default)

GUI defaults of the Remote Access wizard: IKEv2, pre-shared key, `eap enable`, `eap-identity send-request`,
`mode-cfg enable`, `peertype any`, `net-device disable` (one shared tunnel interface for all clients), client
address range, `dns-mode auto`, `ipv4-split-include <group>`, `authusrgrp` (or "inherit from policy": group on
the firewall policy instead; not both). How the PSK is used: it authenticates **the gateway** to the client in
IKE_AUTH; the client authenticates by **EAP** only (no PSK AUTH payload from the client in round 1, the AUTH
after EAP is derived from the EAP MSK). IDs: the gateway's IDr = its local ID (default: its IP address); the
client's IDi = its configured local ID (used to select among several dial-up tunnels by `peerid`), the user name
comes from the EAP identity request.

EAP methods: the reference's own client initiates **EAP-MSCHAPv2** (default) or **EAP-TTLS** (PAP inner, newer
releases). The gateway terminates EAP itself for local users and LDAP (TTLS-PAP checks the LDAP password; MSCHAPv2
can not check an LDAP password, the vendor states that AD users over LDAP need RADIUS/NPS for MSCHAPv2), or relays
EAP to RADIUS. Source: vendor community articles on IKEv2 EAP user authentication and on IKEv2 dial-up with
RADIUS.

IKEv1 dial-up: aggressive or main mode, PSK + **XAUTH** (PAP/CHAP/auto), mode-cfg. The reference's own client
dropped IKEv1 in its 7.4.4 release; Apple's "Cisco IPSec" client and Linux clients still use it.

### 1.6 VPN Location Map

Shows the firewall and every peer (site-to-site gateways and connected dial-up clients) as pins on a world map with
lines for tunnels, coloured by status; hover: tunnel name, peer address, uptime, traffic. Data needed: geolocation
of peer public addresses (the vendor's online IP database) and of the firewall itself (configured coordinates
`gui-device-latitude` / `gui-device-longitude`, else its public IP). On the eval it fails ("Unable to load VPN map
from server", `ref-ipsec-list/03`): the map tiles and lookups come from the vendor cloud.

### 1.7 IPsec monitor (Dashboard > Network > IPsec)

Per tunnel: Name, Remote gateway, Peer ID, User (dial-up: per connected user / assigned IP), Phase 1 status,
Phase 2 selectors up/down, Incoming / Outgoing data, Uptime, Created; actions Bring Up / Bring Down (phase 1, one or
all phase 2), Reset statistics, Locate on VPN map; filter / search. Dial-up tunnels expand to one row per client.

### 1.8 Tunnel interface, routes and policies

- A route-based tunnel (phase1-**interface**) creates an interface of type Tunnel, shown **nested under its
  outgoing interface** in Network > Interfaces (the "Tunnel Interface" group in the grouped-by-type view,
  `ref-ipsec-dash/02`, shows the same list without nesting). Its editor carries IP + Remote IP/Netmask (IPv4),
  IPv6 address + remote IPv6, Administrative access, Role, Alias, estimated bandwidth, description (tunnel
  interfaces have no DHCP server, VLANs, LLDP or device detection; the tunnel IP lives in the interface editor,
  not in the tunnel editor). Attributes of a tunnel-type interface: `ref-ipsec-cli/tunnel-intf-sslroot.txt` (an
  SSL tunnel interface as stand-in; `remote-ip` exists only on IPsec tunnel interfaces).
- Static routes to a tunnel need no gateway (point-to-point). Documented exceptions where `gateway` is set: a
  route over a **dial-up tunnel with net-device disable** (one interface, many peers: the gateway is the peer's
  tunnel IP and selects the peer, `tunnel-search nexthop`), and recursive / BGP next hops using the tunnel's
  `remote-ip`. To verify in the GUI with a real tunnel (8.1).
- Policies use the tunnel interface as incoming / outgoing interface like any port; it can be an SD-WAN zone
  member (health check through the tunnel, no gateway needed).
- **Policy-based IPsec** (`config vpn ipsec phase1` / `phase2`, no tunnel interface, the policy action "IPsec"
  selects the tunnel) still exists in 7.6.5 and is hidden behind feature visibility (`gui-policy-based-ipsec`,
  enabled on the lab eval; `show vpn ipsec phase1` is empty). The vendor recommends route-based.

### 1.9 IPsec aggregate (`config system ipsec-aggregate`, `ref-ipsec-cli/aggregate.txt`)

Fields: name, `member` (tunnel names), `algorithm` **L3** (by addresses), **L4** (by addresses + ports),
**round-robin** (default, per packet), **redundant** (first tunnel that is up), **weighted-round-robin** (member
`aggregate-weight` on the phase1-interface). Members: route-based static tunnels with `aggregate-member enable`,
normally to the same peer over different paths; a member can not be used elsewhere. The aggregate is an interface
(type IPsec aggregate) used in routes, policies and SD-WAN like a tunnel.

### 1.10 Eval licence limits (affect the interop tests)

- **Low encryption only**: phase 1 offers `des-md5 des-sha1 des-sha256 des-sha384 des-sha512` (nothing else
  parses: aes*, 3des*, chacha20* are "command parse error"); phase 2 offers `null-{md5..sha512}`, `des-null`,
  `des-{md5..sha512}`. All DH groups are offered.
- At most **3 interfaces, 3 firewall policies, 3 routes** (vendor documentation for the permanent trial). The lab
  box has 3 policies (`demo-LAN-to-WAN`, `demo-SSH-in`, `demo-block-telnet`) and 2 static routes (default,
  `demo-route` 10.99.99.0/24): one route is left, no policy. Whether the tunnel interface counts against the
  interface limit is unknown.
- No vendor cloud: VPN Location Map and the SAML-capable client downloads do not work from the eval.

---

## 2. Algorithm names and mapping

**Rule (user, 2026-11-30): the GUI shows only the reference's short names (AES256, AES256GCM, CHACHA20POLY1305,
SHA256, PRFSHA384, DH group numbers). strongSwan names (`aes256`, `aes256gcm16`, `prfsha384`, `ecp384`) appear only
in generated configuration, never in the GUI. Every reference option strongSwan 6 on FreeBSD 15.1 can actually do
is offered, weak ones included (engineers choose); options that can not work are not listed at all.** No warnings
that block a choice; at most the same neutral presentation as the reference.

Availability depends on two layers: strongSwan (IKE, userland, OpenSSL 3.5 incl. legacy provider) and the
FreeBSD kernel (ESP; `setkey(8)` on the box: encryption `null`, `aes-cbc`, `aes-ctr`, `aes-gcm-16`,
`chacha20-poly1305`; integrity `hmac-sha1`, `hmac-sha2-256/384/512`, `aes-xcbc-mac`; DES, 3DES, MD5 and Blowfish
were removed from FreeBSD's IPsec in 13.0).

| GUI name | strongSwan | Phase 1 (IKE) | Phase 2 (ESP) |
|---|---|---|---|
| DES | `des` | yes (legacy provider) | **no** (kernel) - not listed |
| 3DES | `3des` | yes | **no** (kernel) - not listed |
| AES128 / AES192 / AES256 | `aes128` / `aes192` / `aes256` (CBC) | yes | yes |
| AES128GCM / AES256GCM | `aes128gcm16` / `aes256gcm16` (16-byte ICV, no separate integrity) | yes, with a PRF | yes |
| CHACHA20POLY1305 | `chacha20poly1305` | yes, with a PRF | yes (RFC 7634, in the kernel list) |
| ARIA128/192/256, SEED | none (strongSwan has no transform) | **not listed** | **not listed** |
| NULL (encryption, phase 2 only) | `null` | - | yes |
| MD5 | `md5` (HMAC-MD5-96; PRF `prfmd5`) | yes | **no** (kernel) - not listed |
| SHA1 | `sha1` (HMAC-SHA1-96) | yes | yes |
| SHA256 | `sha256` (HMAC-SHA2-256-128; IKE PRF `prfsha256` implied) | yes | yes |
| SHA384 | `sha384` (HMAC-SHA2-384-192) | yes | yes |
| SHA512 | `sha512` (HMAC-SHA2-512-256) | yes | yes |
| NULL (integrity, `aes128-null` etc.) | encryption without integrity | - | only if strongSwan accepts a CBC proposal without integrity (verify); else not listed |
| PRFSHA1/256/384/512 (AEAD rows) | `prfsha1` ... `prfsha512` | yes | - |
| DH 1 / 2 / 5 | `modp768` / `modp1024` / `modp1536` | yes (verify 1) | yes (PFS) |
| DH 14 / 15 / 16 / 17 / 18 | `modp2048` / `modp3072` / `modp4096` / `modp6144` / `modp8192` | yes | yes |
| DH 19 / 20 / 21 | `ecp256` / `ecp384` / `ecp521` | yes | yes |
| DH 27 / 28 / 29 / 30 | `ecp224bp` / `ecp256bp` / `ecp384bp` / `ecp512bp` | yes if OpenSSL has brainpool (verify) | same |
| DH 31 / 32 | `curve25519` / `curve448` | yes | yes |
| PQ additional KE (ML-KEM 512/768/1024) | `ke1_mlkem512` ... (`ml` plugin present) | later | later |

A proposal row "AES256 - SHA256" with DH 20 becomes IKE `aes256-sha256-ecp384`; "AES256GCM - PRFSHA384" becomes
`aes256gcm16-prfsha384-ecp384`; phase 2 "AES256GCM" with PFS 20 becomes ESP `aes256gcm16-ecp384`, PFS off drops
the group. Several rows x several groups are expanded like the stock `ipsec_configure_do()` does (cross product,
one strongSwan proposal string per row with all groups: `aes256-sha256-ecp384-ecp521`).
"verify" items are checked in phase 0 with `swanctl --list-algs` (needs charon running, i.e. IPsec enabled on the
lab box under the lab lock) and a test proposal per entry; anything that fails drops out of the GUI list.

Our defaults = the reference GUI defaults of a licensed unit (1.3): phase 1 AES128-SHA256, AES256-SHA256,
AES128GCM-PRFSHA256, AES256GCM-PRFSHA384, CHACHA20POLY1305-PRFSHA256, DH 20 + 21, 86400 s; phase 2 AES128-SHA1,
AES256-SHA1, AES128-SHA256, AES256-SHA256, AES128GCM, AES256GCM, CHACHA20POLY1305, PFS on DH 20 (+21), 43200 s,
replay on. Recommended preset button (user's usual): **AES256-SHA256 + DH 20** in both phases.

---

## 3. What OPNsense / strongSwan offers

### 3.1 Stock files

| Part | Files |
|---|---|
| MVC model | `models/OPNsense/IPsec/Swanctl.xml` + `.php` (`//OPNsense/Swanctl`: Connections, locals, remotes, children, Pools, VTIs, SPDs); `IPsec.xml` + `.php` (`//OPNsense/IPsec`: general.enabled / user_source / local_group / passthrough, charon tuning + syslog levels, keyPairs, preSharedKeys); field types `IPsecProposalField` (fixed proposal list), `VTIField`, `PoolsField`, `IKEAddressField`; migrations M1_0_0..4; ACL; Menu (VPN > IPsec: Connections, Pre-Shared Keys, Key Pairs, Mobile & Advanced Settings, Status Overview, Lease Status, SAD, SPD, Virtual Tunnel Interfaces, Log File) |
| API | `controllers/OPNsense/IPsec/Api/`: Connections (search/get/add/set/del/toggle connection, local, remote, child; `swanctl` dump), Sessions (connect / disconnect + phase 1/2 search), Vti, PreSharedKeys, KeyPairs, Pools, Leases, Sad, Spd, ManualSpd, Settings, Service (start/stop/reconfigure), Tunnel + LegacySubsystem (legacy phase1/phase2 config, read) |
| Generation | `etc/inc/plugins.inc.d/ipsec.inc`: `ipsec_configure_do()` writes `/usr/local/etc/swanctl/swanctl.conf` (MVC `Swanctl::getConfig()` + legacy phase1/2 + secrets) and **ends with `include conf.d/*.conf`**, reloads charon; `ipsec_write_strongswan_conf()`; `ipsec_configure_vti()` creates `ipsec<reqid>` (if_ipsec) with `ifconfig ipsecN reqid N tunnel <local> <remote>` + inner addresses, destroys every other `ipsec*` device; `ipsec_interfaces()` / `ipsec_devices()` (enc0 group "IPsec", VTIs as assignable devices, pattern `^ipsec`); `ipsec_firewall()` (legacy automatic rules only) |
| Events | `service/templates/OPNsense/IPsec/reqid_events.conf` + `scripts/ipsec/updown_event.py` (updown hook: VTIs with empty local/remote get their tunnel endpoints from the SA, i.e. a VTI can follow a dynamic peer; manual SPDs) |
| Status | `scripts/ipsec/list_status.py` (vici list_conns / list_sas), `list_leases.py`, `list_sad.py`, `list_spd.py`, `connect.py`, `disconnect.py`; `actions_ipsec.conf`; widgets `IpsecTunnels.js`, `IpsecLeases.js` |
| Auth | `library/OPNsense/Auth/Services/IPsec.php` (PAM service for `xauth-pam`: servers = `general.user_source`, constraint = stock group `general.local_group`); our `Auth/PolicyUsers.php` ("Firewall Users" server, selectable there) |
| Logs | syslog `local/ipsec.conf` -> `/var/log/ipsec/`; our policylog `sources.py` already maps `IKE_SA ... established` / `deleting IKE_SA` to Events category `vpn` |
| Ours already touching IPsec | `Policy/LocalInCompiler.php` (IKE 500/4500 + ESP listener rows, interface "any", no reply-to), `Policy/References.php`, `PolicyNet/InterfaceInventory.php` (kind tunnel, label "IPsec VTI"), `PolicyCert/*`, `PolicyUser/Migrations` |

Legacy tunnel pages (`vpn_ipsec_phase1.php` ...) are no longer in core 26.7 (`ipsec_legacy()` is false unless the
legacy plugin is installed and old `<ipsec><phase1>` exists); the lab config has none.

### 3.2 Capabilities

- **Route-based**: FreeBSD `if_ipsec(4)` VTI = one interface per reqid with fixed outer endpoints (or endpoints set
  by the updown hook), inner point-to-point addresses (one IPv4 + one IPv6 pair in the stock VTI model:
  `tunnel_local/remote`, `tunnel_local2/remote2`), routes to the interface. The strongSwan child carries the
  VTI's reqid (stock: a child with that reqid and 0.0.0.0/0 selectors; if_ipsec installs its own security
  policies for the reqid). **One peer per VTI**: not usable for many dial-up clients.
- **Dial-up / road warrior**: policy-based children (`remote_ts = dynamic` = the client's virtual IP from a pool),
  traffic visible on `enc0` (stock interface group "IPsec"), routes to the pool are not needed (SPD).
- **Authentication** (`locals` / `remotes` rounds): psk, pubkey (certificates from the trust store, key pairs),
  eap-tls, eap-mschapv2 (secrets: stock Pre-Shared Keys page type EAP = clear-text password), eap-radius
  (relays any EAP to the stock RADIUS servers named in `general`/charon eap-radius settings), xauth-pam (IKEv1,
  PAM -> `Auth/Services/IPsec` -> authentication servers incl. our "Firewall Users" = our users, LDAP and RADIUS
  through `PolicyUser\Authenticator`). Plugins on the box: eap-identity, eap-md5, eap-mschapv2, eap-peap,
  eap-radius, eap-tls, eap-ttls, xauth-eap, xauth-generic, xauth-pam, md4, ml, openssl; **no eap-gtc**, no
  eap-dynamic. strongSwan's eap-ttls server only runs EAP inner methods (no PAP), so TTLS-PAP needs eap-radius
  relaying to a RADIUS server that does it.
- **Remote auth groups**: `remotes.groups` = stock groups (matched against RADIUS Class via eap-radius).
- **Pools**: `Pools.Pool` name, addrs (CIDR), dns; attributes via the `attr` plugin (split include needs
  `remote_ts` / Cisco Unity `split-include` for IKEv1).
- **API**: everything above is CRUD-able; status via vici. Proposals are a fixed option list (no `ecp384` with
  `aes256-sha256`, no DES / NULL-SHA256): not usable as our storage.
- **Interfaces**: assigned VTIs (optN, `if = ipsecN`) get a dynamic gateway `<DESCR>_VTIV4/6` (stock
  `Gateways.php`, tunnel devices priority 255), usable in routes, gateway groups and our SD-WAN member code
  (`PolicySdwan\Members::resolve()` takes the interface's dynamic gateway). Verify that the gateway address is the
  VTI's `tunnel_remote` in phase 0.

---

## 4. Design

### 4.1 Architecture (recommended: own model, own generated file, stock runtime)

- New module **`PolicyVpn`** (`//OPNsense/PolicyVpn`, separate model like PolicySdwan so the policy engine loads
  without it). Source of truth for tunnels, aggregates, dial-up users' settings. Not the stock Swanctl model:
  its proposal field can not hold the reference's algorithm set and the stock pages would edit our tunnels.
- Generated strongSwan configuration: configd template `/usr/local/etc/swanctl/conf.d/ospolicy.conf` (0600:
  connections, pools and secrets of our tunnels; the stock `swanctl.conf` already includes `conf.d/*.conf`).
  Charon tuning, logging and the service stay stock (`//OPNsense/IPsec` general.enabled is set when a tunnel
  exists). Our apply = render template + `configctl ipsec reload` (stock `ipsec_configure_do`, which also creates
  VTIs and reloads routes).
- VTIs: our tunnels write **managed rows into the stock `Swanctl.VTIs`** (origin marker `ospolicy:<uuid>`, so
  `ipsec_configure_vti()` creates them and does not destroy them, `ipsec_interfaces()` / `ipsec_devices()` list
  them, `updown_event.py` fixes dynamic endpoints). Small core change: allow empty `tunnel_local/remote` (the
  reference allows a tunnel interface without IPs; `getVtiDevices()` must skip the empty network). Stock VTI page
  in To Sort shows them read-only (rows with our origin refuse edits through the API, like `origin=legacy`).
- Runtime state and actions: stock vici scripts (`list_status.py`, connect / disconnect), extended where needed
  (per-child counters, per-user leases).
- No own protocol code: strongSwan does IKE/ESP/EAP, RADIUS relaying is eap-radius, PAM is pam_opnsense.

### 4.2 Model `//OPNsense/PolicyVpn`

```
tunnels/tunnel: name (1-15, [A-Za-z0-9_-], unique; becomes the interface description), enabled, comments,
    template (custom | site-to-site | remote-access, informational, "convert to custom"),
    type (static | dialup | ddns), family (inet | inet6), remote_gateway (IP) / remote_fqdn (ddns),
    remote_gateways (extra, one per row: ordered failover list for the initiator, 5.3),
    interface (interface key OR "sdwan:<zone>"; 5.1), local_gateway (auto | primary | specify + address),
    ike_version (1 | 2, default 2), ike_mode (main | aggressive, IKEv1), auth_method (psk | signature),
    psk (secret, never returned), certificate (trust store refid), peer_ca (CA refids), peer_id_type / peer_id
    (accepted peer ID: any | specific), local_id_type / local_id (auto | ip | fqdn | user-fqdn | keyid | asn1dn),
    phase1 proposals (rows: cipher, integrity/prf), dh_groups (multi), keylife (86400), rekey (Y), reauth (N),
    nat_traversal (enable | disable | forced), keepalive (10), dpd (off | on-idle | on-demand), dpd_retrycount (3),
    dpd_retryinterval (20), fragmentation (Y), mobike (Y), transport (udp; tcp later: strongSwan has no IKE over
    TCP on FreeBSD), add_route (Y), net_device (N, dial-up), aggregate_member (N) + aggregate_weight,
    monitor_tunnel (backup of another tunnel, later)
    dial-up: eap (Y/N, IKEv2), eap_identity (send-request | use-id-payload), xauth (off | pap | chap | auto, IKEv1),
    user_auth (phase1 | policy), user_groups (user group names, one per row), mode_cfg (Y), pool_v4 / pool_v6
    (start-end or CIDR), dns_mode (system | specify) + dns servers (one per row), split_include (address
    objects; empty = full tunnel), save_password / auto_connect (profile hints only), max_clients
selectors/selector (phase 2): tunnel (relation), name, local (address object | CIDR | 0.0.0.0/0),
    remote (same), protocol / local_port / remote_port, proposals, pfs (Y) + dh_groups, replay (Y),
    keylife_type (seconds | kbytes | both) + keylife (43200), auto_negotiate (N), keepalive (N), comments
aggregates/aggregate: name, members (tunnels), algorithm (l3 | l4 | round-robin | redundant | weighted)
settings: ike_port / natt_port (500 / 4500, info only: strongSwan charon port settings),
    eap_backend (local+radius, 4.8), radius_server (stock RADIUS server for eap-radius), map location
    (latitude / longitude, empty = country of the public WAN address)
```

Interface addressing (IP / Remote IP / IPv6) is not in the tunnel: it lives on the tunnel interface (4.4), like
the reference.

### 4.3 Generated strongSwan configuration (per tunnel)

- Static site-to-site, route-based: one connection `ospolicy_<uuid>`, `version 1|2`, `local_addrs` (interface
  address(es) or SD-WAN members' addresses, 5.1), `remote_addrs` (gateway list), `proposals`, `rekey_time` /
  `reauth_time` from keylife, `dpd_delay` (on-idle: retryinterval, on-demand: strongSwan has only periodic DPD -
  map on-demand to a DPD delay equal to the retry interval and `dpd_timeout` = count x interval; document the
  difference), `encap` (forced NAT-T), `fragmentation`, `mobike`, `aggressive`, `keyingtries 0` for initiators;
  `local { auth psk|pubkey, id, certs }`, `remote { auth psk|pubkey, id (peer id or %any), cacerts }`;
  one child per selector with `reqid = <VTI reqid>` (all selectors of a tunnel share the VTI's reqid),
  `esp_proposals`, `start_action = trap|start` (auto-negotiate on -> start, off -> trap like the reference's
  "negotiate on traffic"), `close_action` / `dpd_action = start` for initiators, `replay_window` (0 when replay
  off), `life_time` / `rekey_bytes` from keylife. Selectors 0.0.0.0/0 <-> 0.0.0.0/0 are the default (wizard).
- Secrets: `secrets.ike-ospolicy_<uuid> { id-1 = <local id>, id-2 = <peer id or %any>, secret = ... }`; certificates
  and keys referenced from the trust store (the stock `ipsec_write_certs()` writes those used by Swanctl; ours
  write theirs into `/usr/local/etc/swanctl/x509|private` with the same naming, or the template copies them).
- Dial-up: connection with `remote_addrs = %any`, `pools`, `send_cert` / psk, `unique = replace`, children
  `local_ts = <split include or 0.0.0.0/0>`, `remote_ts = dynamic`, policy-based (4.5). IKEv2 PSK + EAP:
  `local { auth = psk, id = <local id> }`, `remote { auth = eap-mschapv2 | eap-radius, eap_id = %any, id =
  <peer id or %any> }` (the client's EAP round). IKEv2 certificate + EAP (native clients): `local { auth =
  pubkey, certs = <server cert> }`, same remote. IKEv1 PSK + XAUTH: `remote-1 { auth = psk }`, `remote-2 { auth =
  xauth-pam }` (aggressive mode when the client uses a group name as ID).
- Several dial-up tunnels on one address are told apart by the client's IDi (peer ID), like the reference's
  `peerid`: a tunnel with "Accepted peer ID: any" is the fallback.

### 4.4 Tunnel interface

- Every route-based tunnel gets one VTI `ipsec<reqid>` (reqid allocated from 1000 upward, stable per tunnel) and is
  **assigned automatically** (optN, description = tunnel name, enabled, IPv4/IPv6 config type "none" unless IPs are
  set), so it appears everywhere an interface does: policies (`PolicyInterfaceField`), Local-In, central SNAT,
  static routes, policy routes, SD-WAN members, zones, interface pickers, Log & Report.
- Network > Interfaces shows it **nested under its parent** (the outgoing interface; under the SD-WAN zone row
  when the tunnel listens on a zone, 5.1), type "IPsec tunnel", status = phase 1/2 state (up when at least one
  child SA is installed), IP column = tunnel IP / remote IP. Interface list and zone rows are another agent's
  work: this design only needs a "parent" hint from `PolicyVpn` (`InterfaceInventory` kind `tunnel`, parent = the
  tunnel's interface key or zone).
- Tunnel interface editor (our interface editor, tunnel variant like the loopback variant): Name (read only,
  = tunnel), Alias / description, Role, **IP** + **Remote IP/Netmask** (-> stock VTI `tunnel_local` /
  `tunnel_remote`, mask -> the point-to-point mask), **IPv6 address** + **remote IPv6** (-> `tunnel_local2` /
  `tunnel_remote2`), Administrative access (-> our Local-In management rows on that interface), estimated
  bandwidth (SD-WAN / shaping), MTU / TCP MSS (MSS clamping via our normalisation), Status (enable = tunnel
  enabled), comments. Left out: DHCP server / relay, LLDP, device detection, VLAN, MAC, IPv6 RA / tracking,
  speed/duplex, secondary addresses beyond the pair.
- Dial-up tunnels (policy-based on enc0, 4.5) appear as a **virtual interface** with the tunnel's name (key
  `vpn:<tunnel>`), nested under their parent, no IP (the pool is shown as information).

### 4.5 Dial-up as one interface named after the tunnel

FreeBSD VTIs are point-to-point with fixed outer endpoints, so one VTI per client would need a device per
connected user (the reference's `net-device enable`), with reqid allocation at connect time and policies
referencing a changing set: rejected for phase 1. Instead (like the reference's default `net-device disable`):

- strongSwan children for dial-up are policy-based (`remote_ts = dynamic`), all clients' traffic passes `enc0`.
- Our interface key `vpn:<tunnel>` is expanded by `PolicyCompiler::expandInterfaces()` (same mechanism as
  `sdwan:` zones) into **`enc0` restricted to the tunnel's pool**: incoming = "received on enc0 from <pool table>",
  outgoing = "out on enc0 to <pool table>" (`<osp_vpn_<tunnel>>` table of the pool CIDRs). pf sees decrypted
  inbound traffic on `enc0` and outbound before encryption on `enc0` with the stock sysctls
  (`net.enc.in.ipsec_filter_mask`, `net.enc.out.ipsec_filter_mask`); our egress-style compiler ("out on dstif
  received-on srcif") needs a check that `received-on enc0` is set for decrypted packets (phase 0 spike, it decides
  whether `vpn:` matches on enc0 or on the pool address alone).
- Static routes to the pool are not needed (SPD); routes "to the dial-up interface" in the route editor are
  refused with a hint.
- Users: on connect the updown hook (stock `updown_event.py` path, extended or a second `updown` script) writes an
  identity row (`identity.py login --source vpn-ipsec --method ike` with user, groups, virtual IP; logout on down)
  so policies with **user groups as source** work and Log & Report attributes the traffic. This is the
  reference's "inherit from policy".

### 4.6 Static routes, blackhole routes, route lookup

- Route editor (PolicyRoute): when the interface is a tunnel (VTI), the Gateway field is hidden (route
  `-interface ipsecN`); shown only for (a) a tunnel with a Remote IP set, as optional next hop (BGP / recursive
  cases), and (b) dial-up tunnels: never (no per-peer routing in phase 1; the reference's dial-up gateway case
  needs `net-device` / tunnel-search, not built). To be confirmed against the reference GUI (8.1).
- Blackhole routes: existing PolicyRoute interface `blackhole`, distance 254 (wizard creates them).
- **Decided 2026-11-30 (user, as on the reference):** "Add route" only applies to dial-up tunnels (routes to the
  connected clients); site to site tunnels are always routed with static routes the admin adds (the wizard creates
  them). The editor shows the switch for dial-up tunnels only. Earlier text, superseded:
- "Add route" on a tunnel: routes for every selector's remote subnet (and the dial-up pool, informational) are
  installed with the tunnel's distance while the tunnel is up (stock `route_reload` on the VTI, or our route
  daemon). The wizard creates explicit static routes instead, like the reference; whether the reference also
  leaves "Add route" on for wizard site-to-site tunnels is checked during 8.1 and copied.
- Route lookup (Network > Routing diagnostics) shows tunnel routes with the tunnel name and status; SD-WAN zone
  routes show the selected tunnel member.

### 4.7 Policies, NAT, Local-In and read-only rules

- No automatic allow rules for tunnel traffic (deny by default): the wizard creates the policies; the stock
  "disable automatic VPN rules" stays effectively on (our engine owns the ruleset).
- Local-In: the existing "VPN listeners" rows (IKE 500/4500, ESP) become per listening interface (each tunnel's
  interface / zone members) with **reply-to** like the other Local-In rows, shown read-only with the tunnel as
  owner ("IPsec tunnel <name>"); NAT-T keepalives and IKE fragments are covered by the same rows.
- Source-based forcing for locally originated IKE/ESP: replies and initiations sourced from a WAN address must
  leave by that WAN (5.2).
- Central SNAT: no implicit NAT on tunnels; the "route internet traffic through this device" wizard option adds a
  policy tunnel -> WAN with SNAT.

### 4.8 Remote access authentication

Main mode (user): **pre-shared key + user name / password**, checked against our user groups (local, LDAP,
RADIUS users).

| Method | strongSwan | Password check | Local users | LDAP users | RADIUS users |
|---|---|---|---|---|---|
| IKEv2 PSK (gateway) + EAP-MSCHAPv2 (client) | local psk, remote eap-mschapv2 | NT hash in swanctl `secrets.eap`/`ntlm` (generated) | yes, if the user has a **VPN (MSCHAPv2) hash**: stored when the password is set with "Allow IKEv2 EAP" on (MD4 NT hash, 0600 generated file, never in the GUI); existing users must set the password once more | **no** (LDAP bind can not answer MSCHAPv2) | - |
| IKEv2 PSK + EAP relayed to RADIUS | remote eap-radius | the RADIUS server (NPS against AD, FreeRADIUS) | - | yes **through NPS/RADIUS** (AD users with NPS in front) | yes |
| IKEv2 certificate (gateway) + EAP-MSCHAPv2 / RADIUS | local pubkey, remote eap-* | as above | as above | as above | yes |
| IKEv1 PSK + XAUTH (main or aggressive) | remote-1 psk, remote-2 xauth-pam | PAM -> "Firewall Users" -> `PolicyUser\Authenticator` (local Argon2id, LDAP bind, RADIUS PAP) | **yes** | **yes** | **yes** |
| EAP-TTLS (PAP inner), reference client | eap-radius relay only | RADIUS server | no | via RADIUS | yes |
| EAP-TLS / machine or user certificate | eap-tls / pubkey | certificate (our CA) | - | - | - |

- Group check: the tunnel's user groups. For xauth-pam our `Auth/Services/IPsec.php` replacement checks
  membership in the groups of the dial-up tunnels (PAM can not tell which tunnel asked; the updown hook then
  terminates the IKE SA when the user is not in that tunnel's groups, and policies by group do the rest). For
  eap-radius: RADIUS Class -> user groups (our RADIUS group mapping) or accept and filter by policy. For local
  MSCHAPv2: the generated secrets list only members of the tunnel's groups.
- Honest gap: **LDAP users with IKEv2 need a RADIUS server in front** (NPS for AD) or IKEv1 XAUTH. Options to close
  it without own protocol code: the strongSwan `eap-gtc` plugin with PAM backend (not built in the OPNsense
  package; would need a package change upstream, and only Linux strongSwan clients speak GTC), or the
  os-freeradius plugin as local RADIUS doing TTLS-PAP against LDAP (reference client only; native clients use
  MSCHAPv2). See decisions.
- Security note (shown in the wizard as plain text, not a blocker): with a group PSK every user who knows the PSK
  can impersonate the gateway to other users and capture their MSCHAPv2 exchange; a gateway certificate avoids it.

### 4.9 Clients

| Client | Modes that work with us | Notes |
|---|---|---|
| Reference vendor's free VPN client | IKEv2 PSK + EAP-MSCHAPv2 (its default), cert + EAP; IKEv1 XAUTH only in releases before 7.4.4 | community reports show strongSwan clients interoperating with the reference gateway in this mode (client side: remote psk, local eap round 2); the reverse (that client -> strongSwan gateway) is not documented: test in phase 0 on the Windows test host only (installed there for testing, never named, shipped or linked by the product). Settings to match: IKEv2, PSK, EAP-MSCHAPv2, gateway IDr = our local ID (FQDN recommended), client local ID = the tunnel's peer ID when several dial-up tunnels exist, mode-cfg virtual IP + DNS (`attr` / pool dns), split include = child `local_ts` (it reads the TS, not a vendor attribute); it sends vendor IDs that strongSwan ignores; its "EAP-TTLS" option works only via eap-radius |
| Windows built-in (10/11/Server) | IKEv2 **cert (gateway) + EAP-MSCHAPv2** (or PEAP / EAP-TLS), machine certificate; **not** IKEv2 PSK + EAP, no IKEv1 XAUTH | server certificate with SAN DNS = the name the client dials, EKU serverAuth (+ IKE intermediate 1.3.6.1.5.5.8.2.2 optional), CA trusted in LocalMachine\Root (or an ACME certificate from our Certificates page, trusted by default). Windows defaults to weak proposals: the wizard emits `Set-VpnConnectionIPsecConfiguration` matching the tunnel |
| macOS / iOS built-in | IKEv2 PSK + EAP **only via a configuration profile** (`AuthenticationMethod SharedSecret`, `ExtendedAuthEnabled 1`); IKEv2 cert + EAP (manual setup or profile); IKEv1 "Cisco IPSec" PSK (group name) + XAUTH | wizard offers an unsigned `.mobileconfig` download |
| Android built-in (12+) | IKEv2 MSCHAPv2 (gateway cert), IKEv2 PSK (no user), IKEv2 RSA; no PSK + EAP, no IKEv1 | |
| strongSwan app (Android, macOS) | IKEv2 EAP with gateway certificate, EAP-TLS, certificates; **no PSK** by design | |
| Linux strongSwan / NetworkManager-strongswan | everything above | lab client the Linux test host |

Consequence: a remote-access tunnel offers **two authentication profiles** for the gateway: PSK (reference client,
Apple profile, IKEv1 clients) and certificate (Windows, Android, strongSwan app). The wizard creates one dial-up
tunnel per profile when both are wanted, told apart by peer ID (PSK tunnel requires the configured peer ID; the
certificate tunnel accepts any), same pool split or separate pools, same user groups.

Windows snippet the wizard generates (example values; group 20 = ECP384):

```powershell
Add-VpnConnection -Name "Office VPN" -ServerAddress "vpn.example.com" -TunnelType Ikev2 `
  -AuthenticationMethod Eap -EncryptionLevel Required -SplitTunneling -RememberCredential -PassThru
Set-VpnConnectionIPsecConfiguration -ConnectionName "Office VPN" -AuthenticationTransformConstants SHA256128 `
  -CipherTransformConstants AES256 -EncryptionMethod AES256 -IntegrityCheckMethod SHA256 `
  -DHGroup ECP384 -PfsGroup ECP384 -Force
Add-VpnConnectionRoute -ConnectionName "Office VPN" -DestinationPrefix 192.168.10.0/24
```

(The default EAP config of `-AuthenticationMethod Eap` is EAP-MSCHAPv2 with "use Windows logon name" off.)

### 4.10 Wizard (VPN > IPsec Wizard)

Templates: **Site to Site** and **Remote Access** (custom tunnels via the list's Create new). Same steps as the
reference (1.4), our form components (`OSPolicy.Form`, pickers), review page listing every object before submit.
Objects created (one transaction through our APIs, rolled back on any validation error):
- the tunnel + selectors (site to site: one selector 0.0.0.0/0 <-> 0.0.0.0/0, route-based),
- the tunnel interface (VTI, assigned, nested), optional zone membership (when interface zones exist),
- address objects `<name>_local_subnet_N`, `<name>_remote_subnet_N`, groups `<name>_local` / `<name>_remote`
  (remote access: `<name>_range` for the pool, split-include group),
- static route `<name>_remote` -> tunnel, blackhole route (distance 254) for the same group,
- policies `vpn_<name>_local` (local interface -> tunnel, local group -> remote group, all, accept) and
  `vpn_<name>_remote` (reverse); remote access: tunnel -> local interface with the user groups as source;
  optional internet via this device (tunnel -> WAN + SNAT),
- remote access: user group selection (existing groups only), PSK, optional server certificate (pick or issue
  from our CA / ACME), client profile downloads (Windows PowerShell, Apple mobileconfig, generic summary).
All objects are ordinary objects afterwards (References show the tunnel); deleting the tunnel offers to delete
the objects the wizard made (recorded in the tunnel's `created_objects`).

### 4.11 Monitor (Dashboard > IPsec monitor) and list status

One page under Dashboard (and a dashboard widget): tunnels with phase 1 state, each selector (child SA) state,
remote gateway (actual address, which WAN), peer ID, user + virtual IP for dial-up rows, bytes in/out, packets,
uptime, rekey in; actions Bring up / Bring down (tunnel, single selector), Disconnect user, Locate on map. Data:
vici `list-sas` + `list-conns` (stock scripts, extended with per-child counters and IKE SA unique ids); refreshed
every 5 s while visible. Aggregate rows show members with their state. The same data feeds the list's Status
column and the interface list status.

### 4.12 VPN Location Map

- Data only from what we have: peer addresses (remote gateways, dial-up client outer addresses from vici) looked up
  in our local ipinfo database (`scripts/policy_report/ipinfo.py lookup`: country, ASN; **no coordinates, no new
  feed**), so pins sit on the country (centroid table bundled with the map); private / lab addresses are listed
  as "local network" beside the map. The firewall's own pin: configured latitude/longitude (System settings or the
  map page), else the country of its public WAN address.
- Map drawing: a bundled public-domain world outline SVG (Natural Earth derived, simplified, a few hundred KB),
  rendered locally, no tiles, no external requests; lines firewall -> peer coloured by status, hover card like
  Log & Report (tunnel, peer, country, ASN, uptime, traffic).

### 4.13 Logs (Log & Report > Events > VPN)

Events category `vpn` already parses IKE_SA established / deleting. Add: CHILD_SA up / down (per selector),
authentication failures (wrong PSK, EAP failure with user name, XAUTH failure), dial-up connect / disconnect with
user and assigned IP, DPD timeouts, rekey failures, aggregate member changes. Source: charon syslog (stock
`local/ipsec.conf`), level settings stay stock. VPN user sessions also land in the identity history (4.5).

### 4.14 Menu, To Sort, extension points

Menu (our **VPN** section, `PolicyUi/Menu`):

```
VPN
  IPsec Tunnels        (list; later "VPN Tunnels" with a Type column, see decisions)
  IPsec Wizard
  VPN Location Map
Dashboard
  IPsec Monitor        (later "VPN Monitor")
```

To Sort: all stock VPN > IPsec pages (Connections, Pre-Shared Keys, Key Pairs, Mobile & Advanced Settings,
Status Overview, Lease Status, SAD, SPD, Virtual Tunnel Interfaces, Log File) stay, marked "(replaced)" where ours
covers them, until a retirement sweep; stock Connections keep working for anything we do not model (their
connections coexist in the same charon). Our managed VTI rows are read-only there. SAD / SPD / Log File stay
unmarked (diagnostics).

Extension points for OpenVPN and WireGuard:
- **Tunnel-interface abstraction**: `PolicyVpn\TunnelInterfaces` provides for each VPN kind the interface rows
  (key, device, parent, status, addresses) consumed by the interface list, pickers and the policy compiler;
  IPsec registers VTIs and `vpn:<dialup>`; WireGuard later registers `wgN` (route-based, same rules), OpenVPN
  `ovpnsN`/`ovpncN` (tun devices) - the `vpn:` virtual key works for OpenVPN servers' client pools too.
- **Shared monitor contract**: one status endpoint shape `{tunnel, kind, peers: [{id, user, outer, inner, state,
  bytes, since}]}` per kind; the monitor and the map render any kind.
- **Shared identity hook**: `identity.py login --source vpn-<kind>`.
- **Shared wizard frame**: templates registered per kind (WireGuard site-to-site / road warrior later).
- Menu: VPN section entries per kind; the list can become "VPN Tunnels" with a Type column.

---

## 5. Beyond the reference: one VPN on an SD-WAN zone

The reference can not bind a phase 1 to an SD-WAN zone; a VPN reachable on every WAN (e.g. `vpn.example.com` with
one A record per WAN) needs one tunnel per WAN there. We allow **Interface = SD-WAN zone**.

| Problem | Our answer |
|---|---|
| Which local addresses | `local_addrs` = the current addresses of all zone members (IPv4/IPv6 per tunnel family); a dial-up tunnel can use `%any` and rely on Local-In rows limited to the members. |
| WAN address changes (DHCP / PPPoE) | the existing newwanip / SD-WAN member state change hook re-renders `conf.d/ospolicy.conf` and runs `swanctl --load-conns` (no charon restart; established SAs on other members stay up). |
| Symmetric return (IKE, NAT-T, ESP) | charon answers from the address the request arrived on; the outer ESP source is the SA's local address. The SD-WAN "force gateway" rules (`Members::forceRoutes()`: `pass out route-to (<member if> <gw>) from <member address>`) send every locally originated packet sourced from a member address out of that member, which covers IKE replies, initiations and ESP. Local-In IKE/ESP rows get reply-to per member as well (today they use interface "any" without reply-to: to change). Verify ESP specifically in the multi-WAN test (kernel-generated packets pass pf out). |
| Interface list | the tunnel interface is nested under the zone row (one parent, no multi-parent problem). |
| Dial-up | one `vpn:<tunnel>` interface regardless of the WAN the client used; the pool and policies are shared. |
| Site to site, initiator | `remote_addrs` = ordered list of the peer's addresses (strongSwan tries them in order); `local_addrs` = our members in SD-WAN priority order; MOBIKE (IKEv2, on by default) moves the IKE/child SAs to another address pair when a member dies (our SD-WAN state change triggers `swanctl --initiate` / MOBIKE update via address change). Without MOBIKE (peer refuses), DPD detects the loss and the initiator re-establishes over the next address. |
| Identity | IP-based IDs break when the other WAN answers: the wizard defaults to **FQDN IDs** (local ID `vpn.example.com`, peer ID the peer's FQDN or KeyID) whenever the interface is a zone; certificates must carry the DNS name in SAN. |
| Loops | a tunnel can not be a member of the SD-WAN zone it runs over (validation in both editors); a tunnel running over zone A may be a member of zone B (overlay zone), the usual design. |

Honest limits: round-robin DNS does not detect a dead WAN; built-in clients may not try the second A record
(Windows tries the addresses it gets, Apple and Android typically use the first); the reference client offers a
backup gateway list. Later complement: dynamic DNS updates that remove the record of a dead member (our SD-WAN
state + an existing DDNS plugin, no own DNS code).

---

## 6. Tunnels in SD-WAN, and IPsec aggregates

- **Tunnel as SD-WAN member**: the assigned VTI has a stock dynamic gateway (= its remote tunnel IP, verify), so
  `PolicySdwan\Members::resolve()` already finds one; members without a remote tunnel IP get no gateway and are
  refused as members with a clear message ("set a Remote IP on the tunnel interface") because `route-to` needs a
  next hop. Health checks run through the tunnel to a remote-side server, source = the tunnel IP; the member
  editor hides the gateway field for tunnels (fixed to the tunnel's remote IP). Route lookup shows the selected
  tunnel member. Loop rule as in section 5.
- **IPsec aggregate** (phase after basic tunnels): modelled as an aggregate entry that is presented as **one
  interface** (`agg:<name>`, nested under the members' parent, usable in routes and policies) and implemented by
  **reusing the SD-WAN engine**: a hidden zone with the member tunnels, our prober as liveness check (or the
  tunnels' own state), and pf `route-to` pools over the VTIs: L3 = `sticky-address` hash pool per source, L4 /
  round-robin = `round-robin` pool (pf has no per-packet ECMP across interfaces in one state; round-robin is per
  session, not per packet - documented difference), redundant = first alive member (manual strategy), weighted =
  repeated pool entries (as SD-WAN weights). Members must be route-based static tunnels with "Aggregate member"
  on, not used elsewhere. Monitor shows the aggregate with per-member state. FreeBSD `lagg(4)` does not apply to
  if_ipsec (Ethernet only). Difference to "several tunnels as SD-WAN members of a zone": identical engine; the
  aggregate is the reference's per-peer bundle (one interface, fixed algorithm), the zone is the general tool
  with SLA rules. Both are offered, like the reference.

---

## 7. SAML for IPsec remote access (last item)

How the reference does it (vendor documentation "SAML-based authentication for remote access dialup IPsec VPN
clients"): the reference's own client (7.2.4+, IKEv2 only) first opens HTTPS to the gateway's `auth-ike-saml-port`
(default 1001), is redirected to the IdP in an embedded or external browser, posts the SAML response to the
gateway, which validates it and returns a **temporary token ID**; the client then runs IKEv2 (gateway PSK or
certificate, EAP enabled on the phase 1) and presents that token during IKE_AUTH, where the gateway matches it to
the cached SAML login (user, groups). The token transport inside IKE is client-specific and undocumented.

Feasibility with existing maintained components only: **not feasible**. strongSwan has no SAML support and no
plugin that accepts a token issued by a web login; the SP endpoint and the token exchange in IKE are the vendor's
own protocol, which our rule forbids writing. Neither native clients nor the strongSwan app support SAML for
IKEv2. Closest alternatives: certificates issued to users after an SSO-protected enrollment (later, needs an
existing enrollment tool), MFA through RADIUS (eap-radius to an MFA-capable RADIUS server), or SSO for OpenVPN
later through an existing maintained plugin if one exists then. Listed as "not feasible" in the phases.

---

## 8. Interop test plan

General: lab lock around every step that changes our firewall or the reference; real failures (memory: disable a
WAN for real with the safety job armed, check management access over the surviving WAN). All three peers sit on
our LAN 192.0.2.0/24 behind the firewall, so the "outside" of each tunnel is the LAN.

### 8.1 Our firewall <-> reference (site to site, IKEv2, route-based)

Crypto overlap (eval): IKE **DES + SHA256 (or SHA1/384/512), DH 14/19/20/21/31**; ESP **NULL + SHA256** (no
encryption; FreeBSD has no DES ESP). This proves IKE, VTI, routing, policies and the monitor; real ciphers are
tested against the Linux test host (8.2).

Lab changes on the reference (record with `show` before, delete after, verify with `show` again):
- `config vpn ipsec phase1-interface` `edit "lab-osp"`: interface port1, ike-version 2, remote-gw 192.0.2.1,
  proposal des-sha256, dhgrp 20, psksecret (lab value from vm/*.env, not in the doc), localid / peerid FQDN.
- `config vpn ipsec phase2-interface` `edit "lab-osp"`: phase1name lab-osp, proposal null-sha256, pfs enable dhgrp 20.
- `config system interface` `edit "lab-osp"`: ip 10.255.0.2/32, remote-ip 10.255.0.1/30, allowaccess ping
  (no firewall policy needed: pinging and HTTPS to the tunnel IP are local-in; this avoids the 3-policy limit).
- Optional third static route 10.255.1.0/24 -> lab-osp (the remaining route slot) for routed tests.
- While the tunnel exists, also take the screenshots not possible today: tunnel interface editor (nesting, fields),
  static route editor with the tunnel (gateway field present or not; with and without remote-ip), monitor,
  VPN Tunnels list with a row, aggregate dialog.
- Removal: delete the route, interface IP (deleting the phase1-interface removes the interface), phase 2,
  phase 1; `show` each section; compare with the dump taken before.

Our side: tunnel `lab-ref` (interface LAN, remote 192.0.2.254, the same weak proposals), tunnel IP 10.255.0.1 /
remote 10.255.0.2, policy LAN -> lab-ref with central SNAT to the tunnel IP (replies then come back through the
tunnel instead of the reference's direct LAN route). Tests: ping both directions, our client (the Windows test host) -> 10.255.0.2
via the tunnel (SNAT), bring down/up from both sides, DPD (block ESP on the reference? no: stop by deleting the SA
from our side and check re-establishment), rekey with short lifetimes, monitor and logs.

### 8.2 Our firewall <-> the Linux test host (strongSwan 5.9.13 from Ubuntu 24.04 packages)

Packages: `strongswan-swanctl charon-systemd libcharon-extra-plugins libstrongswan-extra-plugins` (no own code).
Lab changes on the Linux test host: install the packages, `/etc/swanctl/conf.d/lab.conf`, an XFRM interface or a dummy
`10.255.2.2/32` for route-based; remove the packages and files afterwards (`apt purge`, record the list).
Tests: (1) site to site route-based with **AES256-SHA256 / DH 20**, AES256GCM, CHACHA20POLY1305, DH 31, and one
legacy set (3DES-SHA1 / DH 2 in IKE, AES128-SHA1 ESP) to prove the full list; (2) dial-up as a road-warrior client:
IKEv2 PSK + EAP-MSCHAPv2 (local user with VPN hash), IKEv2 cert + EAP-MSCHAPv2, IKEv2 eap-radius against the lab
NPS / FreeRADIUS (see lab-multi-directory.md), IKEv1 PSK + XAUTH with a local, an AD (LDAP) and a RADIUS user;
user group policies, identity rows, Log & Report user attribution; (3) libreswan 4.14 (alternative package, IKEv1
XAUTH client and IKEv2 PSK site to site) as a second implementation, only if time allows.

### 8.3 Windows built-in IKEv2 client from the Windows test host

Lab changes on the Windows test host (Windows Server 2025, `LAB\test-admin`): `Add-VpnConnection` (snippet 4.9) with the
server name `vpn.example.test` (DNS Database record -> 192.0.2.1, removed afterwards), import of our lab CA into
LocalMachine\Root (or use a certificate whose CA is already trusted; remove afterwards), `rasdial` to connect
headless with the test user, `Remove-VpnConnection` afterwards. Tests: EAP-MSCHAPv2 with a local user (VPN hash),
with an AD user via NPS (eap-radius), routes / split tunnel, DNS from the pool, policies by group, monitor row with
user and virtual IP, disconnect from the monitor. Optional: the reference vendor's free VPN client installed on
the Windows test host **for testing only** (IKEv2 PSK + EAP-MSCHAPv2 against our gateway), uninstalled afterwards; the product
never names, ships or links it.

### 8.4 Multi-WAN (section 5)

With two WANs on the lab box: dial-up on the SD-WAN zone, client connects via each WAN address, then the WAN in
use is really disabled (safety job armed): verify IKE/ESP replies leave by the arriving WAN, MOBIKE moves a
site-to-site SA, management over the surviving WAN still works.

---

## 9. Phased build plan

| Phase | Content | Size |
|---|---|---|
| 0 | Spikes on the lab box under lock: enable IPsec with a scratch conf.d file; `swanctl --list-algs`, test every proposal of section 2 (finalise the GUI list); VTI without inner IPs; stock dynamic gateway of an assigned VTI; pf `received-on enc0` for dial-up; ESP + force-gateway on a second WAN; reference client vs strongSwan on the Windows test host; disable again | S |
| 1 | Model PolicyVpn (tunnels, selectors), conf.d template, apply, managed VTI rows + auto-assign, tunnel interface editor variant, IPsec Tunnels list (status, bring up/down, references), custom editor (Network, Authentication PSK/cert, Phase 1, Phase 2 selectors, advanced), algorithm table, Local-In rows with reply-to, events parsing; static routes with tunnel interfaces (gateway hidden) | L |
| 2 | Interop 8.1 + 8.2 site to site; monitor page + widget; VPN Location Map (ipinfo countries, bundled SVG) | M |
| 3 | Dial-up: `vpn:<tunnel>` interface in compiler and pickers, pools, mode-cfg/DNS/split, IKEv2 PSK + EAP-MSCHAPv2 (local VPN hashes), eap-radius, IKEv2 cert + EAP, IKEv1 PSK + XAUTH via Firewall Users PAM, group checks, identity rows, client profile downloads (Windows / Apple), interop 8.2 dial-up + 8.3 | L |
| 4 | IPsec Wizard (site to site, remote access) with object creation, review and rollback | M |
| 5 | Tunnels as SD-WAN members (member editor tunnel variant, health checks through tunnels), VPN on an SD-WAN zone (section 5), multi-WAN test 8.4 | M |
| 6 | IPsec aggregates on the SD-WAN engine | M |
| 7 | Retire / mark stock IPsec pages in To Sort, docs, upstream notes (VTI empty-address patch) | S |
| later | Policy-based tunnels (only on real need), net-device per dial-up peer, PQ key exchanges, IKE over TCP (not in strongSwan on FreeBSD), dynamic DNS health removal | - |
| not feasible | SAML for IPsec (section 7) | - |

---

## 10. Decisions for the user

**Decided 2026-11-30 (user):** remote access (dial-up) authenticates against ONE firewall user group per tunnel
(XAuth / EAP "user group"), as on the reference; that group holds local users and remote rows (RADIUS / LDAP-AD
server, or server|group, see users-auth.md), so AD and RADIUS users come in through the group. Same rule for
OpenVPN remote access. No separate list of authentication servers on the tunnel.
**Also decided 2026-11-30:** 1 route-based only (confirmed); 3 the list stays "IPsec Tunnels"; 4-8 as recommended,
with 4/5 widened: IKEv2 user sign-in must support local, AD and RADIUS users (SSO later, hook only). Stock IPsec pages
disappear from the menu later (research on what breaks without our theme is running).

1. **Route-based only**, policy-based later only on real need (the reference hides it and recommends route-based;
   OPNsense could do it with swanctl children without VTI and a "IPsec" policy action). Recommendation: route-based
   only in phases 1-7.
2. **Storage**: own model + `conf.d` file + managed stock VTI rows (recommended) vs writing into the stock Swanctl
   model (stock pages would edit our tunnels, and its proposal list can not hold the reference's algorithms).
3. **List name**: "IPsec Tunnels" now (user's wording) vs the reference 7.6.5 name "VPN Tunnels" with a Type column
   that later holds WireGuard / OpenVPN. Recommendation: "IPsec Tunnels" now, rename when a second kind arrives.
4. **Local users and IKEv2 EAP-MSCHAPv2**: store an NT hash per user who is allowed IKEv2 (set when the password is
   set; MD4 is weak but the same as AD and RADIUS stores) vs IKEv2 only via RADIUS. Recommendation: store it, opt-in
   per user group ("VPN users"), never shown.
5. **LDAP users with IKEv2**: require NPS/RADIUS in front (recommended, documented), or add os-freeradius as a
   local RADIUS (TTLS-PAP for the reference client only; native clients still need MSCHAPv2), or ask upstream for
   eap-gtc in the strongSwan package (Linux clients only). Recommendation: RADIUS in front; IKEv1 XAUTH stays
   available for LDAP users.
6. **Remote-access gateway authentication**: PSK (reference client, Apple profile) plus a certificate tunnel for
   Windows / Android, both created by the wizard when asked. Recommendation: wizard asks "which clients" and creates
   one or both, certificate from our CA or ACME.
7. **Dial-up interface**: one shared `vpn:<tunnel>` interface on enc0 (recommended, = reference default) vs a VTI
   per connected client (reference `net-device enable`; later).
8. **SAML for IPsec**: drop as not feasible under the no-own-protocol-code rule (recommended), revisit only if
   strongSwan gains a maintained SAML/OIDC component.
9. **Tunnel interface without IPs**: patch the stock VTI model to allow empty inner addresses (like the reference)
   vs require IPs. Recommendation: allow empty; SD-WAN membership and aggregates then ask for a Remote IP.
10. **VPN on an SD-WAN zone** (section 5) as a phase-5 feature beyond the reference. Recommendation: yes, with FQDN
    IDs as wizard default.

---

## 11. Phase 0 results and phase 1 build (2026-11-30)

### 11.1 Phase 0 (lab box, strongSwan 6.1.0 / FreeBSD 15.1 against strongSwan 5.9.13 on the Linux test host)

Every proposal was negotiated for real (one IKE SA + child per entry, `swanctl --initiate`):
- IKE: DES, 3DES, AES128/192/256, AES128GCM/AES256GCM, CHACHA20POLY1305; MD5, SHA1, SHA256/384/512; PRFSHA1..512
  with the AEAD ciphers; DH 1 2 5 14-21, 27-30 (brainpool), 31, 32: **all work**, all listed.
- ESP: AES128/192/256 with SHA1/256/384/512 and with **NULL integrity** (`aes128` without integrity: works,
  listed as "AES128 - NULL"); AES128GCM, AES256GCM, CHACHA20POLY1305 work. DES, 3DES, MD5: refused by the
  kernel, not listed. **NULL encryption (null-sha256) fails**: the kernel answers EINVAL to the SA (also with
  `setkey` by hand), so it is not listed either.
- Consequence for 8.1: the eval reference offers only NULL / DES in phase 2, so **no common ESP proposal exists**;
  the reference test can prove phase 1 (IKE with DES) only.
- VTI without inner addresses: works (SA up on `ipsec1999` with only outer endpoints); with addresses, traffic
  flows (`policies = no` on the child, if_ipsec installs the 0.0.0.0/0 policies of the reqid).
- `start_action = trap` works with if_ipsec (charon gets the ACQUIRE for the reqid): "negotiate on traffic".
- The stock code writes **no router file for VTIs**, so assigned VTIs have no dynamic gateway (the design's
  `_VTIV4` assumption was wrong). Phase 1 writes `/tmp/ipsec<reqid>_router[v6]` from the Remote IP and patches the
  stock gateway naming so tunnel interfaces get `<NAME>_TUNNELV4` / `_TUNNELV6` (like gif/gre).
- Decrypted traffic of a VTI also passes **enc0** (stock `net.enc.in.ipsec_filter_mask = 2`) and was blocked there
  by the default deny: phase 1 adds `pass in quick on enc0 no state` (policy_vpn.inc) while tunnels exist; the
  policies filter on the tunnel interface. Phase 3 (dial-up on enc0) has to revisit this rule.
- Not done in phase 0 (belong to later phases): `received-on enc0` for dial-up, ESP + force-gateway on a second WAN,
  vendor client on the Windows test host.
- DPD: strongSwan IKEv2 declares a peer dead after its retransmission sequence (5 retransmits, about 165 s with
  the stock charon settings), not after count x interval like the reference (60 s with 3 x 20 s); the DPD
  interval maps to `dpd_delay`.

### 11.2 Phase 1 as built (deviations from section 4)

- Model `//OPNsense/PolicyVpn` (tunnels + selectors), config `conf.d/ospolicy.conf` (connection = tunnel name,
  child = selector name), apply `configctl policy_vpn apply` (library PolicyVpn\Apply).
- VTIs: **not** written as managed rows into the stock `Swanctl.VTIs` (its `origin` field is volatile, so a
  managed marker would not persist, and the stock VTI page would edit our rows). Instead the stock
  `Swanctl::getVtiDevices()` / `isEnabled()` ask `PolicyVpn\Vti::devices()` (small hook), `ipsec_interfaces()` skips
  our devices (they are assigned optN interfaces, not registered twice). Inner addresses may be empty.
- Tunnel interface: assigned automatically (description = tunnel name, `gateway_interface` so routes need no
  address), nested under its outgoing port in Network > Interfaces, named after the tunnel, status = phase 2 state.
  IP / Remote IP/Netmask / IPv6 are edited in the interface editor (stored in the tunnel record).
- NAT traversal "Disable" and the keepalive frequency are not offered: strongSwan has no per-connection switch for
  either (NAT-T keepalive is the global charon.keep_alive). Transport TCP is not offered (no IKE over TCP on FreeBSD).
- Static routes: tunnel interfaces without Remote IP take no gateway (route `-interface`), with a Remote IP the
  gateway (dynamic = remote IP) is optional, as designed.
- Hooks left for later phases: `type` (dial-up), `template` (wizard), interface `sdwan:` (section 5), aggregates.

### 11.3 Phase 2: VPN Location Map (as built, revised 2026-11-30 after user feedback)

- Page **Dashboard > VPN Location Map** (`/ui/policy_vpn/map`; moved from VPN by user decision), `PolicyVpn\MapController`,
  view `PolicyVpn/map.volt`, `js/policy_vpn/map.js`, `css/policy_vpn_map.css`. ACL `page-policyvpn-map`
  "Dashboard: VPN Location Map" (Dashboard area; the tunnel privilege covers it too); `set_location` / `set_settings`
  also need VPN Read-Write (`$ospWriteAlso`), like the monitors' actions.
- API `/api/policy_vpn/map/`: `list` (tunnels with state, counters, uptime, actual remote address and the local IP
  database's answer: scope, country, AS), `state` (same without lookups, for the live refresh), `get/set_location`,
  `get/set_settings`. Besides IPsec it carries **WireGuard peers** (`PolicyWireguard\Status::peers()`, endpoint of the
  last handshake) and **connected OpenVPN users** (`configd policy_ovpn status`, real address), key `<type>:<id>`.
- **Reference inspected** (read only, `vm/shots/ref-vpnmap-tech*`): the 7.6 GUI page `<f-vpn-map>` (chunk-1396) is an
  iframe `#map-app` loaded from the **vendor's map server** (`https://mapserver.<vendor>.com`, a vendor-hosted map app, cookie from
  `/api/v2/monitor/vpn/map/check-package-availability`, data via postMessage); older releases embedded Google Maps
  (user screenshot, 6.x). Not available on the eval (hence "Unable to load VPN map from server"). Its legend: line
  colour by **VPN type** (IPsec `#ffb24b` orange, SSL VPN `#9966ff` purple), IPsec connection down grey dashed
  `#a0a0a0`; the firewall itself = a device icon (about 48 x 40 px; drawn at 0 deg / 0 deg when no
  coordinates are set); peers = red teardrop pins, count badge where several meet; filter chips per type and
  up / down with counts plus "Legend"; no text labels on the map. The device can be dragged to its place (vendor
  community tip), saved as `gui-device-latitude/longitude`.
- Ours: **Leaflet 1.9.4** bundled (`js/policy_vpn/leaflet`, BSD-2, LICENSE kept, source map line removed). Background
  (Map Settings): **OpenStreetMap** standard tiles (default, attribution "(c) OpenStreetMap contributors"), a
  **custom tile server** (https URL template + attribution, validated) or the **offline outline map** (bundled
  Natural Earth outlines, public domain, no request). Tiles are loaded by the administrator's browser, not the
  firewall (page note); the page's CSP `img-src` gets the tile host only on this page (`MapController::
  beforeExecuteRoute`, `{s}.` becomes `*.`); tiles are requested with `referrerPolicy strict-origin-when-cross-origin`
  (OSM's tile policy wants a Referer; the GUI otherwise sends `same-origin`). Fallback to the outlines when no tile
  arrives within 8 s or 4 tiles fail (the lab client has no internet: tested that way).
- Markers like the reference: this firewall = appliance icon, draggable for administrators with write access (saved
  as Device Location with 5 decimals, Undo on the card; read only: not draggable, dialog stays); located peers grouped
  per country = teardrop pin coloured by group state, red count badge for several. **Peers with private / non public
  addresses are not drawn** (no pin, no line): listed under "Local network" only ("private addresses have no
  location"); the type filter counts include them. Every marker and arc sits on its latitude / longitude (arcs are
  computed as latitude / longitude points), so Leaflet keeps them in place at every zoom and during the zoom
  animation; only icon sizes and label sides follow the zoom. A group in the firewall's own (automatic) country has
  the firewall's position: its pin is drawn beside it as an icon offset with a dashed leader. One world copy (tiles
  `noWrap`, bounds +/-200 degrees). Arcs coloured by type, dashed when partly up, grey dashed when down. Sizes grow
  with the zoom (factor 1 world .. 2 city). Labels are white chips, this firewall always, groups from zoom 4 or when
  selected, dropped on collision. Cards: group list (click a member for its full card) or one peer. Filter chips (type
  x up / down with counts) and Legend top right; side list with type tags (wrapping, never cut).
- Fix (2026-11-30): the theme's `svg { max-width: 100% }` collapsed Leaflet SVG renderers outside its overlay pane
  (the outline map, own pane below the lines): exempted on this page.
- Zoom: wheel 140 px per level, `zoomSnap` 0.25; **fit** (first load and button) = the marker positions fill the
  map (located peers and the firewall only), padded by marker / chip sizes; with a single position the firewall's country outline (automatic) or zoom 7.
- **Live**: `state` every 5 s while the tab is visible (paused when hidden, immediate refresh on return), full `list`
  every 60 s or when tunnels / addresses change; markers, lines, cards and the side list update in place (view,
  pinned card and a drag in progress kept, never refit), a changed state pulses the pin and flashes the list row.
- **City level locations (built 2026-11-30, user choice MaxMind GeoLite2 City, off by default).** An extra source;
  IPinfo Lite stays the main IP data (country, AS, owner everywhere). Per address the map takes the best available:
  MaxMind city coordinates ("City: London, England, GB (MaxMind, +/-10 km)" from `accuracy_radius`), else the IPinfo
  country, else the MaxMind country, else "location unknown"; the same for Device Location "Automatic". The page note
  adds "This product includes GeoLite2 data created by MaxMind" when a MaxMind position is shown.
  - Settings: Firmware & Updates > Update Settings > Sources and keys, block "City level locations" next to the
    GeoIP source: switch, MaxMind account ID, licence key (write only, "(stored)", remove; the licence key of a
    MaxMind GeoIP source is used when none is set). Model `PolicyUpdates\GeoCity` (`//OPNsense/PolicyGeoCity`), API
    `/api/policy_updates/geocity/get|set` (Update Settings privilege). The stock GeoIP URL is not touched.
  - Provider `geocity` (Updates page, NETWORK, source GeoLite2 EULA with the attribution, weekly, manual at most
    hourly, scheduler owned). Script `scripts/policy_geocity/geocity.py` (configd `policy_geocity update|lookup|
    status`): permalink `download.maxmind.com/geoip/databases/GeoLite2-City/download?suffix=tar.gz` with basic auth,
    the redirect to the pre-signed storage URL followed without credentials, archive checked against the published
    `suffix=tar.gz.sha256` (no download when unchanged), the mmdb opened once (database type City) before it replaces
    `/var/db/ospolicy/geocity/GeoLite2-City.mmdb`; previous file kept on any failure; one attempt per hour unless the
    credentials changed; errors name the HTTP status only (401 "refused the account ID / licence key", 403, 429),
    never the key. Lookups cached per database file in `/tmp`.
  - Reader: MaxMind's `maxminddb` 3.3.0 (Apache-2.0) in pure-Python mode, packaged as `py313-maxminddb` by
    `boundgate/ports/maxminddb` (shared builder of `build/winrm`, new pure-sdist mode, pinned sdist sha256), listed in
    the plugin dependencies and on the custom package repository board item; installed on the lab with `pkg add`.
  - Tested: validation (missing / malformed account ID and key), fake credentials -> "MaxMind refused the account ID
    / licence key (HTTP 401)" in the Updates row, nothing written, key in no log; retry throttled. Lookup path with
    MaxMind's GeoIP2-City-Test.mmdb (MaxMind-DB repository) placed by hand: 81.2.69.142 London, 214.0.1.1 Melbourne,
    89.160.20.112 Linkoeping, 216.160.83.56 Milton; position order checked (city, IPinfo country, MaxMind country,
    private: none); map with injected peers at those cities. Test database, fake credentials and state removed again
    (the lab has no MaxMind account).
- Tested on the lab (2026-11-30): API (`list`, `state`, settings validation, CSP host for `{s}` and port URLs),
  page at 1600 and 2000 px, world / country / city zoom, fit, hover / pinned / group cards, legend, filters, live
  refresh (view and pinned card unchanged over two polls), tile fallback, drag + Undo (the user's own manual
  location restored), injected public peers (US, AU, DE x3 incl. WireGuard, FR OpenVPN).
- Gaps: tiles not seen in the lab browser (no internet there; the user confirmed OSM tiles on his Mac); dial-up
  IPsec clients (phase 3); "Locate on VPN map" links from the tunnel list / monitor (`#tunnel=<name>`) not added.

### 11.4 Phase 2: monitor (as built)

Reference inspected (2026-11-30, `vm/shots/ref-ipsec-mon4..10`, CLI before/after in `ref-ipsec-mon-cli/`): Dashboard >
Network holds an **IPsec** widget (two donuts: VPN tunnel, Uptime); clicking it opens the full view: Uptime and VPN
tunnel charts, search with "+" column filters, columns **Name, Remote Gateway, Member, Bytes, Phase 1, Phase 2
Selector** (chooser adds Authentication Type, Comments, Peer ID, Phase 2 Protocol, Proxy ID Source / Destination,
Proxy Source / Destination Port, Remote Port, Status, Timeout, Two-factor Authentication, Uptime), grouped by Type
(Custom). Selecting a row shows an inline bar **Reset Statistics, Bring Up / Bring Down** (menu: "Phase 2 Selector: x"
per selector, "All Phase 2 Selectors") and **More** (Locate on VPN map, Show in [traffic view], View IPsec tunnel,
Show matching logs); the row menu has the same plus Filter by. Hovering a selector shows its proxy IDs, protocol,
ports, timeout. To see rows a temporary dummy tunnel `mon-test` (remote 192.0.2.1, two selectors) was created and
deleted again (`show` identical before / after). **Lab note:** a phase1-interface on port1 with the default transport
(`auto` = IKE over TCP on `ike-tcp-port` 443) takes TCP 443 from the admin GUI (TLS resets until it is deleted);
`set transport udp` avoids it. The 8.1 interop tunnel on the reference needs that line.

Ours:
- **Dashboard > IPsec Monitor** (`/ui/policy_vpn/monitor`, `PolicyVpn\MonitorController`, view `monitor.volt`,
  `js/policy_vpn/monitor.js`, `css/policy_vpn_monitor.css`): Uptime and VPN tunnel donuts (legend click filters the
  list), list with checkboxes, search + column filters, By Type / List, columns Name (status icon, caret), Remote
  Gateway (configured, actual peer address when it differs), Interface, Bytes (in / out), Phase 1, Phase 2 Selector
  (tooltip with addresses, protocol, ports, counters); chooser: Status, Uptime, Uptime range, Created, Incoming /
  Outgoing Data, Packets, Peer ID, Local ID, Local / Remote Address, Phase 2 Protocol, Tunnel Interface, IKE Version,
  Authentication Type, Phase 1 Proposal, Comments. The caret (or "Show phase 2 selectors") opens the selectors as
  rows under the tunnel: state, configured and negotiated traffic selectors, in / out bytes, packets, uptime, rekey
  in, proposal, own Bring Up / Down. Inline bar: Bring Up / Bring Down menus like the reference (plus "Phase 1 and all
  phase 2 selectors" for down), More / row menu: Bring Up / Down, Show phase 2 selectors, Locate on VPN map
  (`/ui/policy_vpn/map#tunnel=<name>`), View IPsec tunnel (`/ui/policy_vpn#edit=<uuid>`), Show matching logs (Events,
  `user:<tunnel>`). Refresh every 5 s.
- API `api/policy_vpn/monitor/list` (GET) and `up` / `down` (POST tunnel, selector) on the existing `configctl
  policy_vpn status|up|down` (tunnelctl.py, vici `list-sas` / `initiate` / `terminate`); no new configd action.
- ACL `page-policyvpn-monitor` "Dashboard: IPsec Monitor" (Dashboard area); Bring Up / Down are writes that also need
  VPN Read-Write (`$ospWriteAlso`), the buttons and menu items are left out otherwise (OSPolicy.mayWriteArea('vpn')),
  stock `user-config-readonly` refused by `throwReadOnly()`. Audit log line per action.
- Dashboard widget **IPsec** (`widgets/PolicyStatusIpsec.js`, metadata `widgets/Metadata/PolicyVpn.xml`, id
  `pdipsec`): "n of m tunnels up", per tunnel state, phase 2 up / total, in, out, uptime, link to the monitor (rows
  link to the monitor with the tunnel highlighted). Offered in Add widget, not in the default Status layout (the
  reference has it on its Network dashboard).
- Shared list component (`ospolicy_list.js`): new options `inlineTools(rows)` (extra buttons in the inline bar) and
  `rowDetail(row)` (full width block under a row); fix: `replaceData` cleared the selection on the way and the inline
  bar redrew a table without rows ("this.element.classList is undefined") on periodic reloads with a selected row.
- **Not built: Reset statistics.** The counters are those of the installed IPsec SAs (vici `bytes-in/out`,
  `packets-in/out`); neither vici nor the FreeBSD kernel can reset them (only a rekey starts a new SA with zero
  counters, which is not a reset). They restart with every rekey and when a selector comes up again.
- Left out (no equivalent yet): Member (aggregates, phase 6), dial-up user rows (phase 3), Two-factor
  Authentication, Timeout, Remote Port columns, "Show in [traffic view]".

Tests (lab, 2026-11-30): API list against `swanctl --list-sas`; ping 10 x 1000 B from the firewall to 10.255.3.1 via
lab-lx: counters 8/6 packets -> 18/16, 672/936 B -> 10952/11936 B; from the monitor: Bring Down "Phase 1 and all phase
2 selectors" (row Down, IKE SA gone), Bring Up selector (new IKE SA #39 + CHILD), Bring Down selector only (Phase 1 up,
selector down, IKE SA kept) and up again (CHILD #40); read only (VPN Read profile simulated in the page): no Bring Up /
Down in bar, menu and selector rows; `Access::isWriteAction`: list read, up / down write, privilege area dashboard;
widget added on Dashboard > Status (layout not saved).

### 11.5 Phase 2: interop (2026-11-30, our strongSwan 6.1.0 / FreeBSD 15.1 against strongSwan 5.9.13 on the Linux test host)

Test tunnels (route-based, both ends with their own tunnel interface; the Linux test host uses XFRM interfaces): `osp-t1`
(outer IPv4 192.0.2.1 <-> 192.0.2.163, the Linux test host `xfrm-t1` if_id 51, inner 10.255.11.0/30 + fdab:255:11::/64)
and `osp-t6` (outer IPv6 2001:db8:0:5000::ffff <-> ::1618, `xfrm-t6` if_id 61, inner 10.255.16.0/30 +
fdab:255:16::/64). Both share their address pair with other tunnels (lab-lx): if_ipsec accepts several VTIs with the
same outer endpoints when the reqids differ; the peers tell the connections apart by FQDN IDs (fw-t1 / lx-t1 ...).
"Traffic" = ping both ways between the tunnel addresses with the SA counters rising on both ends.

| Test | Result |
|---|---|
| IKEv1 Main, PSK, AES256-SHA256 DH20 / ESP AES256-SHA256 PFS 20, VTI | up, traffic both ways |
| IKEv1 Aggressive, PSK (we initiate and we respond) | up, traffic both ways, after the fix below |
| IKEv1 Main / Aggressive, certificates (lab CA "the Linux test host Lab CA", leaf certs fw-ipsec / lx-ipsec) | up, traffic both ways |
| IKEv2, certificates | up, traffic both ways |
| IKEv2 AES128GCM-PRFSHA256 DH19 / ESP AES128GCM PFS 19 | up, traffic |
| IKEv2 AES256GCM-PRFSHA384 DH31 / ESP AES256GCM PFS 31 | up, traffic |
| IKEv2 CHACHA20POLY1305-PRFSHA256 DH21 / ESP CHACHA20POLY1305 PFS 21 | up, traffic |
| IKEv2 AES256-SHA512 DH14 / ESP AES256-SHA512 PFS 14 | up, traffic |
| IKEv2 AES128-SHA1 DH2 / ESP AES128-NULL PFS 5 | up, traffic |
| IKEv1 AES128-SHA256 DH31 / ESP AES128GCM PFS 31; IKEv1 AES128-SHA256 DH19 / ESP AES128GCM PFS 19; IKEv1 3DES-SHA1 DH14 / ESP AES256-SHA1 PFS 14 | up, traffic |
| IKEv1 AES256GCM-PRFSHA384 or CHACHA20POLY1305-PRFSHA256 in phase 1 | **no proposal chosen** (IKEv1 has no AEAD for the IKE SA) |
| IKEv1 ESP CHACHA20POLY1305 | **no proposal chosen** in quick mode (no IKEv1 transform) |
| IPv6 inside an IPv4 tunnel (selectors 0.0.0.0/0 + ::/0, VTI with IPv6 pair, static route fdab:255:12::/64 to the tunnel interface, two IPv6 policies the Windows test host DC <-> fdab:255:12::/64) | traffic both ways (the Windows test host pings the site, the site pings the Windows test host), after the fix below |
| Outer IPv6 tunnel (family IPv6), IPv4 and IPv6 inside | up, IPv4 both ways, IPv6 firewall -> peer |
| Ping from the peer to the firewall's **own IPv6 tunnel address** | **dropped**, see gaps |

Fixes and changes:
- **Several selectors on one tunnel interface**: if_ipsec sends all traffic of the interface through the newest SA of
  its reqid, so a second child (IPv6 next to IPv4) received the IPv4 traffic and the peer dropped it
  (XfrmInTmplMismatch on Linux). The selectors of a tunnel are now generated as **one child** with traffic selector
  lists (`local_ts = 0.0.0.0/0,::/0`), named after the first selector; list status and bring up / down per selector
  map to it. The advanced phase 2 settings are shared: the editor writes them to every selector and says so, the
  model rejects differing values. IKEv1 tunnels take one selector only (IKEv1 negotiates one address pair per SA).
- **IKEv1 Aggressive with PSK**: strongSwan refuses it as responder unless
  `charon.i_dont_care_about_security_and_use_aggressive_mode_psk` is set; written while such a tunnel exists.
- **IKEv1 algorithms**: the editor hides AES-GCM / CHACHA20POLY1305 in phase 1 and CHACHA20POLY1305 in phase 2 for
  IKE version 1 (and drops them when switching to version 1), the model rejects them. Everything else in the lists
  negotiated (this test plus phase 0), so the lists are unchanged otherwise.
- **Mode switch**: the editor already had IKE Mode for version 1; options now in the reference order (Aggressive,
  Main (ID protection)), shown only for version 1 like the reference (which also shows XAuth there: dial-up, phase 3).
- **Auto-negotiate** now uses `start_action = trap|start`: after a permanent failure (e.g. NO_PROPOSAL_CHOSEN while the
  peer was being reconfigured) strongSwan did not retry and the tunnel stayed down; with the trap, traffic brings it
  up again (tested).
- Global charon settings go to `/usr/local/etc/strongswan.opnsense.d/ospolicy.conf` (stock include of strongswan.conf,
  read by the stock reload's `swanctl --reload-settings`; removed when not needed).

**DPD**: strongSwan IKEv2 declares the peer dead when the retransmissions of the DPD request run out (stock 5 tries,
exponential backoff, about 165 s). The apply now derives the global `charon.retransmit_timeout` = retry interval
(2..60 s), `retransmit_base` = 1, `retransmit_tries` = retry count - 1 from the IKEv2 tunnel with DPD that asks for
the fastest detection (smallest count x interval), i.e. dead after count x interval without an answer to the DPD
request; not written when the stock IPsec advanced settings set any retransmission value. Measured on osp-t6
(peer's IKE blocked with ip6tables on the Linux test host; lab-lx with 3 x 10 s was the fastest tunnel, so 10 s / 2 tries):
DPD request 7 s after the block (dpd_delay = interval, sent after that much silence), retransmits at +10 / +20 s,
"giving up after 2 retransmits" at +30 s, IKE SA gone **38 s** after the block (stock: about 175 s). With the
reference values alone (3 x 20 s) this is 60 s after the first unanswered DPD request, at most dpd_delay (20 s) more
after the failure. IKEv1 keeps `dpd_timeout` = count x interval (not measured). The retransmission values apply to
all IKE exchanges and to IKE SAs negotiated after the change.

Gaps:
- **ICMPv6 echo to the firewall's own address through a tunnel** is dropped by the policy engine's implicit deny at
  `enc0` out: `icmp6_reflect` keeps the receiving interface, so the reply looks forwarded ("received-on any"), and
  the inbound request created no state. Routed IPv6 through the tunnel is fine. Fix belongs to PolicyCompiler
  (e.g. exempt enc0 out, or pass the reflected ICMPv6) - not changed here.
- A peer that negotiates one child per selector (the reference does one phase 2 per selector, e.g. IPv4 and IPv6)
  can not share one tunnel interface on FreeBSD (one SA per reqid); with such peers use one IP version per tunnel.
- The retransmission settings are global (fastest tunnel wins), so a fast-DPD tunnel also shortens IKE retransmits of
  the others.
- The aggressive-mode PSK switch is global: while one aggressive PSK tunnel exists, charon answers aggressive mode
  for any matching IKEv1 configuration.
- Not tested: IKEv1 DPD timing, NAT-T forced, the reference as peer (no common ESP proposal on the eval, 11.1).

Lab objects left (remove when no longer needed): firewall tunnels `osp-t1` (b61c2a37-6a31-4879-bb48-bcd84f385cd4,
opt3 / ipsec1001, IKEv2 PSK, selectors v4 + v6) and `osp-t6` (854d93f4-1bc8-469e-8d59-777e72a8ab12, opt4 /
ipsec1002, outer IPv6); static route fdab:255:12::/64 -> osp-t1 (85d499d1-b703-47e6-8f30-5463cb89c040); policies
"IPsec interop LAN to osp-t1 v6" (71d690c6-bb77-481d-ab53-8277bb6496c6) and "IPsec interop osp-t1 v6 to LAN"
(4265d113-ad0b-4231-9d8c-73e194bfede2); certificate "IPsec interop test (fw-ipsec.example.test)" (refid
6b0d9c823e8cc, lab CA). the Linux test host: `/etc/swanctl/conf.d/osp-interop.conf` (osp-t1, osp-t6, same PSK as lab-lx),
`/usr/local/sbin/osp-ipsec-interop.sh` (xfrm-t1, xfrm-t6, dummy t1-site 10.255.12.1/24 + fdab:255:12::1/64; not a
service, run `start` after a reboot), `/etc/strongswan.d/zz-osp-interop.conf` (aggressive PSK as responder),
`/etc/swanctl/x509/osp-lx.crt`, `private/osp-lx.key`, `x509ca/osp-lab-ca.crt`, lab CA files
`/etc/lab-ca/issued/ipsec-{fw,lx}.*` + `private/ipsec-{fw,lx}.key`, ufw rules "IPsec interop v6" (UDP 500/4500 and
ESP from 2001:db8:0:5000::ffff).

### 11.6 Phase 3: remote access (dial-up, as built 2026-11-30)

**Model / editor.** Remote Gateway **Dialup User** (`type dialup`) in the custom tunnel editor, laid out like the
reference (`ref-ipsec-edit2/02`): Network: Mode Config switch, Client Address Range IPv4 / IPv6 (subnet or
`start-end`), DNS Server (This Firewall / Specify (one per row, up to 4) / None), Enable Split Tunnel + Accessible
Networks (address objects host / network incl. ranges, or typed subnets / hosts), Add Route (dial-up only), Device
Creation shown as "Disabled" (one shared interface, decision 7). Authentication: Accepted Peer ID (empty = any peer
ID), **EAP** switch + EAP Peer Identification (Send EAP Identity Request / Use IKEv2 IDi Payload) for IKEv2, **XAUTH**
(Disabled / PAP / CHAP / Auto Server) for IKEv1, **User Group** (one firewall user group, required when users sign in)
with a live hint how its users sign in. Phase 2 selector table stays (proposal, PFS, lifetimes; a note explains that the
local side comes from the accessible networks). Model 1.1.0 fields `mode_cfg pool4 pool6 dns_mode dns_servers
split_tunnel split_networks eap eap_identity xauth user_group`; validation: pools (format, family, no overlap with
another dial-up tunnel), group exists, 1-4 DNS servers, split networks resolvable; certificate tunnels with EAP need no
peer CA. Dial-up tunnels get no VTI / reqid / assigned interface (the apply clears them when a tunnel changes type).
A referenced dial-up tunnel can not be renamed or deleted (its name is the interface key). List: group "Dial-up",
status "n user(s) connected" / "Waiting for users", Ref. counts policies using `vpn:<name>` (References knows the key).

**strongSwan** (`SwanctlConfig::dialupConnection()`, library `PolicyVpn\Dialup`): `remote_addrs %any`, `pools
<name>-v4,<name>-v6` (`addrs`, `dns`, `subnet` = split networks for IKEv2 / `split_include` for IKEv1), one
policy-based child (`local_ts` = split networks + the DNS address of "This Firewall", or 0.0.0.0/0 / ::/0 per pool
family; `remote_ts dynamic`; `updown ... <add route> dialup`), `unique replace` when users sign in. Authentication:
- IKEv2 + EAP, group without RADIUS rows: `remote.auth eap-mschapv2`, secrets `ntlm-*` = NT hashes of the local users
  of the EAP groups (decision 4: user field `nt_hash`, stored only while the user is in a group with **IPsec IKEv2 EAP**
  on (`vpn_eap`), computed when the password is set, never returned; switching the group off or leaving it deletes the
  hash; the user editor says when the password must be set again). Password / user / group changes reload only the
  credentials (`configctl policy_vpn creds`, `swanctl --load-creds --clear`), connected users stay.
- IKEv2 + EAP, group with RADIUS rows: `remote.auth eap-radius`, the RADIUS servers of the group's rows go to
  `charon.plugins.eap-radius.servers` (our `strongswan.opnsense.d/ospolicy.conf`, now 0600), `class_group yes`, the
  rows' Class values as `remote.groups` (a row "server" alone = any user of it). Decision 5: AD users through NPS.
- IKEv2 without EAP: client pre-shared key or certificate (peer CA).
- IKEv1: `remote-1` psk / pubkey, `remote-2 xauth-pam` (PAM "ipsec" -> `Auth\Services\IPsec`: while an IKEv1 XAuth
  dial-up tunnel exists it hands the sign-in to "Firewall Users" only; `Auth\PolicyUsers` -> `Dialup::xauthAuthenticate()`:
  the user group of an XAuth tunnel, like the OpenVPN remote access check). XAuth "CHAP" is password based too
  (strongSwan has no CHAP XAuth), stated in the help.
- The gateway: pre-shared key or certificate, local ID as configured.

**Refusing users / identity.** `updown.sh ... dialup` starts `scripts/policy_vpn/dialup.py up` in the background
(strongSwan calls updown once per traffic selector pair: a marker per IKE SA lets only the first call work).
`dialup_auth.php` -> `Dialup::authorize()`: user group membership (local users from the store, XAuth from the PAM
sign-in record, RADIUS users from the group rows' Class values) and **a policy check like OpenVPN**: the user must
appear in an enabled ACCEPT policy with `vpn:<tunnel>` (or any) as incoming interface (users / groups decide,
address-only sources admit everyone). Refused clients are disconnected at once (vici terminate) and logged; admitted
users become identity rows (source `ipsec` "IPsec", method `EAP` / `XAuth`, server `Local` / RADIUS or LDAP server
name, groups, device key per IKE SA so IPv4 + IPv6 are one row in the Firewall User Monitor). `down` removes them,
`dialup.py sync` (cron every minute while dial-up tunnels exist) removes rows of vanished SAs. Certificate / PSK-only
clients are admitted without identity rows. "Add route": host routes of the client's virtual addresses to enc0 while
connected.

**Policies: interface `vpn:<tunnel>`.** Offered in the policy editor's incoming / outgoing interface pickers
(`PolicyInterfaceField` option `<VpnInterfaces>`, set on the policy srcintf / dstintf) and resolved by the compiler as
enc0 restricted to the tunnel's client address ranges:
- ingress: `match in on enc0 from { pools } to !(self) tag pin_vpn:<tunnel>`, admission rules on enc0 as for any
  interface (stateful); unadmitted client traffic is blocked on enc0 (`policy_vpn.inc`, before the stateless pass for
  VTI traffic), so a dial-up client reaches nothing, the firewall included, that no policy / Local-In row allows.
- **Phase 0 open point answered (spike):** decrypted policy-based traffic is **not** `received-on enc0` -
  FreeBSD's enc(4) gives the packet back the interface the ESP arrived on as receiving interface. Egress rules of
  `vpn:` incoming interfaces therefore use `received-on any tagged pin_vpn:<tunnel>`, the central SNAT classification
  the same tag (`SnatCompiler`), DENY policies the pool addresses; as outgoing interface: `out on enc0 ... to { pools }`
  (plaintext seen on enc0 before encryption). Policies with users / groups work through the identity tables.
- Local-In: IKE / NAT-T / ESP rows on the tunnel's interface (peer any) as before; with DNS "This Firewall" a row
  "DNS <tunnel>" from the client ranges to the firewall.

**Monitor / map / profiles.** Dashboard > IPsec Monitor: dial-up tunnels "Waiting for users" / up, user rows open
below the tunnel (user, groups, sign-in, tunnel addresses, remote address, NAT, bytes, uptime, **Disconnect** = end
that user's IKE SA; Bring Down lists each user and "All users"); API `monitor/disconnect` (VPN Read-Write, audit log),
widget labels the waiting state. VPN Location Map: one peer per connected client at its outer address (`ipsec:<tunnel
uuid>:<SA id>`; private addresses listed only, public ones go through the existing best-source lookup), `#tunnel=` finds
dial-up tunnels. Client profiles (editor info panel, API `tunnels/profile/<uuid>?kind=&server=`, read action, never
with the PSK): **Windows** PowerShell (Add-VpnConnection IKEv2 EAP or MachineCertificate, Set-VpnConnectionIPsecConfiguration
from the first proposal / DH group Windows supports, Add-VpnConnectionRoute per split network, never a route covering
the gateway), **Apple IKEv2** .mobileconfig (SharedSecret placeholder / certificate, ExtendedAuthEnabled, SA parameters),
**Apple IKEv1 "Cisco IPSec"** .mobileconfig (group name = accepted peer ID without `keyid:`, XAuth). Profiles for
unsuitable tunnels answer with the reason (e.g. Windows + PSK + EAP).

**Tests (lab, the Linux test host strongSwan 5.9.13 as client unless noted; pools 10.255.30-34.0/24, fdab:255:30/31/33/34::/64):**

| Test | Result |
|---|---|
| IKEv2 PSK + EAP-MSCHAPv2, local user `vpn-dial1` (group Lab-IPsec-Dial, IKEv2 EAP on) | up, VIP 10.255.30.1 + fdab:255:30::1, ping v4 + v6 to the Windows test host through the user policy, DNS to the firewall (v4 + v6) |
| same, `vpn-dial3` (in the group, in no policy) | EAP ok, then refused and disconnected: "no enabled firewall policy from interface dial-eap admits user vpn-dial3" |
| same, policy source changed to the group | `vpn-dial3` admitted, traffic passes (group policy match) |
| same, `vpn-dial2` (not in the group) | refused in EAP (no NT hash secret) |
| IKEv2 certificate gateway + EAP relayed to NPS (eap-radius), AD user `fwuser1` (Class FW-Staff) | up, v4 + v6 traffic, identity row server NPS, groups Lab-AD-Staff + Lab-Multi-Staff |
| same, AD user `fwuser2` (FW-Guests) | NPS Access-Reject, refused |
| IKEv1 aggressive PSK (group ID) + XAuth, local user `vpn-dial1` | up, traffic; XAuth via PAM -> Firewall Users |
| IKEv1 XAuth, AD user `fwuser1` directly over LDAP (group row AD FW-Staff) | up, traffic, server AD |
| IKEv1 XAuth, `fwuser2` / `vpn-dial2` (outside the group) | XAuth failed, refused |
| IKEv2 certificate only (client cert lx-ipsec from the the Linux test host lab CA, no EAP) | up, v4 + v6 traffic through an address-only policy; strongSwan first picked the RADIUS tunnel, found it "unacceptable: non-matching authentication" and switched |
| Identity rows | Firewall User Monitor: vpn-dial1 10.255.30.1 + fdab:255:30::1, IPsec, EAP (Local); rows removed on disconnect |
| Disconnect from the monitor (API) | client SA gone, identity rows gone, logged |
| Add route | host routes of both VIPs on enc0 while connected, removed on down |
| Windows built-in client (the Windows test host), generated PowerShell profile | profile applies cleanly; **EAP: rasdial can not answer the EAP credential prompt headless (error 703)**; machine certificate (DC certificate from LAB-ROOT-CA, tunnel `dial-win` with that peer CA): Windows "failed to find valid machine certificate" (13806) also with an issuer filter. Not completed - needs an interactive Windows session or a dedicated IKE client certificate |
| Apple profiles | plists valid (`plutil -lint`), contents checked; no Apple device in the lab |

Lab changes made and undone: NPS network policy FW-Staff got EAP (EAP-MSCHAPv2) for the eap-radius test, then restored
to PAP + MS-CHAPv2 / Class / Filter-Id FW-Staff / dial-in allowed (PAP sign-ins of fwuser1, `LAB\fwuser1`, fwadmin1
checked accepted, fwuser2 rejected); the Linux test host CA imported to the Windows test host LocalMachine\Root and the test VPN connections:
removed; the Linux test host client files `/etc/swanctl/conf.d/osp-dialup*.conf`: removed. Side effect: the first apply with the
new code reset the three site-to-site test tunnels once (their state hash format changed); brought up again.

**AD users with IKEv2 without RADIUS in front (investigated, not built):** strongSwan's EAP-TTLS server only tunnels
EAP methods (no inner PAP / CHAP), and an LDAP bind needs the clear password, i.e. EAP-GTC (inner or plain) with a PAM
backend - the `eap-gtc` plugin is **not** in the OPNsense strongSwan package (`/usr/local/lib/ipsec/plugins`: eap-identity,
md5, mschapv2, peap, radius, tls, ttls; no gtc). MSCHAPv2 can not be checked against LDAP at all. With existing components
the only path without an external RADIUS is a local RADIUS: the maintained **os-freeradius** plugin with its LDAP module
(EAP-TTLS / PAP or GTC checked by LDAP bind), strongSwan relaying with eap-radius as today. Clients: Windows built-in
offers EAP-TTLS (Windows 8+, inner PAP selectable) for IKEv2 - would work through that local FreeRADIUS; Apple IKEv2 and
Android built-in offer EAP-MSCHAPv2 / EAP-TLS (Apple also PEAP in profiles), no TTLS-PAP or GTC for IKEv2, so they still
need NPS / MSCHAPv2-capable RADIUS (or IKEv1 XAuth on Apple); the strongSwan app offers EAP-TTLS and EAP-GTC (would need
the gtc plugin on our side or the local FreeRADIUS). Not tested (no os-freeradius on the lab box). Hook for later SSO:
the user check is one function (`Dialup::authorize()` / `xauthAuthenticate()`), a future method only adds its backend.

**Gaps / limits:**
- Windows built-in client not completed in the lab (see table); Apple / Android not available.
- A tunnel's IKEv2 EAP is either local (MSCHAPv2) or RADIUS: a group with RADIUS rows relays everything to RADIUS, its
  local members can not use IKEv2 EAP on that tunnel (a second tunnel, or IKEv1 XAuth). The editor says so.
- XAuth through PAM does not know the tunnel: the PAM check accepts users of any IKEv1 XAuth tunnel's group; the updown
  check then refuses those not in this tunnel's group / policies (they are disconnected right after the SA comes up).
- RADIUS users' groups: the identity row gets the user groups whose rows match the tunnel group's Class values (the
  Class NPS actually sent is not passed to updown); other groups of the user are unknown.
- Dial-up traffic keeps the outer interface as receiving interface: an earlier SNAT classification or DENY policy of
  that outer interface (e.g. a LAN when clients connect from the LAN, as in this lab) can still match client traffic;
  with clients on the WAN this matters only for WAN-sourced policies. Internet through the tunnel with central SNAT
  needs a SNAT rule whose incoming interfaces include the dial-up interface (or any) - not tested.
- IKEv1 split tunnel: IKEv1 can not narrow a 0.0.0.0/0 proposal, so IKEv1 dial-up children take everything as local
  selector and the split networks go to the clients as mode config attributes (INTERNAL_IP4_SUBNET and Unity split
  include); the tunnel's policies decide what passes. Whether a client then routes only those networks is up to it.
- No login lockout for IPsec sign-ins (OpenVPN has one); NPS / AD lockout policies apply for directory users.
- Several dial-up tunnels on one address are told apart by peer ID (and by strongSwan's fallback to the next
  acceptable configuration); only one may accept any peer ID with EAP.
- The vendor's own client and the reference as dial-up peer: not tested.

**Lab objects left (remove when no longer needed):** firewall: dial-up tunnels `dial-eap` (a0f4dcb9-b028-441d-9f01-4b8cf577b8a3,
IKEv2 PSK + EAP local), `dial-x1` (2663747b-58ec-4203-b258-ae0ad81dd953, IKEv1 aggressive XAuth; sets the global
aggressive-PSK switch), `dial-rad` (e54d6b32-1f8d-470d-88b6-10ca5bc858fb, cert + eap-radius to NPS; NPS currently has
no EAP again, so AD IKEv2 sign-ins fail until EAP-MSCHAPv2 is allowed in the NPS policy), `dial-cert`
(fa14256d-6650-4b63-be16-0fa165d767c4, certificate only, peer CA the Linux test host lab CA), `dial-win`
(704e6e71-ef21-40d1-8868-0bb11e0f6688, certificate only, peer CA LAB-ROOT-CA); policies "IPsec dial lab: dial-eap /
dial-x1 / dial-rad / dial-cert / dial-win to LAN" (5ae4b39e-5012-4cb5-91b0-74752407231c, 65f5afef-693b-4ded-a34b-c88076d1b81c,
98338f29-7c05-4f25-97dd-61c5164e753f, c005783a-05c0-4a1a-a6c0-e3dfca3ab287, d862a26f-3d0b-4a45-ba91-572571e38f90);
firewall users `vpn-dial1` / `vpn-dial2` / `vpn-dial3`, user groups `Lab-IPsec-Dial` (IKEv2 EAP on) and `Lab-IPsec-X`.
Secrets in `vm/ipsec-lab.env` (`IPSEC_DIAL_PASS`, `IPSEC_DIAL_PSK`). Removal: delete the five policies (Firewall Policy),
then the tunnels (VPN > IPsec Tunnels; the last dial-up tunnel removes the eap-radius / aggressive settings), then the
users and the two groups (User & Authentication).

**Interop with the reference vendor's free VPN-only client (Windows, 7.4.3, 2026-11-30, in progress).** Installed on
the Windows test host (vendor online installer, SHA-256 identical to the copy fetched on the Mac, valid vendor Authenticode signature;
a temporary HTTP/HTTPS exception for the Windows test host was needed during the install because of the lab policy "No internet for
admins", deleted right after). Its config tool's import is a silent no-op in the VPN-only edition and the pre-shared key
is stored encrypted by the client, so connections are created in its GUI. Changes on our side for it (standard
strongSwan settings): IKEv1 children take everything as local selector (above); the split networks are also sent as
INTERNAL_IP4/6_SUBNET to IKEv1 clients; the gateway's own outer address never enters the traffic selectors (with DNS
"This Firewall" on the outer interface a client would otherwise route IKE into its own tunnel). Lab: `dial-eap` and
`dial-x1` also accept DH 14 (the client's default) in phase 1 and PFS; new tunnel `dial-radpsk`
(1054c212-c5f5-4517-a85c-e90f0801c876, IKEv2 PSK + EAP relayed to NPS, peer ID `dial-radpsk@client`, pool
10.255.35.0/24 + fdab:255:35::/64) with policy "IPsec dial lab: dial-radpsk to LAN" (d60161f2-8baf-42d4-88f0-c095d78c7050);
EAP via NPS checked with the strongSwan client. NPS FW-Staff allows EAP-MSCHAPv2 again for this test (restore: remove
authentication type 5 and msNPAllowedEapType from the FW-Staff profile). Connection tests with the vendor client: pending
the user's GUI run.
