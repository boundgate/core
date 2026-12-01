# WiFi Controller (managed OpenWrt access points)

Reference firewall: **WiFi Controller** menu (the reference firewall OS 7.6.5: WiFi Clients, SSIDs, reference access point Profiles, WIDS Profiles,
NAC Policies; Managed reference access points once access points exist). Board item 3402456492.

User decisions (2026-12-01): full control only (no monitoring of third-party controllers, no UniFi API, no SNMP of
foreign APs); no CAPWAP; access points are flashed with **OpenWrt** and managed entirely from the firewall GUI (never
LuCI) through OpenWrt's own management interfaces; no wireless protocol code of our own. APs sit on the LAN and are
discovered and adopted from the firewall. SSIDs are defined centrally and bridged to firewall (VLAN) interfaces, so
policies, zones, DHCP, user identities and the captive portal of that interface apply per SSID.

## 1. Reference (read-only CLI, 2026-12-01)

Raw dumps: `vm/ref/wifi/` (vap-full.txt, vap-wpa2.txt, wtpprof-full.txt). Changes made and undone:
`vm/ref/wifi/changes.log` (temporary VAP `zz-ref-vap`, never committed; temporary wtp-profile `zz-ref-tmp` was
committed by accident when the CLI pager swallowed `abort`, deleted again at once - `show wireless-controller
wtp-profile` empty as before; temporary mpsk-profile never committed). Pager tip for `ref.sh`: send spaces with a
delay (`for i in ...; do sleep 0.4; printf ' '; done`), a newline ends the output.

| Object | Key attributes |
|---|---|
| `wireless-controller setting` | `country` (US default), `darrp-optimize` 86400, `rolling-wtp-upgrade`, `firmware-provision-on-authorization`, `phishing-ssid-detect`, `device-idle/holdoff/weight` |
| `vap` (SSID) | `ssid`, `broadcast-ssid`, `security` (open, wpa2-only-personal, wpa3-sae, wpa2/3 enterprise, ...), `passphrase` / `sae-password`, `pmf` (disable/enable/optional), `sae-h2e-only`, `max-clients`, `vlanid`, `dynamic-vlan`, `vlan-pooling`, `intra-vap-privacy`, `80211k`, `80211v`, `fast-bss-transition` (802.11r), `neighbor-report-dual-band`, `bstm-*`, `mpsk-profile`, `captive-portal`, `schedule`, `broadcast-suppression`, `multicast-enhance`, `igmp-snooping`, `dhcp-option43/82-insertion`, `rates-11*`, `local-bridging` / tunnel |
| `wtp-profile` (reference access point profile) | `ap-country`, `max-clients`, `handoff-rssi` 25, `handoff-sta-thresh` 55, `led-state`, `lldp`, `login-passwd-change`; per radio (`radio-1`, `radio-2`, ...): `mode ap`, `band`, `channel-bonding` (20/40/80/160MHz), `auto-power-level`, `power-mode` percentage / dBm, `power-level`, `darrp` (auto channel), `max-clients`, `dtim`, `beacon-interval`, `80211d`, `vap-all`/`vaps`, `channel` list |
| `wtp` (managed AP) | serial, `wtp-profile`, admin state (authorized), per-radio overrides (`override-band`, `override-channel`, `override-txpower`, `override-vaps`) |
| `mpsk-profile` (PPSK) | `mpsk-type` wpa2-personal, `mpsk-concurrent-clients`, `mpsk-external-server-auth`; `mpsk-group` (`vlan-type` no-vlan / fixed-vlan, `vlan-id`) > `mpsk-key` (`key-type` wpa2-personal / wpa3-sae, `passphrase`, `mac`, `concurrent-client-limit-type`, `comment`, schedules) |

GUI: the SSID editor is a full-page slide-out (Name, Alias, Type WiFi SSID, Traffic mode Tunnel / Bridge / Mesh,
Address, Administrative Access, then WiFi settings, security). Screenshots `vm/shots/wifi-ref2/` (menu, Create New
SSID; nothing saved). In bridge mode the reference also puts the SSID onto a local VLAN - our model is always
"bridge to a firewall interface" (no tunnel: that would need CAPWAP data channels).

## 2. Architecture

```
firewall (configd: policywifi ...)                         OpenWrt access point (LAN)
  PolicyWifi model  --export-->  desired.json (0600)
  wifictl.py ---- ssh (controller key, pinned host key) ---> sh -s: uci set/commit, wifi reload,
                                                              ubus call system/iwinfo/network.wireless/hostapd.*
```

- **Transport: SSH + uci/ubus** (dropbear on the AP, `ssh` client on the firewall). One SSH session per operation;
  the shell script is sent on stdin (secrets never on a command line of the firewall). Chosen over ubus JSON-RPC
  over HTTPS (uhttpd-mod-ubus + rpcd ACL user) because it needs no extra AP packages, no web server on the AP, no
  certificate pinning code and gives the same objects (`ubus call` runs locally on the AP). The HTTPS path stays an
  option (rpcd user with an ACL limited to uci/hostapd/iwinfo/system) if SSH turns out too slow with many APs.
- **Only `osp_*` sections** are written (`wireless.osp_<ssid>_<radio>`, `network.osp_br<vlan>`, `network.osp_v<vlan>`)
  and removed again; `network.lan` (management) is never touched, so a push can not cut the AP off. Interfaces not
  created by the controller are disabled (every SSID comes from the firewall); radio sections get band, country,
  channel, htmode, txpower, cell_density, disabled.
- Apply: `uci commit` + `/etc/init.d/network reload` (only when the VLAN bridges changed) + `wifi reload`.
- Status: `ubus call system board|info`, `network.wireless status` (interface -> section -> SSID), `iwinfo info`
  (channel, txpower, htmode), per BSS `hostapd.<if> get_clients` (signal, bytes, rates, PMF, HT/VHT/HE) +
  `iwinfo assoclist` (noise) + `iw station dump` (connected time). Disconnect/block: `hostapd.<if> del_client
  {addr, reason 5, deauth, ban_time}` on every BSS of the AP (hostapd answers "not found" on the others).
- Clients page joins the AP data with the firewall's device detection (MAC -> current IP, host name, vendor) and the
  identity store (IP -> user).

### Adoption and trust

1. **Discovery**: online neighbours of the firewall (device detection / ARP / NDP, all non-WAN interfaces) whose
   TCP 22 banner is `SSH-2.0-dropbear` (OpenWrt's SSH server), not managed yet; or a typed address. (Planned: DHCP
   leases with host name `OpenWrt`, umdns `_ssh._tcp` when installed, LLDP when lldpd is installed - none is in
   default images.)
2. **Host key**: `ssh-keyscan` (ed25519 preferred); the SHA256 fingerprint is shown and the admin confirms it
   (console check: `dropbearkey -y -f /etc/dropbear/dropbear_ed25519_host_key`). The key is pinned in the AP record
   (`hostkey`); every later session uses `StrictHostKeyChecking=yes` against it.
3. **Adopt**: one login with the AP's current root password (empty on a fresh OpenWrt; sent via `SSH_ASKPASS`
   from a 0600 request file that is deleted right after) installs the controller public key
   (`/conf/ospolicy_wifi/id_ed25519`, created on first use), sets a random root password nobody knows, switches
   dropbear `PasswordAuth` / `RootPasswordAuth` off and disables uhttpd (LuCI / web UI). A second login with the key
   must work before the AP is saved; then the configuration is pushed.
4. **Recovery**: an AP whose controller key is lost (firewall reinstalled without `/conf/ospolicy_wifi`) must be
   reset (OpenWrt failsafe / `firstboot`). Open decision: keep the key in config.xml (backups) instead of `/conf`.

**Factory OpenWrt pitfall**: AP images default to static 192.0.2.1 with their own DHCP server. On a LAN that is
192.0.2.0/24 this collides with the firewall. Provisioning options (open decision 3): (a) firewall-built images via
the OpenWrt ASU (attended sysupgrade) API with a `defaults` uci-defaults script (lan = DHCP client, no DHCP/RA
server, firewall key pre-installed -> no password step, no TOFU); (b) a staging port/VLAN on the firewall with
192.0.2.0/24-free addressing; (c) manual first setup on the console. (a) is the clean product answer.

### VLAN mapping

SSID field *Interface* = firewall interface. The controller finds the AP's network (interface whose IPv4 network
holds the AP address): SSID interface == that interface -> bridged into `lan` untagged; SSID interface is a VLAN
whose parent is that interface's device -> `network.osp_br<tag>` bridge with port `<uplink>.<tag>` (uplink = wired
member of the AP's management bridge, detected at adoption) and the wifi-iface on it; anything else is not sent to
that AP (warning). Firewall side needs nothing else: the VLAN interface carries DHCP, policies, zone, captive portal.

## 3. Model `//OPNsense/PolicyWifi` (built, phase 1)

- `profiles.profile` (AP profile): name, country (ISO 3166-1, required), per band r2/r5/r6: enabled, channel
  (auto | n), width (20/40/80/160), txpower (auto | 1-30 dBm), max_clients, density (cell_density 0-3 = minimum
  data rates), description.
- `ssids.ssid`: enabled, name, ssid, broadcast, security (wpa2 / wpa2wpa3 / wpa3 / open), passphrase, pmf
  (auto / disabled / optional / required), interface, bands (2g,5g,6g), isolate, max_clients, fast_roaming
  (802.11r, mobility domain = 4 hex of md5(uuid), FT over the air, `ft_psk_generate_local` only for WPA2),
  neighbor_report (802.11k), bss_transition (802.11v), description. Validation: passphrase unless open, WPA3 needs
  PMF, 6 GHz only with WPA3.
- `aps.ap`: enabled, name, mac, address, hostkey (pinned), adopted, uplink, profile, ssid_mode all | selected,
  ssids, per band overrides `rX_state` (profile/on/off), `rX_channel`, `rX_txpower`, description.

Radio/band assignment on the AP: radios with one band keep it; multi-band radios take the first free band in the
order 2.4 / 5 / 6 GHz. htmode = newest family the radio supports for the band (HE, VHT, HT; EHT left out until the
WiFi 7 rules are handled) at the widest width <= the profile width.

## 4. Pages (built; round 2 2026-12-01: our list / editor components)

Menu **WiFi Controller** after User & Authentication (reference order): SSIDs, AP Profiles, Managed APs. **WiFi
Clients** is a Dashboard monitor (user decision 2026-12-01), in the network monitor group after Load Balance
Monitor (`PolicyUi/Menu/Menu.php` SEPARATOR_GROUPS); URL unchanged (`/ui/policy_wifi/clients`), privilege
"Dashboard: WiFi Clients" (Dashboard area through the menu section; the other pages: Network area).

All lists use `OSPolicy.Objects.List` (toolbar Create New / search with filter builder / Export / views / column
chooser, inline action bar, context menu, resizable and movable columns, Ref. column), all editors are full-page
`OSPolicy.Form` editors (`#new`, `#edit=<uuid>`, `#clone=<uuid>`; sections, switches / button groups, right-hand
Additional Information with API Preview and related pages, Save / Cancel footer, unsaved-changes guard). Shared
helpers and widgets: `www/js/policy_wifi/wifi.js` (`wifichips` multiple choice chips, `wifichannel` Auto / Manual +
channel chips per band, `wifipower` Auto / Specify dBm; with "AP profile" as first choice for AP overrides),
`www/css/policy_wifi.css`, assets partial `views/OPNsense/PolicyWifi/wifi_assets.volt`.

| Page | Content |
|---|---|
| SSIDs | list: name, SSID, security mode, interface chip, VLAN (untagged / tag), bands, comments, Ref. (access points broadcasting it); views List / By interface. Editor: SSID (status switch, name, SSID, comments), Network (traffic mode Bridge, interface, bands chips), Security (mode buttons WPA2 / WPA2/WPA3 / WPA3 / Open, Enterprise shown disabled until phase 3; passphrase **write-only**: empty field "(unchanged)", an empty value keeps the stored one; PMF buttons), WiFi settings (broadcast, intra-SSID blocking, client limit, schedule "Always", captive portal hint to the interface, PPSK "planned"), Roaming (802.11r/k/v switches) |
| AP Profiles | list: name, country, radios (band, channel list or fixed channel, width, or Off), comments, Ref. (access points); views List / By country. Editor: name, Country / Region dropdown (countries of the regulatory database with names; a new profile gets the country of the firewall's time zone, e.g. Europe/London -> GB), comments; one section per band: radio switch, **channels as a multi-select chip set** of the channels the country allows (DFS channels marked, indoor-only in the tooltip; quick buttons All / Clear / Three channels 1, 6, 11 / Four channels 1, 5, 9, 13 where 13 is allowed / Without DFS / Preferred scanning channels), width buttons (2.4 GHz 20/40), transmit power Auto / Specify dBm; advanced: client limit, minimum data rates. New profile defaults: 2.4 GHz 1, 6, 11; 5 GHz every channel without DFS; 6 GHz PSC. Changing the country marks selected channels it does not allow (red, struck through) and saving is refused until they are removed |
| Managed APs | list with live status (refresh 30 s): status chip, name, address, radios (band, channel, a planning icon "Assigned by channel planning" when the channel came from the planning, clients per radio), clients (link to WiFi Clients), AP profile chip, model, firmware; hidden: MAC, uptime, comments; views By status (default) / By AP profile / List; toolbar Refresh, **Optimise channels**, **Channel planning** (slide-out: schedule Off / Daily at a time / Every N hours, last run, Optimise now), Push configuration; **Create New** opens the "Add access point" slide-out (step 1 Find: discovered OpenWrt devices + address look-up; step 2 Verify and adopt: address, MAC, SSH host key fingerprint, name, AP profile, current root password). Editor: managed switch, name, address, profile, SSIDs All / Selected (+ chips), comments; Device (status, model, firmware, uptime, live radios; advanced: MAC, uplink, adopted, host key); per band overrides Radio (AP profile / On / Off), channel (AP profile / Auto / Manual with one chip of the profile country's channels) and transmit power (AP profile / Auto / Specify) |
| Dashboard > WiFi Clients | summary cards like the reference (Signal: good / fair / poor, Band, Technology; a legend entry filters the list), list: IP, MAC (vendor tooltip), access point, SSID, user, device, band, channel, bandwidth down / up, signal (coloured), standard, association time; hidden: signal quality, data rate, PMF; views List / By access point / By SSID / By band; toolbar Refresh, Disconnect, Block for 10 minutes (selected rows) |

Saving an SSID / profile / AP pushes to all APs (AutoApplyTrait: toast, or a banner with the failed APs and Retry).
Model 1.0.1 (round 3): `profiles.profile.rX_channels` is the channel set (one = fixed, several = channel planning,
none = the access point's own automatic selection); the 1.0.0 single `rX_channel` is converted by migration M1_0_1 and
no longer used; `general.plan_mode` (off / daily / interval, default daily), `plan_time` (03:00), `plan_hours` (6).
Country validation: the country must be in the regulatory table, every selected channel allowed there. Screenshots: ours `vm/shots/wifi-ours5` (clients, AP editor, profiles), `wifi-ours4` (SSID editor,
Add access point slide-out), `wifi-ours3` (all pages), reference `vm/shots/wifi-ref2` (menu, SSID editor),
`wifi-ref3/01-root.png` (WiFi Clients). GUI save checked: SSID editor switch + Save -> pushed (isolate on the AP),
passphrase kept; profile auto channel list 1,6,11 -> `wireless.radio0.channels='1 6 11'`, restored.

Differences to the reference still open: no WIDS / NAC pages; no AP groups (profiles act as groups); no tunnel or
mesh mode; schedules not selectable yet.

## 4a. Channel planning and regulatory data (round 3, 2026-12-01)

User request: in the UK several APs use 1, 6, 11; the controller should spread neighbouring APs over the profile's
channels instead of every AP's own automatic selection (which often picks the same channel).

Reference: AP profile radio section *Channel plan* Three Channels / Four Channels / Custom with channel checkboxes,
*Radio resource provision* (DARRP) switch, global `wireless-controller setting darrp-optimize 86400` and
`darrp-optimize-schedules` (screenshot `vm/shots/wifi-ref4/01-root.png`). Ours: the channel set per band; planning is
on whenever a set has several channels (no extra switch), schedule on Managed APs > Channel planning.

- **Regulatory table**: `scripts/policy_wifi/regdb.json` generated from wireless-regdb `db.txt` (ISC licence, the
  database OpenWrt uses) by `boundgate/tools/wifi-regdb/gen.py`: per country the 20 MHz channels of 2.4 / 5 / 6 GHz
  that fit a rule, with DFS and indoor-only flags (182 countries). Names: FreeBSD `/usr/share/misc/iso3166`; default
  country: the firewall's time zone in `zone1970.tab` / `zone.tab` (`PolicyWifi\Regulatory`). API
  `GET /api/policy_wifi/profiles/regulatory`.
- **Push** (`wifictl.py channel_for()`): AP override (manual channel or auto) > one profile channel (fixed) > the
  planned channel when it is in the set > until the first planning: OpenWrt automatic selection limited to the set
  (uci `channels`) > no set: automatic selection over all channels.
- **Planning** (`wifictl.py plan`, configd `policywifi plan`, cron `scripts/policy_wifi/plan.php` via
  `policy_wifi_cron()` in `etc/inc/plugins.inc.d/policy_wifi.inc`, button *Optimise channels* = API
  `POST /api/policy_wifi/aps/plan`): every adopted AP runs `ubus call iwinfo scan` on one interface per radio and reports
  its BSSIDs (`iwinfo info`); BSSIDs of managed APs identify neighbours, the rest are foreign networks. Per band,
  greedy, APs with most managed neighbours first: cost of a channel = Σ foreign networks × weight(signal) ×
  overlap + Σ already assigned managed neighbours (heard in either direction) × weight × overlap; weight = dB above
  -100 dBm, overlap 2.4 GHz = 1 - distance/5 (0 from 5 channels apart), 5 / 6 GHz = same primary channel only. Ties
  keep the current channel, then the set's order. A single AP gets the least busy channel. Unreachable APs keep their
  previous assignment. Result `/var/db/ospolicy_wifi/plan.json`, only APs whose channel changes are pushed, syslog
  `policy_wifi: channel planning (...)`. Scanning takes the radio off channel for a few seconds (help text).
- Tests: planner harness (3 APs hearing each other on 6 -> 6 / 1 / 11; single AP with a strong network on 1 and a
  weak one on 6 -> 11; unreachable AP keeps 11); lab: profile 2.4 GHz 1, 6, 11 (GB), foreign hostapd on channel 11
  in the station namespace, *Optimise channels* (15 s) moved lab-ap1 from ACS channel 11 to 1 (uci `channel=1`, no
  `channels` list), list shows the planning icon; validation: US + channel 13 refused, unknown country refused;
  migration: lab-profile channel 6 / 36 became sets "6" / "36" before the change to 1, 6, 11; cron entry
  `0 3 * * *` installed. Screenshots: `vm/shots/wifi-ours9` (profile editor GB, new profile defaults, AP override
  Manual), `wifi-ours8` (Managed APs with planning icon `03`, Channel planning panel `04`), reference `wifi-ref4`.
- Not covered by the lab: several managed APs hearing each other (one AP VM; covered by the harness), channel width
  in the cost (40 / 80 MHz overlap counts only the primary channel), transmit power planning.

## 5. Research findings

### OpenWrt release and AP package set
- Current stable **25.12.6** (2026-10-18; kernel 6.12; package manager **apk**, not opkg); 24.10.x is old stable
  (security fixes end Sept 2026). The controller must check the release for package commands (apk vs opkg).
- Default image wpad is `wpad-basic-mbedtls`: WPA2/WPA3-SAE, OWE, 802.11r, 802.11w - enough for phase 1. **802.1X /
  RADIUS / RADIUS-PPSK need a full wpad** (`wpad-mbedtls` or `wpad-openssl`). Minimal AP set: default image +
  full wpad (+ `usteer` optional, `umdns`/`lldpd` optional for discovery). No LuCI needed; ASU images include it by
  default (the controller switches uhttpd off).
- Firmware: `ubus call system board` gives release/target/board; upgrade via the ASU server (image with the
  installed packages) or the official image for the board, uploaded over SSH and `sysupgrade` (keeps config);
  `owut` is in larger images. Rolling upgrades and a firmware status column: phase 3.

### Roaming and steering
- 802.11r: `ieee80211r`, `mobility_domain`, `ft_over_ds` (0 default since 23.05), `ft_psk_generate_local` (not
  with SAE), `reassociation_deadline`; known 25.12 issue: FT + WPA3 breaks some clients (openwrt #22200) - help text
  warns. 802.11k/v: `ieee80211k`, `bss_transition` (+ `rrm_neighbor_report`, `wnm_sleep_mode`).
- Neighbour lists across APs: `hostapd.<if> rrm_nr_get_own` on every AP, `rrm_nr_set` with the others (controller
  can do this centrally, phase 2). Band steering / sticky clients: `bss_transition_request` and `del_client` with
  ban time driven by the controller, or `usteer` (official, GPL-2.0, maintained) on the APs. DAWN also maintained.
  Recommendation: usteer for in-network steering, controller for policy (min RSSI kick).

### PPSK (personal keys)
- OpenWrt UCI `wifi-station` (key, mac, vid) + `wifi-vlan` -> hostapd `wpa_psk_file` (`vlanid=N MAC PSK`, MAC
  00:.. = any). WPA3/SAE since 24.10 via `sae_password_file`, but needs a MAC per key (wildcard ff:.. = one per SSID)
  unless SAE password identifiers are used. So: WPA2 PPSK works for any number of unknown devices; WPA3 PPSK only
  for MAC-bound keys.
- RADIUS alternative: `option ppsk 1` + `auth_server` (macaddr_acl=2, wpa_psk_radius=2), FreeRADIUS answers with
  Tunnel-Password + Tunnel-Private-Group-ID (needs full wpad; WPA2 only).
- Plan: local `wifi-station` lists pushed by the controller (no RADIUS dependency), keys bound to user / device,
  VLAN (= firewall VLAN interface), expiry (controller removes expired keys at the next push / cron); the key used
  is known from the hostapd log / `get_clients` (`vlan`), which feeds the identity store (source `wifi-ppsk`).

### 802.1X (WPA2/WPA3 Enterprise)
- **os-freeradius 1.10.3** (maintained, freeradius3 3.2.10) is in the box's repository, **not installed** in the
  lab. Features: EAP-PEAP / TTLS / TLS / PWD, LDAP backend (inner tunnel, StartTLS, group filter), dynamic VLAN per
  user and per LDAP group, fallback VLAN, per-user Tunnel-Password (RADIUS PPSK).
- Plan: SSID security "WPA2/WPA3 Enterprise" with the firewall as RADIUS server (generated os-freeradius clients
  for the APs with per-AP secrets, users = local firewall users / AD via LDAP), VLAN by group -> firewall VLAN
  interfaces; RADIUS accounting from the APs into the identity store (source `wifi-8021x`, user known immediately).
  AP side: full wpad, `encryption wpa2`/`wpa3-mixed`, `auth_server`, `dynamic_vlan 2`, `vlan_tagged_interface`.

### Built-in radio of the firewall (FreeBSD 15)
- net80211 drivers with hostap capability: ath(4) (AR92xx/93xx, 802.11n), rtwn, run, ral, ural, rum, mwl, mtw.
  LinuxKPI drivers (iwlwifi, rtw88, rtw89, mt76) are **station only** (linuxkpi_wlan(4), 15.1). Base hostapd 2.11
  with driver_bsd: WPA2, 802.11r/w; SAE over driver_bsd unverified/likely unusable; no 11ac/ax AP.
- Conclusion: at best a legacy 802.11n WPA2 AP on Atheros PCIe cards. Recommendation: park it (open decision 4) or
  support ath(4) only, shown as a "local radio" AP in Managed APs with the same SSID/profile settings (hostapd.conf
  generated, wlan(4) cloned in hostap mode, bridged to the SSID interface).

### Hardware: user's UniFi / Extreme APs on OpenWrt 25.12

| Model | OpenWrt | Notes |
|---|---|---|
| UniFi AP AC Lite / AC LR / AC Pro / AC Mesh / AC Mesh Pro | supported (ath79, QCA956x + QCA988x ath10k) | flash from stock 6.5.28 via SSH (`dd` to kernel0/1); 6.7.35 needs TFTP downgrade first |
| UniFi AC In-Wall (UAP-AC-IW) | not official (AC Pro image reported working, switch port config by hand) | |
| UniFi AP gen1 / LR / Pro (UAP, UAP-LR, UAP-Pro) | supported (ath79, ath9k, 2.4 GHz / 11n) | small flash/RAM, legacy only |
| UniFi nanoHD (also FlexHD) | supported since 21.02 (MT7621 + MT7603/MT7615) | |
| U6 Lite | supported since 21.02 (MT7621 + MT7915, WiFi 6) | stock >= 6.5 must be downgraded first |
| U6 LR | v1 21.02, v2 22.03, **v3 23.05** (MT7622 + MT7915) | hardware v3 needs the v3 image |
| U6+ (U6 Plus) | supported since 23.05.3 (MT7981) | SSH from stock; keep factory/EEPROM partitions |
| U6 Pro, U6 Mesh, U6 Enterprise, U7 Pro, UAP-AC gen1 / Outdoor | **not supported** (Qualcomm IPQ / Broadcom) | |
| Aerohive / Extreme AP121 | supported (ath79 nand, AR9344) | RS232 console + TFTP needed |
| Extreme WS-AP3915i / AP391x (ex-WiNG) | supported (ipq40xx) | |
| Aerohive / Extreme AP130, AP150W, AP230, AP245X, AP250, AP305C/CX, AP410C, AP510C, AP630, AP650 | **not supported** | many Broadcom |

Best candidates: U6 Lite / U6 LR / U6+ (WiFi 6, MediaTek, well supported), nanoHD, AC Pro/Lite (WiFi 5).

### Prior art (not used as code, for reference)
OpenWISP (GPL-3.0, agent on the AP), obsy/apcontroller (GPL-3.0, LuCI), TIP OpenWiFi uCentral (BSD-3, own agent
and protocol - out by decision), usteer / DAWN (steering), ASU (image builder service, GPL-2.0).

## 6. Test environment (no WiFi hardware)

`vm/wifilab/` (copied to `~/wifilab` on the Linux test host, 192.0.2.163):
- OpenWrt **25.12.6 x86-64** image built with the ImageBuilder: default packages + `wpad-openssl`,
  `kmod-mac80211-hwsim`, `iw`, `iwinfo`, `rpcd(-mod-iwinfo)`, `ip-full`, `tcpdump`, `uhttpd(-mod-ubus)`; overlay:
  `uci-defaults/90-wifilab` (lan static **192.0.2.247**/24, gw/DNS 192.0.2.1, **DHCP, RA and DHCPv6 server off**),
  `modules.d/mac80211-hwsim` (3 simulated radios), `init.d/wifilab-sta` (moves the third radio, MAC
  02:00:00:00:02:00, into network namespace `sta` = the test client station).
- QEMU/KVM on the Linux test host (nested KVM available, `qemu-system-x86` installed from an HTTPS mirror: plain-HTTP apt stalls
  behind the lab proxy), 256 MB, NIC e1000 on a **macvtap** (bridge mode) on eth0, MAC 52:54:00:24:70:01.
  `sudo ~/wifilab/run-ap1.sh start|stop|console`. Not started at boot of the Linux test host.
- `vm/ap.sh 'cmd'` runs commands on the AP from the firewall with the controller key; `vm/ap.sh sta 'cmd'` in the
  station namespace. Test passphrases: `vm/wifi-lab.env` (600).

Limits of the lab (documented, not fixable without hypervisor access):
- **802.1Q tagged frames are dropped by the hypervisor bridge** between the Linux test host and the firewall (tagged ARP left
  the Linux test host eth0, nothing arrived on vtnet0), so SSID VLANs can only be checked on the AP uplink. Fix: `trunks=` /
  VLAN-aware ports for both VM NICs, or a separate lab bridge.
- macvtap delivers only broadcast and its own MAC to the VM: unicast frames to a wireless client's MAC do not reach
  it. DHCP works with the broadcast flag (`udhcpc -B`); unicast traffic to/from wireless clients does not. Fix: Linux
  bridge with eth0 on the Linux test host (management risk) or a second hypervisor NIC for the AP VM.

## 7. Lab test (2026-12-01)

| Test | Result |
|---|---|
| backend alone (`wifictl.py` probe / hostkey / adopt / push / status / kick against the AP) | ok |
| API: AP profile `lab-profile` (DE, 2.4 GHz ch 6 / 20 MHz, 5 GHz ch 36 / 80 MHz) + SSID `lab-wifi` (osp-lab, WPA2/WPA3 mixed, LAN, 2.4+5 GHz, 802.11r) | saved, pushed |
| factory reset of the AP (`firstboot`), Discover | found 192.0.2.247 (MAC, interface LAN, banner dropbear) |
| host key fetch + adopt with empty password via API | ok: key installed, password logins refused afterwards (`Permission denied (publickey)`), uhttpd off, uplink eth0, 2 radios, config pushed |
| AP state after push | `phy0-ap0` osp-lab 2.4 GHz ch 6 HE20, `phy1-ap0` osp-lab 5 GHz ch 36 HE80, country DE on all radio sections, default SSIDs disabled |
| hwsim client WPA3-SAE (PMF required) -> osp-lab | connected (CCMP), DHCP lease 192.0.2.211 from the firewall (broadcast flag) |
| hwsim client WPA2-PSK -> osp-lab (mixed) | connected |
| WiFi Clients API / page | MAC, host name wifi-sta1, IP 192.0.2.211 (device detection), SSID, AP, 5 GHz ch 36 802.11ax, -27 dBm, bytes, connected time |
| Disconnect + block 20 s (API) | client deauthenticated, re-auth refused (status 17), reconnected after the ban |
| second SSID WPA3-only on VLAN 247 (backend test) | bridge `br-osp247` with `eth0.247`, client connected, DHCP discover leaves the AP tagged VLAN 247 (no DHCP server on 247 in the lab) |
| first push bug found: hostapd took country `00` from a radio section without hardware | fixed: country on every radio section, radios without PHY disabled |
| GUI (Firefox shots `vm/shots/wifi-ours1`, `wifi-ours2`) vs reference (`vm/shots/wifi-ref2`) | menu now top level after User & Authentication as on the reference (was under To Sort) |

Lab state left: AP VM running (192.0.2.247, adopted as `lab-ap1`, profile `lab-profile`, SSID `lab-wifi`),
station connected, dnsmasq lease 192.0.2.211 for 02:00:00:00:02:00. Remove: delete AP / SSID / profile in the GUI,
`sudo ~/wifilab/run-ap1.sh stop` on the Linux test host.

## 8. Phased plan

1. **Phase 1 (this run, built)**: model, pages, discovery + secure adoption, push of WPA2/WPA3 Personal SSIDs
   (untagged or VLAN), radio profiles + per-AP overrides, 802.11r/k/v flags, status + clients + disconnect/block.
2. **Phase 2**: SSID editor as full-page form like the reference; PPSK keys (model `keys.key`: SSID, name, key,
   user / device, VLAN interface, expiry; `wifi-station`/`wifi-vlan`; identity store from the key used); clients ->
   identity store / Asset Identity Center (source `wifi`); auto channel / power planning (scan via `iwinfo scan` /
   `survey` on all APs, controller assigns non-overlapping channels, like DARRP, scheduled); neighbour lists
   (`rrm_nr_set`) across APs; band steering / min RSSI kick (usteer or controller); captive portal hint per SSID
   (link to the interface's Security mode).
3. **Phase 3**: 802.1X via os-freeradius (install from the GUI, generated clients, LDAP/AD, dynamic VLAN, accounting
   -> identities); firmware status (release vs latest for the board) and upgrade (ASU image, sysupgrade, rolling);
   provisioning images via ASU (`defaults` script with the controller key, lan DHCP) = zero-touch adoption;
   AP groups if profiles are not enough.
4. **Phase 4 (optional)**: built-in radio (ath(4) only, 802.11n WPA2) as "local radio" AP.

## 9. Open decisions for the user

1. **Hardware**: which UniFi models exactly (see table: U6 Pro / U6 Mesh / U6 Enterprise / U7 Pro and the Extreme
   AP130-AP650 range can not run OpenWrt; AP121 needs an RS232 console). Which spare AP to flash first?
2. **Lab network**: allow a hypervisor change (VLAN trunk on the firewall's and the Linux test host's NICs, or a separate lab
   bridge) so SSID VLANs and client unicast traffic can be tested end to end?
3. **Provisioning**: firewall-generated OpenWrt images via the public ASU server (sends board + package list to
   sysupgrade.openwrt.org) vs. manual flash + password adoption only.
4. **Built-in radio**: park it (FreeBSD AP mode is 802.11n / WPA2 on Atheros only) or build the ath(4) path?
5. **Controller key storage**: `/conf/ospolicy_wifi` (now; not in config backups -> APs must be reset after a
   reinstall) or in config.xml (in backups, encrypted backup recommended).
6. **Admin area**: WiFi Controller pages are in the Network area of administrator profiles; a separate
   "WiFi" area (reference: WiFi & Switch) needs an admin profile field + migration.
7. **Steering**: usteer on the APs vs. controller-driven kicks only.
