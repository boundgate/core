# IP versions: IPv4 + IPv6, IPv6 only, IPv4 only

A global setting that turns one address family off for the whole firewall. Requested 2026-12-01: "an option to
disable IPv4 or IPv6 entirely would be good; some may only want IPv6 but legacy IPv4 always hangs around".

Reference: the reference firewall has no switch that turns a family off. Its closest feature is
System > Feature Visibility > *IPv6*, which only hides the IPv6 fields of the GUI (the firewall still forwards
IPv6). Our setting does both: it stops the family and hides its fields.

## 1. The setting

System > Settings, section *System Operation Settings*, next to *Central SNAT*:

| Field | Values | Stored in |
|---|---|---|
| IP versions | IPv4 + IPv6 (default) / IPv6 only / IPv4 only | IPv6 off: `OPNsense.Interfaces.settings.disableipv6` (the stock "Allow IPv6" setting, inverted). IPv4 off: `OPNsense.Interfaces.settings.disableipv4` (new, same model, BooleanField default 0) |
| Keep for the firewall itself | interfaces (multi-select, only while a family is off) | `OPNsense.Interfaces.settings.ipversions_keep` (new, empty default) |
| DNS64 / DNS64 prefix | switch + prefix (only shown for IPv6 only) | the existing DNS settings `OPNsense.PolicyNet.NetServices.dns.dns64 / dns64prefix` (Network > DNS), written to Unbound by DnsSync |

There is one source of truth per value: IPv6 off is the stock setting, so `is_ipv6_allowed()` and every stock
consumer of it (interface configuration, Unbound `do-ip6`, the stock "Block all IPv6" rule, bogons v6, the
`rfc6204w3` sysctl) follow the new setting without extra code. IPv4 off is its counterpart `is_ipv4_allowed()`
in `util.inc`. Both take an optional interface: a kept interface (below) still counts as allowed.

No migration: the new fields default to "IPv4 on" and "no kept interfaces", so existing configurations keep
running dual stack, and a configuration that already had "Allow IPv6" off shows as *IPv4 only*.

Both families off is refused.

### Kept interfaces ("Keep for the firewall itself")

"Off" has to leave the box manageable and, for IPv6 only, has to let legacy IPv4 out through NAT64. An
interface listed here keeps its addresses of the disabled family for the firewall's **own** traffic only:

* management of the firewall over that family (Local-In policies decide as usual),
* the firewall's own connections (updates, DNS resolution of the DNS64 resolver, NTP, mail),
* the IPv4 side of NAT64: the translated connections leave through it.

Never on a kept interface: forwarding of the disabled family (dropped), DHCP / DHCPv6 / router advertisements
of the disabled family (not served).

Typical IPv6-only setup: keep WAN (IPv4 uplink for NAT64 and the resolver) and nothing else; or additionally the
management interface while administrators still connect over IPv4.

## 2. What "off" means

| Area | Off family | Code |
|---|---|---|
| Firewall | Anchor `ospolicy_family`, registered first at the head of the filter ruleset (before scan protection, Geo Blocking, policies and Local-In): drops (logged) all traffic of the family in and out on every interface but loopback. Kept interfaces: inbound only traffic to the firewall's own addresses passes on to Local-In / the stock rules, outbound the firewall's own traffic passes; forwarding is dropped. NAT64 translations leave without an outbound ruleset pass (pf `af-to`) and their replies match the state. In dual mode the anchor is flushed and not referenced: the main ruleset is unchanged. | `IpVersions::anchorRules()`, `policy_firewall_family()` (policy.inc) |
| Firewall policies | IPv6 off: the admission protections already drop IPv6 ("Allow IPv6" off). The implicit deny drops the rest. | PolicyCompiler (unchanged) |
| Local-In | The family's system services (ICMPv6 ND, DHCPv6 server) are no longer generated when IPv6 is off; the check read an obsolete path (`system/ipv6allow`) and now uses the stock setting. | LocalInCompiler::environment() |
| Interface addresses | Not configured: `interface_configure()` treats the family as "none" unless the interface is kept (IPv6: stock behaviour, IPv4: new). Running DHCPv4 clients of non-kept interfaces are stopped. The interface configuration itself is not changed, so switching back restores everything. | `interfaces.inc` |
| DHCP, DHCPv6, RA | Not served: DhcpSync leaves the family's ranges, options and relays out of dnsmasq / dhcrelay / radvd. The scopes stay in the configuration. | `DhcpSync::sync()`, `syncRelays()` |
| DNS | IPv6 off: Unbound `do-ip6: no` (stock). IPv4 off: Unbound keeps 127.0.0.1 (the firewall's own resolver); the anchor drops IPv4 queries from the networks. DNS64 for IPv6 only. | stock unbound.inc, DnsSync |
| VPN | IPsec: client address pools, the dial-up child's traffic selectors and site-to-site selectors of the family are left out of the generated swanctl configuration (a tunnel without selectors left is not loaded). WireGuard and OpenVPN keep their tunnel addresses (stock configuration): the anchor drops the family's traffic inside the tunnels. IKE / WireGuard / OpenVPN endpoints of the family are only reachable through a kept interface. | `SwanctlConfig::families()`, `Dialup::localTs()` |
| Engines | IPS, proxy, DNS filter only see traffic the anchor let through; listeners that bind wildcard addresses keep binding them (no traffic of the family reaches them). | none |
| GUI | `window.OSPolicyIpVersions` on every page (and the classes `osp-no-inet` / `osp-no-inet6` on `<html>`); form fields, sections and list columns marked `family: 'inet' \| 'inet6'` are hidden, a hidden section shows a note "IPv6 is turned off (System > Settings) ...". Marked so far: interface editor (DHCP Server section, DHCPv6 / RA section, note above the addresses of a turned off version: the addresses stay visible because kept interfaces use them), policy editor (IP version choice only in dual mode, NAT46 / NAT64 choices that need the turned off version, address pickers without objects of that version except NAT64 destinations), implicit deny logging per version, Virtual IP and IP Pool tabs of the version, new dynamic IPv6 hosts. | ControllerBase, layout, ospolicy_form.js, ospolicy_list.js, pages |
| Validation | New address objects, virtual IPs and IP pools with entries of the disabled family are refused. Existing objects are kept unchanged and can still be edited. | `IpVersions::newObjectError()` |

Existing objects of the disabled family are never deleted: policies, address objects, interface addresses, DHCP
scopes and VPN settings stay in the configuration and work again when the family is turned back on. Policy
lists show them as they are; they match nothing while the family is off.

## 3. IPv6 only with legacy IPv4

* **NAT64**: the existing NAT64 policies (Firewall Policy, NAT64 switch; IPv6 sources to the NAT64 prefix,
  translated with pf `af-to inet`) carry IPv6-only clients to IPv4 servers. The setting page shows how many
  NAT64 policies exist and warns when there is none.
* **DNS64**: Unbound synthesises AAAA records from A records with the prefix (default `64:ff9b::/96`, or a
  network-specific prefix, which the NAT64 policies use as well, NatObjects::nat64Prefix()).
* The IPv4 uplink is a kept interface, so the firewall resolves over IPv4 and NAT64 leaves through it.
* **464XLAT-friendly middle ground, per interface: DHCP option 108 "IPv6-only preferred" (RFC 8925).**
  Network > Interfaces > DHCP Server: switch *IPv6-only preferred* and *Wait time* (seconds, default 1800,
  at least 300). dnsmasq sends option 108 (32-bit wait time) only to clients that request it (not forced, as
  the RFC requires): capable clients (iOS, macOS, Android, Windows 11 24H2+) turn their IPv4 stack off and
  use IPv6 + NAT64 (CLAT), legacy clients still get an IPv4 lease. Independent of the global mode; only
  available while IPv4 is on (it is a DHCPv4 option).
  DHCP server check: our scopes are served by dnsmasq (DhcpSync); dnsmasq passes any option number, the value
  is written as four hex bytes. Kea also knows option 108 (`v6-only-preferred`), but Kea is not used by the
  scopes.

## 4. Safety

* **Refused** with a message:
  * turning off the family of the administrator's current session, unless the session arrives on a kept
    interface (`ManagementListen::session()`: client, server address, receiving interface);
  * leaving an interface with administrative access (Network > Interfaces) without any configured address of
    an enabled family and not kept;
  * both families off.
* **Rollback**: every change of the IP versions (mode or kept interfaces) is applied with the Local-In rollback
  timer (`localin_rollback.php arm <seconds> <token> ipversions`, 60 seconds). The timer records the previous IP
  version settings; without a confirmation from a session that still reaches the firewall, the previous settings
  are written back and applied again (interfaces, DHCP / DNS, firewall). The confirmation banner of the Local-In
  pages (localin_confirm.js) runs on System > Settings and confirms automatically when the page still reaches the
  API. A timer armed only for the IP versions does not touch the Local-In policies (scope in the timer state),
  and its confirmation does not record a Local-In snapshot.

## 5. Apply order

Turning a family off: firewall first (the anchor drops the family), then interfaces (addresses removed), then
DHCP / DNS (DhcpSync::apply), then routes. Turning it on: interfaces, routes, DHCP / DNS, firewall last.
`IpVersions::apply()` does both, the rollback calls the same function.

IPsec is applied again (PolicyVpn\Apply::run(), changed connections are reset) when our swanctl file exists.

## 6. Tests

* `boundgate/tests/ip_versions_test.php` (run on a firewall, nothing saved): anchor rules per mode (dual: none;
  IPv4 off / IPv6 off; kept interfaces; pfctl -n parse), mode derivation from the stored fields, guard
  decisions (session family, kept interface, both off), new object validation, DHCP sync without the family and
  option 108 encoding.
* Documentation demo firewall: switch to IPv6 only (kept: LAN for management, WAN as NAT64 uplink) and IPv4
  only; check `pfctl -a ospolicy_family -sr`, traffic from the demo namespaces (family blocked, the other works,
  NAT64 + DNS64 reach the IPv4 web server, option 108 offered to a requesting client); screenshots; back to both.
* Lab: deploy only; with the default (both) `pfctl -sr` / `pfctl -sn` identical before and after.

## 7. Results (2026-12-01)

* Unit tests: `ip_versions_test.php --pfctl` on the demo firewall: 53 passed, 0 failed.
* Lab (203.0.113.2): deployed only, mode left at IPv4 + IPv6. `pfctl -sr` / `pfctl -sn` identical before and after
  (the names of pf's automatic tables change on every reload, compared with them masked); anchor not referenced.
* Demo firewall (setting switched via the settings API from a session on LAN IPv4, then back):
  * refused: IPv6 only without kept interfaces (session IPv4 on LAN; WAN / WAN2 would lose administrative access);
  * rollback: IPv6 only left unconfirmed was rolled back (notice "IP versions changed back to IPv4 + IPv6"). This
    exposed a race (apply 86 s > 60 s window, DhcpSync saved the new settings over the restored ones): the timer is
    now armed with 600 s for the apply and re-armed with 60 s when the apply is done;
  * IPv6 only (kept: LAN, WAN, WAN2, DMZ; DNS64 on): LAN IPv4 to the internet and to the DMZ dropped (label
    `ospolicy:family:inet:fwd`), LAN IPv6 to a DMZ server works, NAT64 from LAN IPv6 to the IPv4 DMZ server
    (`[64:ff9b::192.0.2.130]`) works, management over IPv4 on the kept LAN works, guest / voice VLANs without IPv4,
    no DHCPv4 ranges or option 108 in dnsmasq.conf, the firewall's own IPv4 via the kept WAN works, DNS64 answers
    `shop.example.net AAAA 64:ff9b::cb00:7150` to a LAN client over IPv6; new IPv4 address object / virtual IP refused;
  * IPv4 only (nothing kept): IPv4 forwarding works, IPv6 to the firewall and to the DMZ dropped, IPv6 addresses
    removed from the interfaces, DHCPv4 ranges back, no IPv6 ranges, Unbound `do-ip6: no`;
  * option 108 (dual mode, LAN): `busybox udhcpc -O 108` got `opt108=00000708`, a client not asking for it did not;
  * back to IPv4 + IPv6: `pfctl -sr` (same rules, two antispoof lines in another order) and `pfctl -sn` identical to
    the baseline; test policies, the option 108 switch and the test listener removed.
* Finding, not caused by this change (also in dual mode): a NAT64 policy to the SD-WAN zone translated from WAN2's
  address while the IPv4 default route is WAN, and no packet reached the ISP; NAT64 to a directly connected
  interface works. Unbound on the demo had been killed for lack of memory before the tests and was started again.
* Screenshots: `vm/shots/ip-versions-20261201/{dual,ipv6,ipv4}/` (settings, policy editor, interface DHCP sections, virtual IPs).
