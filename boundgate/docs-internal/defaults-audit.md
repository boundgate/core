# Factory defaults audit (upstream defaults that affect Boundgate)

Audit of 2026-12-05 against the factory configuration (`src/etc/config.xml.sample`), the stock model defaults
(`*.xml`) and the product's first-boot step (`scripts/policy/factory_defaults.php`, `firstboot.sh`).

Rules for changes: fresh installations only (factory configuration, model defaults, first-boot step); an existing
installation is changed only by a migration that fills a value that was never set, never over an administrator's
choice. Every change has a fresh-install assertion in `boundgate/ci/tests/integration.py` (`check_defaults`).

Earlier product defaults (not repeated below): policy engine and Local-In on, no stock filter / NAT rules or
anti-lockout, LAN / WAN roles, administrative access HTTPS, HTTP, SSH, PING on LAN, NTP `pool.ntp.org`,
Unbound statistics and ISP forwarding on, inspection CA, GeoIP data, AntiVirus, session logging, web filter,
VPN map location (see `boundgate/STOCK_CHANGES.md` and `check_defaults`).

## System settings

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| Hardware CRC / TSO / LRO (`OPNsense/Interfaces/settings`) | offloading disabled (all three `1`) | pf, divert-based inspection and traffic shaping need the packets as seen on the wire | keep |
| VLAN hardware filter | leave driver default (`2`) | no product requirement | keep |
| Firewall optimisation | `normal` | nothing in the product depends on other timeouts | keep |
| State table size | empty (10 % of RAM, adaptive timeouts) | scales with the appliance | keep |
| IPv6 | allowed (`ipv6allow`), WAN DHCPv6, LAN identity association | dual stack; IP versions are switched in System > Settings | keep |
| Power (`powerd`) | `hadp` | no requirement | keep |
| Swap | decided by the installer | no requirement | keep |
| Kernel tunables | upstream set | IPS / proxy add their own runtime settings | keep |
| NAT reflection, bogons monthly, shared forwarding, sticky connections | as set | Central SNAT decides translation; no conflict | keep |

## SSH daemon

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| `system/ssh/enabled` | off | the factory LAN administrative access includes SSH, and the product's pages have no separate sshd switch: off meant the ticked SSH access did nothing | **change**: on (`enabled`) |
| Root login (`permitrootlogin`) | off | `root` is the only factory administrator; with root login off, SSH is unusable until another administrator exists | **change**: on |
| Password login (`passwordauth`) | off (keys only) | administrators sign in with the same password as the web GUI, like the reference firewall; keys can be added per administrator; login lockout covers SSH | **change**: on |
| Login group | `admins` | administrators only | keep |
| Listen interfaces | all | Local-In decides who reaches port 22 (LAN only by default); ManagementListen narrows the listen interfaces to the administrative access on the first Local-In apply | keep |

Checked by `check_defaults`: the installed `config.xml.sample` has SSH enabled with root and password login, and
sshd listens.

## Web GUI

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| Protocol / port | HTTPS, 443 | administrative access ADMIN-HTTPS follows the port | keep |
| HTTP to HTTPS redirect | on | follows the HTTP administrative access (ManagementListen) | keep |
| Session timeout | 240 minutes | idle timeout is a product setting (System > Settings) | keep |
| Listen interfaces | all | Local-In administrative access decides reachability | keep |
| DNS rebind and HTTP referer checks | on | protection against rebinding of the GUI | keep |
| Certificate | self-signed, generated at first boot | product subject without vendor names (already changed) | keep |

## DNS (Unbound)

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| Unbound | on, port 53, all interfaces | DNS service of the firewall; Local-In limits access | keep |
| Forwarding | on (product default) | Network > DNS starts at "ISP / system DNS servers" | keep (product change) |
| DNSSEC validation | off | forwarding to ISP resolvers, some of which strip signatures: validation on would break resolution on such lines; administrators can turn it on | keep |
| Prefetch, cache sizes | off / Unbound defaults | no requirement | keep |
| Statistics | on (product default) | DNS filter and Log & Report | keep (product change) |
| System resolver | `127.0.0.1` first while Unbound runs, then the WAN DNS servers | firewall's own lookups go through the DNS filter | keep (checked) |
| Stock blocklists (`unbound dnsbl`) | none configured | DNS filter is the product's | keep |

## DHCP and router advertisements

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| dnsmasq DHCP on LAN (`192.0.2.100-199`, `::1000-::2000`, RA) | on | the product's DHCP is built on dnsmasq: at the first boot the PolicyNet migration takes the factory ranges over as the LAN scope (marked as ours), so one service serves LAN | keep (checked: one LAN scope, no other DHCP / RA service) |
| DHCPv6 / RA mode | managed + SLAAC (`ra_mode slaac`) | managed pools and SLAAC both supported | keep |
| Kea DHCPv4 / DHCPv6 | off | would serve beside dnsmasq | keep (checked) |
| radvd | no entries | router advertisements come from dnsmasq | keep |

## IPS / Suricata

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| Stock IDS (`OPNsense/IDS`) | off | one Suricata, run by the product's IPS profiles (`policy_ips`) | keep (checked) |
| Pattern matcher, detect profile | stock IDS: auto | `policy_ips` writes `mpm-algo auto`, detect profile `low` (PolicyIps default) | keep |
| Rule update schedule | stock: none | `policy_ips update` daily at 03:17 while IPS is used | keep |
| Home networks | stock: RFC 1918 | `policy_ips` derives them from the interfaces, RFC 1918 + ULA as fallback | keep |

## Gateways

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| Gateway monitoring (dpinger) | on per gateway | status of gateways; SD-WAN uses its own performance SLA probes | keep |
| Default gateway switching (`gw_switch_default`) | off | SD-WAN moves the default route of zones itself; switching would fight it | keep (checked) |

## Logging

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| Local logging, retention | on, 31 days, daily rotation | session logs have their own retention (Log & Report) | keep |
| Rotation size | none | no requirement | keep |
| Remote syslog | none | configured by the administrator | keep |

## Time

| Setting | Upstream default | Product needs | Decision |
|---|---|---|---|
| NTP servers | vendor pool | `0-3.pool.ntp.org` | keep (product change) |
| Time zone | `Etc/UTC` | set in the setup wizard | keep |

## Scheduled jobs and update checks

| Job | Upstream default | Decision |
|---|---|---|
| Syslog archive (hourly), filter schedules, bogons (monthly) | on | keep |
| Firmware changelog fetch (daily 22:00) | on, from the configured package mirror | keep (no data sent) |
| NTP restart, IPsec host pings | only when configured | keep |
| Product jobs (lockout sweep, ISDB, IPS, proxy categories, AntiVirus signatures, updates) | product | keep |

## Upstream services the product replaces

| Service | Upstream default | Decision |
|---|---|---|
| Stock captive portal zones | none | keep (interface portals are the product's) |
| Stock IPsec / OpenVPN / WireGuard | off / no instances | keep (VPN pages are the product's) |
| Monit | off | keep (checked) |
| Netflow | off | keep |
| Host discovery (hostwatch) | on | keep: the product's device detection reads it (off on WAN interfaces) |
| System health (RRD) | on | keep: graphs |

## Notification and telemetry

None is sent by default: no usage statistics; the crash reporter only prefills an issue for review (nothing
uploaded); firmware checks and the changelog contact the package repositories; announcements come from the
product website; CRL downloads are off.

## Changes

| Change | Where | Existing installations | Assertion |
|---|---|---|---|
| sshd on, root and password login | `src/etc/config.xml.sample` | unchanged (SSH stays as the administrator set it) | `factory SSH`, `sshd running` |
| (guard) one DHCP service on LAN, stock services off | - | - | `LAN DHCP scope`, `DHCP conflicts`, `stock services off` |
