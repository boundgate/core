# Upstream files changed by Boundgate

Every upstream file the fork edits, with the reason, so upstream merges can be checked file by file.
Files that only Boundgate adds (our modules, `boundgate/`, the slate theme) are not listed.

## Rebrand (boundgate/docs-internal/boundgate-rebrand-inventory.md)

| File | Change | Inventory |
|---|---|---|
| `README.md` | replaced by the Boundgate README (product, downloads, documentation, licence and credit) | - |
| `Mk/defaults.mk` | `CORE_REPOSITORY`, `CORE_PLATFORM_REPOSITORY` (default `OPNsense`) and `CORE_UPSTREAM_VERSION` (default: the upstream tag) added to the replacements | V9, F6 |
| `src/opnsense/version/core.in` | keys `product_repository`, `product_platform_repository`, `product_upstream_version` (and their `CORE_*` twins) | V9, F6 |
| `LICENSE` | regenerated (`Scripts/license`): adds our copyright holder and the notices of bundled libraries in our files | section 11 |
| `src/etc/config.xml.sample` | factory defaults: hostname `boundgate`, theme `slate`, NTP `0-3.pool.ntp.org`, root password `boundgate`; no stock filter rules, policy engine and Local-In on, LAN / WAN roles, administrative access HTTPS, HTTP, SSH and PING on LAN; sshd on with root and password login (the SSH of that administrative access; see boundgate/docs-internal/defaults-audit.md) | C3, N6, N7 |
| `src/etc/rc.loader.d/20-brand` | loader brand and logo `boundgate` (files `src/root/boot/lua/brand-boundgate.lua`, `logo-boundgate.lua.in` are new) | C4, C5 |
| `src/etc/inc/system.inc` | `system_firmware_configure()`: the boot console reports "Writing firmware settings: done." instead of the repository script names (one of them is the upstream project's) | C1 |
| `src/etc/rc.syshook.d/early/99-selftest` | core package repository compared with `product_repository`; `pkg` package compared with `product_platform_repository` | F8, F20 |
| `src/etc/rc.syshook.d/upgrade/10-sanity.sh` | `pkg` package compared with `product_platform_repository` | F20 |
| `src/opnsense/scripts/firmware/config.sh` (`PRODUCT`), `query.sh`, `check.sh` (`product_repo`) | platform repository name from `product_platform_repository` (base / kernel sets, `pkg` self-upgrade, package listing) | F20 |
| `src/opnsense/scripts/firmware/product.php` | repository list leaves out the upstream names switched off for pkg | F20 |
| `src/opnsense/mvc/app/controllers/OPNsense/Core/Api/FirmwareController.php` | plugin tiers also for the platform repository's product name | F20 |
| `src/man/man8/opnsense-{beep,crypt,importer,installer,log,shell,version}.8` | `.Nd` (and FILES of opnsense-version) name the product; HISTORY keeps the upstream release numbers | C8 |
| `src/etc/inc/plugins.inc.d/webgui.inc` | self-signed certificate subject `CN`, `O` only; empty `server.tag` | N1, N2 |
| `src/etc/ssl/opnsense.cnf` | `nsComment` "Locally Generated ..." | N4 |
| `src/opnsense/service/templates/OPNsense/Captiveportal/lighttpd-zone.conf` | empty `server.tag` | N3 |
| `src/opnsense/service/templates/OPNsense/Auth/motd.in` | product, version, platform series, Boundgate links | C1 |
| `src/opnsense/data/firmware/upgrade.html.in` | product name, issue tracker instead of the forum | F17 |
| `src/opnsense/scripts/firmware/config.sh` | `PRODUCT_REPOSITORY` from the product file; the upstream forum is not part of the CRL refresh | F6 |
| `src/opnsense/scripts/firmware/check.sh` | release-type target from the product id; core reinstall and the core package's own availability check use `PRODUCT_REPOSITORY` (the core package is in the product's repository, not the platform's) | F6 |
| `src/opnsense/scripts/firmware/update.sh` | `-t` type switch only for the upstream core; failure text names the product | F7, I5 |
| `src/opnsense/scripts/firmware/health.sh` | dependencies from the product repository accepted | F6 |
| `src/opnsense/scripts/firmware/feed.sh` | announcements from `<product website>announcements.xml` | F11 |
| `src/opnsense/scripts/firmware/hostnames.sh` | product website instead of the upstream forum | F12 |
| `src/opnsense/scripts/filter/lib/alias/uri.py` | User-Agent `<product>/<version>` | N9 |
| `src/opnsense/scripts/captiveportal/htdocs_default/index.html` | neutral heading, no upstream logo or vendor footer | P1 |
| `src/opnsense/mvc/app/controllers/OPNsense/Auth/Api/UserController.php` | TOTP issuer = product name, no image from upstream docs | N8 |
| `src/www/system_usermanager_passwordmg.php` | TOTP issuer = product name, no image from upstream docs | N8 |
| `src/opnsense/mvc/app/models/OPNsense/Trust/Ca.xml`, `Cert.xml` | no default country, country optional | N5 |
| `src/opnsense/mvc/app/views/layouts/default.volt` | title fallback `product_name`, theme fallback `slate`, `data-product` / `data-upstream` on `<body>` | G1, T2, H1 |
| `src/www/guiconfig.inc` | theme fallback `slate` | T2 |
| `src/opnsense/mvc/app/views/OPNsense/Diagnostics/fw_stats.volt`, `networkinsight.volt`, `traffic.volt`, `Unbound/overview.volt` | theme fallback `slate` | T2 |
| `src/opnsense/mvc/app/views/OPNsense/Core/license.volt` | trademark and independence statement in the derivative branch | G8 |
| `src/opnsense/mvc/app/views/OPNsense/Firewall/firewall_migration.volt` | links to upstream documentation removed (text kept) | G13, D9 |
| `src/www/crash_reporter.php` | replaced: review page for a prefilled Boundgate issue, nothing uploaded (keep ours on merges) | I1, I4 |
| `src/www/system_advanced_admin.php`, `interfaces.php`, `system_authservers.php` | "this firewall" / "Default" instead of the upstream name | G10-G12 |
| `src/opnsense/mvc/app/models/OPNsense/Core/Hasync.xml`, `src/opnsense/mvc/app/controllers/OPNsense/Core/forms/hasyncSettings.xml` | sync compatibility options and help name the platform series, not the upstream product | brand-check |
| `src/opnsense/mvc/app/controllers/OPNsense/Firewall/forms/geoIPSettings.xml` | help: "the documentation" instead of the upstream documentation | brand-check |

Package time (no git change): the upstream themes `opnsense`, `opnsense-dark`, `opnsense-auto` are left out by
`boundgate/package/build.sh` (`boundgate/package/exclude.list`), and `os-theme-*` plugins conflict with the core
package (`CORE_CONFLICTS` in `boundgate/package/product.mk`).

## Product modules

Hooks of the product's modules (policies, administrators, users and authentication, VPN, captive portal,
certificates). Each change is marked in the file with a comment starting `os-policy` (the internal name of the
module set).

| File | Change |
|---|---|
| `+POST_INSTALL`, `+PRE_DEINSTALL` | one call each into `scripts/policy/package_hooks.sh` (migrations, product theme, filter reload, factory defaults; stopping the product's services on removal) |
| `+POST_DEINSTALL` | new: removes the SNMP agent overlay, empties the product's anchors and generated data on removal |
| `plist` | the product's files |
| `src/etc/inc/auth.inc`, `src/etc/inc/config.inc`, `src/www/authgui.inc` | administrator profiles: shell access, read-only areas, accounts deleted or expired after the login |
| `src/opnsense/mvc/app/controllers/OPNsense/Base/{ApiControllerBase,ControllerBase,ControllerRoot}.php`, `src/opnsense/mvc/app/models/OPNsense/Core/ACL.php` | administrator profiles and trusted hosts: last key use, read-only pages, first reachable page |
| `src/opnsense/mvc/app/library/OPNsense/Auth/{LDAP,Radius}.php`, `Auth/Services/{IPsec,System,WebGui}.php` | firewall users and remote administrators as authentication sources |
| `src/opnsense/mvc/app/controllers/OPNsense/Auth/{User,Group,Priv}Controller.php` | stock pages redirect to System > Administrators and User & Authentication |
| `src/opnsense/mvc/app/controllers/OPNsense/Trust/{Ca,Cert,Crl,Settings}Controller.php` | stock pages redirect to System > Certificates |
| `src/opnsense/mvc/app/controllers/OPNsense/CaptivePortal/Api/{Access,Settings}Controller.php`, `src/opnsense/scripts/captiveportal/disconnect.py`, `scripts/captiveportal/lib/arp.py`, `scripts/filter/lib/alias/arpcache.py` | interface portals: firewall users, roaming IPv6 addresses of a session, live ARP / NDP entries |
| `src/etc/inc/plugins.inc.d/ipsec.inc`, `src/opnsense/mvc/app/models/OPNsense/IPsec/Swanctl.php` | tunnels and tunnel interfaces of VPN > IPsec Tunnels |
| `src/etc/inc/plugins.inc.d/openvpn/ovpn-linkup`, `src/opnsense/mvc/app/models/OPNsense/OpenVPN/OpenVPN.php`, `src/opnsense/scripts/openvpn/{ovpn_event.py,ovpn_service_control.php,user_pass_verify.php}` | VPN > OpenVPN: provider clients, single sign-on, user identities, client specific settings |
| `src/opnsense/scripts/wireguard/wg-service-control.php`, `src/opnsense/mvc/app/models/OPNsense/Routing/Gateways.php` | next hops of VPN provider interfaces, gateway names of tunnel interfaces |
| `src/opnsense/mvc/app/models/OPNsense/Base/FieldTypes/NetworkField.php` | address input with dotted netmask and full IPv6 |
| `src/opnsense/scripts/syslog/lockout_handler` | lockout settings and never-lock-out list of System > Settings |
| `src/etc/inc/plugins.inc.d/webgui.inc` (`webgui_configure_do()`) | web GUI TLS 1.3 key exchange: `Groups` with the hybrid post-quantum groups first (X25519MLKEM768), classical only when System > Settings switches it off (`system.webgui.classical_kex`); boundgate/docs-internal/pqc-design.md |
| `src/opnsense/mvc/app/views/layouts/default.volt` | administrator profile of the page (read-only pages hide their write actions) |
| `src/etc/inc/filter.lib.inc` (`filter_core_rules_user()`, `filter_core_get_antilockout()`), `src/etc/inc/filter.inc` (`filter_configure_sync()`), `src/etc/inc/plugins.inc.d/pf.inc` (`pf_firewall()`) | the stock filter rules (legacy and automation rules) and the stock NAT (outbound rules incl. the automatic ones, port forwards, 1:1, NPTv6) are never loaded and there is no anti-lockout rule: firewall and Local-In policies (administrative access of the interfaces), Central SNAT and Virtual IPs decide the traffic |
| `src/www/diag_backup.php`, `src/opnsense/mvc/app/controllers/OPNsense/Core/Api/BackupController.php` | after a whole-file restore / revision revert: Local-In of the restored configuration confirmed, filter reloaded (`scripts/policy/config_restored.sh`) |
| `src/etc/inc/interfaces.inc` (`interface_static_configure()`, `interface_static6_configure()`, `interfaces_pfsync_configure()`) | High Availability (PolicyHa): on a cluster the static interface addresses are shared CARP addresses (`policy_ha_carp_for()`) and pfsync runs on the heartbeat (`policy_ha_pfsync_configure()`); boundgate/docs-internal/ha-design.md |
| `src/opnsense/mvc/app/models/OPNsense/Kea/KeaDhcpv4.php` (`generateConfig()` HA record), `src/opnsense/mvc/app/controllers/OPNsense/Base/ControllerBase.php`, `src/opnsense/mvc/app/views/layouts/default.volt` (`window.OSPolicyCluster`) | High Availability: Kea DHCPv4 lease synchronisation follows the cluster (`PolicyHa\Cluster::keaHaRecord()`); cluster role for the pages (read-only secondary, "Cluster Address" labels) |
| `src/opnsense/scripts/firmware/product.php` (`product_mature`, `product_display_version`), `src/opnsense/scripts/firmware/check.sh` (Mature list refresh), `src/opnsense/mvc/app/controllers/OPNsense/Diagnostics/Api/SystemController.php` (display version) | release channels: the product repository's Mature channel, or the Feature channel in developer mode (`scripts/firmware/developer.sh`, applied by `scripts/firmware/repos/Boundgate.sh`); a Mature release is shown as `<version>M`, another build as `<version> (Feature)` (list published by the package repository, `mature.json`) |

## Factory defaults

Defaults of a new installation. Stored settings of existing installations are not changed: the model defaults
only apply where a setting was never written.

| File | Change |
|---|---|
| `src/opnsense/mvc/app/models/OPNsense/Unbound/Unbound.xml` | `general.stats` default on (DNS query statistics of the DNS filter and Log & Report); `forwarding.enabled` default on, in step with Network > DNS "ISP / system DNS servers" |
| `src/opnsense/service/templates/OPNsense/Filter/filter_geoip.conf` | without a configured GeoIP source: the country database the core package ships (`file:///usr/local/share/boundgate/geoip-country-lite.csv.gz`, DB-IP IP to Country Lite, CC BY 4.0) |
| `src/opnsense/scripts/filter/lib/alias/geoip.py` | `file:///...gz` sources (local database in the gzip `network,country_code` format) |
| `src/opnsense/scripts/firmware/connection.sh` | addresses of the repository host read from the `has address` lines of `host`, so a host name that is an alias (CNAME, e.g. a repository on a CDN) is checked too |
