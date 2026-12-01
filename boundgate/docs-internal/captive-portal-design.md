# Captive portal per interface (Security mode)

Reference firewall: Edit Interface > Network > **Security mode: Captive Portal**. Built on the stock captive portal
engine (zones, lighttpd login page, access API, pf zone tables, accounting); no own web-auth / protocol code.

## Reference (the reference firewall OS 7.6.5, read-only, 2026-12-01)

`config system interface` / `edit port2` / `set security-mode captive-portal` / `get` / `abort` (port2 verified unchanged
with `show`). Attributes appearing with the mode:

| Attribute | Meaning |
|---|---|
| `security-mode` | `none` / `captive-portal` |
| `security-external-web` | external portal URL (GUI "Authentication portal: External") |
| `security-external-logout` | logout URL of the external portal |
| `security-groups` | user groups (GUI "User access: Restricted to Groups"; empty = Allow all) |
| `security-redirect-url` | GUI "Redirect after Captive Portal: Specific URL" (empty = Original Request) |
| `security-exempt-list` | name of a `config user security-exempt-list` entry; the GUI uses `<intf>-exempt-list` |
| `security-mac-auth-bypass`, `security-ip-auth-bypass` | MAC / IP bypass |
| `replacemsg-override-group`, `auth-cert`, `auth-portal-addr` | page overrides, HTTPS certificate, portal address |

`config user security-exempt-list` > `config rule` > `edit <id>`: `srcaddr`, `dstaddr`, `service` (all lists) - the GUI
table "Network Exemptions" (ID, Source address, Destination address, Service; Create new / Edit / Delete).
Timeouts are global (`config user setting`: `auth-timeout 5`, `auth-timeout-type idle-timeout`, lockout threshold 3).
Pages: `config system replacemsg auth` (auth-login-page with `%%AUTH_POST_URL%%`, `%%USERNAMEID%%` ..., disclaimer pages
1-3, login failed, success, portal page). GUI defaults: Authentication portal Local, User access **Allow all**, Redirect
Original Request. Screenshot: `vm/shots/cp-ref3/02-root.png` (slide-out opened, not saved).

## Design

### Model `//OPNsense/PolicyPortal` (module PolicyPortal)

`portals.portal` one per interface: `ifkey`, `enabled` (Security mode), `auth_portal` local | external, `external_url`,
`user_access` all | groups, `groups` (user group names, one per line), `redirect` original | specific, `redirect_url`,
`exemptions` (JSON list of `{source: [], destination: [], services: []}`: address objects / literal addresses / MAC
addresses, service uuids), `timeout_mode` settings | specify, `idle_timeout`, `hard_timeout` (minutes), `concurrent`,
login page `title`, `message` (plain text), `disclaimer` (accept checkbox), managed `zone` / `template` uuids.

API `/api/policy_portal/portal/get/<ifkey>` (settings, user group choices, `unsupported` reason, `caller_on_interface`,
`status`) and `set/<ifkey>` (POST `portal[...]`, validates, saves, applies). ACL: under *Network: Interfaces*.

### Interface editor (Network > Interfaces > Edit, section Network)

After *Device detection*: **Security mode** switch (Captive Portal), *Authentication portal* Local / External (URL),
*User access* Restricted to Groups (user group picker: firewall and remote LDAP / RADIUS groups) / Allow all,
*Redirect after Captive Portal* Original Request / Specific URL; advanced: page title, message, disclaimer, timeout
(Authentication settings / Specify idle + hard), concurrent logins. Own section **Network Exemptions** (list with Create
New / Edit / Delete, slide-out with Source address, Destination address, Service pickers). Only on addressable,
link-layer interfaces that are not WAN; tunnels, WAN and interfaces without a manual IPv4 address show the reason. When
the admin's own address is on the interface a warning says that management stays reachable but the admin's forwarded
traffic needs a sign-in or an exemption (not refused: lab / production choice). Saved after the interface (like the
shaping profiles), before the DHCP scope.

### Mapping to the stock engine (`PolicyPortal\Portals::sync()` / `apply()`)

One stock zone per enabled interface portal, description `Interface portal <name>`, hidden from the stock zone list
(`CaptivePortal\Api\SettingsController::searchZonesAction` filter); stock zones of users stay as they are.

| Zone field | Value |
|---|---|
| interfaces | the interface |
| authservers | `Firewall Users` (PolicyUser authenticator; our user access decides, see below) |
| idletimeout / hardtimeout | Specify, else Authentication Settings (auth_timeout as idle, or hard for type hard) |
| concurrentlogins | concurrent |
| alwaysSendAccountingReqs | 1 (accounting = identity store refresh) |
| allowedAddresses / allowedMACAddresses | exemptions without services with one side only (addresses / networks of host / network objects, literal addresses; MAC objects and literal MACs), external portal host when an address |
| corsPolicy / corsOrigins | listed + origin of the external URL; else same_origin |
| template | own template per zone: our page (`scripts/policy_portal/htdocs`: index.html, portal.css, portal.js in the firewall theme) + `portal.json` (title, message, disclaimer, redirect, external URL), stored as stock template zip |
| disableRules | 0 (stock rules stay as fallback while the policy engine is off) |

`apply()`: sync, then (when something changed) IPFW template + reload (accounting), captive portal template reload and
restart (stop when no zone left), `AutoApply::filter()` (policy + Local-In anchors), `policyportal sync`.
Login ports: 8000 + zone (page), 9000 + zone (HTTP redirect listener); the page is plain HTTP on the interface address.

### Firewall (policy engine)

Our anchors precede the stock rules, so the portal is repeated there (`Portals::rdrRules()` / `filterRules()`):

- rdr-anchor `ospolicy`, before the security profile redirects: `no rdr ... to (self) port { 80 443 }` (GUI never
  captured; the stock RFC 8908 HTTPS redirect to (self) would capture it), `no rdr` for exemptions with services
  covering TCP 80, `rdr ... from ! <__captiveportal_zone_N> to ! <zone table> port 80 -> 127.0.0.1 port 9000+N` (IPv6 to
  the interface's static IPv6 address), `no rdr ... port 443` for unauthenticated sources (a proxy-based policy's
  redirect would otherwise admit HTTPS before the portal block).
- filter, per incoming interface with a portal, after the admission tag and protections, before the admission rules:
  `match in on <if> from ! <zone> to ! <zone> tagged pin_<if> tag pcp_<if>`, one `match ... tagged pcp_<if> tag pin_<if>`
  per exemption spec (source / destination / services resolved like policies), `block in log quick ... tagged pcp_<if>
  label "ospolicy:portal:<if>"`. Only forwarded traffic is tagged `pin_`: traffic to the firewall itself is never
  blocked by the portal. Authenticated clients continue with the policies (the portal only authenticates).
- Local-In implicit system services of the interface: `CAPTIVE-PORTAL` TCP 8000+N, 9000+N to (self) (the HTTP redirect
  lands on 127.0.0.1), `CAPTIVE-PORTAL-DNS` TCP/UDP 53 to the interface; DHCP / DHCPv6 are early system rules already.
  Removed with the portal.

### Authentication (`Auth\PolicyUsers` + `Portals::authenticate()`)

The stock AccessController (behind the zone's lighttpd, header `zoneid`, runs as `wwwonly`) calls the `Firewall Users`
connector; in that context it uses the interface portal:
- Allow all: `PolicyUser\Authenticator::authenticate` (local users, remote users, the LDAP / RADIUS servers of the
  user groups);
- Restricted to Groups: a user record must end up in one of the groups; otherwise each group's servers are asked in
  order (`authenticateInGroup`, same logic as the VPN user group).
Log lines in the existing User event formats: `policyuser: firewall user X authenticated (captive portal LAN, method
server), groups: ...` / `... not authenticated: captive portal LAN, reason`.

### Identity store

- Sign-in: `AccessController::logonAction` (3-line hook) calls `PolicyUsers::sessionStarted()` after `captiveportal
  allow` -> configd `policyportal login` (root) -> `scripts/policy_portal/session.py login`: the session must exist in the
  portal database with server Firewall Users; user and addresses come from there, the groups of the sign-in are kept per
  session (`/var/db/ospolicy_user/portal_sessions.json`). Rows: source `captive` ("Captive portal"), method, server,
  every address of the session (primary + roaming IPv6), MAC, TTL 300 s.
- Refresh / end: the stock background process sends accounting for the session (interim 60 s via
  `Acct-Interim-Interval`); `PolicyUsers::start/update/stopAccounting` run `session.py sync` (once per run): rows of
  active sessions refreshed, rows of ended sessions removed (logout, idle / hard timeout, concurrent login, deauth) and
  `policyuser: firewall user X signed out (captive portal LAN, <reason>) from IP` logged.
- Firewall User Monitor Deauthenticate: `identity.py deauth` -> `session.py disconnect` -> stock `disconnect.py`
  (Admin-Reset): the portal session ends, the client is captured again.
- User / group policies match the rows like any other source (`<osp_pu_*>` tables).

## Build (files)

New: `mvc/app/models/OPNsense/PolicyPortal/*`, `mvc/app/library/OPNsense/PolicyPortal/Portals.php`,
`mvc/app/controllers/OPNsense/PolicyPortal/Api/PortalController.php`, `scripts/policy_portal/{session.py,apply.php,htdocs/*}`,
`service/conf/actions.d/actions_policyportal.conf`, `www/js/policynet/portal_exemptions.js`.
Changed (small hooks): `Auth/PolicyUsers.php`, `CaptivePortal/Api/AccessController.php` (session hook),
`CaptivePortal/Api/SettingsController.php` (hide managed zones), `scripts/policy_user/identity.py` (deauth ends portal
sessions), `Policy/PolicyCompiler.php`, `Policy/LocalInCompiler.php`, `PolicyNet/ACL/ACL.xml`, `www/js/policynet/interfaces.js`,
`views/OPNsense/PolicyNet/interface_edit.volt`.

## Lab test (2026-12-01, LAN = vtnet0, policy engine + Local-In "system" mode)

User decision: the portal may run on the management LAN (lab, and possibly production). Exemptions (entry 1, source):
`win_test_DC` (192.0.2.178 + ::178), `dev_linux_test` (MAC object), 192.0.2.254 (reference firewall), 192.0.2.131 +
MAC 02:00:00:00:00:10 (the other Windows VM, untouched); entry 2 destination 1.1.1.1; entry 3 destination 9.9.9.9
service PING. Zone 0: listeners 8000 / 9000, zone table holds the exempted addresses incl. the MACs' IPv4 / IPv6.
Test client: network namespace `cptest` on the Linux test host (macvlan on eth0, 192.0.2.250, IPv6 off, not exempt), local test
user `test-user` (password in `vm/cp-test.env`, 600), AD users fwuser1 / fwuser2 / fwadmin1.

| Test | Result |
|---|---|
| dry compile (in-memory config, `pfctl -n` of the policy and Local-In anchors) | ok |
| exempted hosts after enabling: the Linux test host v4 + v6 HTTP, reference firewall ping | ok (the Windows test host: internet denied by the existing user policy "No internet for admins", unchanged) |
| unauthenticated `http://example.com/some/path` | 302 -> `http://192.0.2.1:8000/index.html?redirurl=example.com/some/path` |
| unauthenticated HTTPS / TCP 53 to the internet, ping 8.8.8.8 | blocked (`ospolicy:portal:lan`) |
| DNS via the firewall, GUI `https://192.0.2.1:8443` from the unauthenticated client | ok (never captured) |
| exemption address 1.1.1.1 (HTTPS), exemption 9.9.9.9 + PING | ok without login |
| login page `index.html`, `portal.json` (title, message, disclaimer, redirect) | served |
| Allow all: local user test-user | AUTHORIZED; identity row captive / local; HTTP 200, HTTPS through the deep inspection proxy |
| logoff | session ends, row removed, captured again; log `signed out (captive portal LAN, User-Request)` |
| Restricted to Groups (Lab-AD-Staff, Lab-AD-Admins): test-user / fwuser2 / fwuser1 | refused / refused / AUTHORIZED (radius NPS, groups Lab-AD-Staff, Lab-Multi-Staff) |
| user policy: fwadmin1 (Lab-AD-Admins) | .250 in `<osp_pu_7a42...>`, the existing deny policy blocks its HTTP |
| Firewall User Monitor Deauthenticate (API `monitor/deauth`) | portal session Admin-Reset, address out of the zone table, captured again |
| hard timeout 1 min | session ended after ~60 s, row removed, `signed out (... Session-Timeout)` |
| identity refresh past the 300 s TTL (interim accounting 60 s) | row of 04:12:27 (expiry 04:17:29) extended to 04:23:36 at 04:18:53 |
| off switch `/usr/local/opnsense/scripts/policy_portal/apply.php disable lan` | zone and all portal rules gone in one step |
| editor (Firefox shot `vm/shots/cp-ours1`) | Network section + Network Exemptions list as on the reference (`vm/shots/cp-ref3/02-root.png`) |

Not tested: external portal (no external web server in the lab), IPv6 clients (test namespace IPv4 only), concurrent
login off, specific URL redirect in a real browser (JS only; portal.json verified).
Unrelated finding: Edge / Chromium screenshots of the GUI from the Windows test host hang after the TLS handshake (also with the
portal switched off, so not caused by it; probably certificate revocation fetches dropped by "No internet for admins");
Firefox shots work.

### Switching it off

GUI: Network > Interfaces > LAN > Security mode off > Save. Console / SSH:
`/usr/local/opnsense/scripts/policy_portal/apply.php disable lan` (saves, removes the zone, reloads the filter).

## Round 2 (2026-12-01, after the first user test from WIN-1R8)

Findings: WIN-1R8 browsed uncaptured over IPv6 only while it was still exempted (IP + MAC exemption, removed by the
coordinator at 10:03:36); after that it was captured and the user signed in at 10:04:20 (`administrator`, NPS, group
Lab-AD-Admins = one of the portal's groups: the restriction held, now logged as "user access granted by group ...").
The "Continue" loop: a new address of the device (IPv6) was only authorised by the stock background process seconds
after the sign-in (host discovery), so the next request was captured again; logoff left the roaming IPv6 address in
the zone table and every address in the ipfw accounting table (stock disconnect.py removes the primary IPv4 only).
The squid "Connection ... failed (60)" for plain-HTTP neverssl is the separate proxy stall (other agent).

Changes:
- device = MAC: at sign-in `session.py login` authorises every current address of the device's MAC (host discovery +
  live ARP / NDP, stock `lib/arp.py` now merges `arp -an` / `ndp -an`) in the zone table, roaming list and accounting
  at once; MAC exemptions get the same address source. Stock `disconnect.py` removes all session addresses (pf + ipfw);
  `session.py sync` removes stale accounting entries.
- IPv6: unauthenticated IPv6 HTTP is redirected to the login page (`rdr inet6 ... -> <interface IPv6> port 9000`),
  the rest blocked like IPv4 (the tag rules are family independent) - verified with a dual-stack client.
- order with the web proxy: portal rules first in the rdr-anchor; Network Exemptions that are not in the zone table
  (with services, or source + destination) get the security profile redirects repeated for them, limited to the
  exemption (`Portals::exemptionRedirects()`, PolicyCompiler passes its redirect rules): exempted web traffic of
  unauthenticated clients is proxied like any client's. PolicyCompiler change: `redirectRules()` is computed before the
  portal rules and handed to `Portals::rdrRules()` (2 lines moved, no other change).
- reject: unauthenticated forwarded traffic gets `block return` (TCP RST / ICMP unreachable): HTTPS fails in ~1 ms.
- HTTPS login page (new fields https, certificate, hostname; default HTTPS with the GUI certificate): zone certificate
  + servername; HTTP redirects to `https://<host>:8000+N/index.html`. Lab: GUI certificate = ACME staging for
  191-44-92-200.sslip.io, so browsers warn on the login page (needs a certificate for a LAN name + host override).
- RFC 8908 API: the stock `/api/captiveportal/access/api` (captive true / false, user-portal-url) on the HTTPS listener;
  RFC 8910: `/usr/local/etc/dnsmasq.conf.d/ospolicy_portal.conf` with DHCP option 114 and DHCPv6 option 103 per portal
  interface (dnsmasq tag = device), only with HTTPS; dnsmasq restarted when the file changes. Kea / ISC: not done.
  Router advertisement option 37 (RFC 8910): not done (radvd has no option for it).
- OS captive portal detection: msftconnecttest.com/connecttest.txt, captive.apple.com, connectivitycheck.gstatic.com
  /generate_204, detectportal.firefox.com get the 302 to the login page before the sign-in and their normal answer after.
- portal setting changes that only the policy anchor uses (exemptions with services) now reload the filter.

| Test (dual-stack namespace client on the Linux test host, 192.0.2.250 / ::250) | Result |
|---|---|
| unauthenticated HTTP v4 / v6 | 302 to `https://192.0.2.1:8000/index.html?redirurl=...` |
| unauthenticated HTTPS v4 / v6 | rejected (RST, ~1 ms) |
| ping v4 / v6 | blocked |
| detection URLs (4) before sign-in | 302 to the login page |
| RFC 8908 API v4 / v6 before sign-in | `{"captive":true,"user-portal-url":"https://.../index.html"}` |
| GUI 8443, DNS | reachable before sign-in |
| sign-in over HTTPS (fwuser1) | both addresses in the zone table immediately; HTTP v6 200 right away |
| detection URLs after sign-in | 200 / 200 / 204 / 200 |
| API after sign-in | `captive:false` |
| log | `... authenticated (captive portal LAN, radius NPS), groups: ...; user access granted by group Lab-AD-Staff` |

## Round 3: HTTPS before the sign-in (2026-12-01)

Reference (read-only): `config user setting` has `auth-type http https ftp telnet` (HTTPS sessions are intercepted for
authentication), `auth-cert the reference vendor_Factory` (the certificate the intercepted HTTPS sessions see, i.e. a certificate
warning), `auth-secure-http disable`, `auth-http-basic disable`; `config firewall auth-portal`: `portal-addr ''`,
`portal-addr6 ''` (no separate portal host). So the reference answers HTTPS before authentication with its own
certificate and a redirect to the login page (port 1003), it does not reset it.

Change: unauthenticated HTTPS (TCP 443, IPv4 + IPv6, not to the firewall itself) is redirected to the zone's HTTPS
login listener (8000 + zone); it presents the login page certificate (name mismatch warning in the browser) and answers
302 to `https://<host>:8000+N/index.html?redirurl=<host/path>`. Without an HTTPS login page HTTPS stays rejected.
Other traffic (non-web) is still rejected (RST / unreachable). HSTS-preloaded sites can not be clicked through: there
the operating system's detection (HTTP probes, 302 to the login page) has to bring up the page.

Test (temporary namespace client): `https://www.google.com` v4 + v6 -> 302 to the login page; NCSI
`http://www.msftconnecttest.com/connecttest.txt` and `/redirect` -> 302; `dns.msftncsi.com` -> 131.107.255.255 (DNS
of the firewall works before the sign-in); TCP 25 -> rejected.
WIN-1R8 capture (12:18-12:19): NCSI probed `ipv6.msftconnecttest.com/connecttest.txt` over IPv6, got the 302
(`Location: https://192.0.2.1:8000/index.html?redirurl=ipv6.msftconnecttest.com/connecttest.txt`), the browser then
opened the HTTPS login listener. Its certificate check also fetches `stg-x1.i.lencr.org` (issuer of the ACME staging
GUI certificate) over HTTP, which is itself redirected before the sign-in: with a staging / private certificate the
browser shows the warning (and may wait on that fetch). Production: a publicly trusted certificate for a LAN host name.

## Gaps / what the stock engine can not express

- External portal: the stock engine has no "magic" token: the external page receives `login` / `logout` / `redirurl`
  URLs and posts `user` / `password` cross-origin to the zone API (CORS listed for its origin). The external host must
  be added as Network Exemption (automatic only when the URL host is an address).
- HTTPS login page: the certificate must cover the host name used in the links (interface address by default);
  the IPv6 redirect also points at the IPv4 URL (stock zone has one redirect host), so IPv6-only clients need a host
  name with an AAAA record.
- No reference replacement-message editor: title, message and disclaimer of the built-in page only.
- MAC / IP auth bypass of the reference = exemptions with MAC or address sources (stock allowed MAC / addresses).
- Exemptions with services under proxy-based policies: handled by repeating the redirects limited to the exemption
  (round 2); a redirect whose source / destination can not be intersected (neither side "any" nor equal) is left out,
  that exempted flow then falls to the filter (fail closed).
- IPv6 HTTP redirect only when the interface has a static IPv6 address.
- With the policy engine off the stock zone rules apply as stock (including the RFC 8908 HTTPS redirect).
- Sign-out is logged as `policyuser: firewall user X signed out (captive portal LAN, <reason>) from <ip>` (program
  policy_portal, system log); the Events classifier (being reworked in parallel) has no pattern for it yet. Sign-in /
  failure lines use the existing `policyuser: firewall user ...` patterns.
- "Restricted to Groups" failure reason says "no server accepted" for a user a server accepted but who is in none of the
  groups when the group servers are tried one by one (cosmetic, log only).
- A save of the portal writes the configuration twice (model, then the stock zone).
