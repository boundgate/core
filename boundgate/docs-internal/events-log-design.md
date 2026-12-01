# Log & Report > Events: event types

Status: implemented 2026-12-01 (collector `scripts/policylog`, page `/ui/policy_report/events`).

## Goal

The Events page shows the firewall's own events the way the reference firewall's Log & Report > Events does.
The admin picks an event type and gets the columns that fit it. Routine chatter stays out: the web interface's
configd polling, SSH protocol messages and internal configuration saves.

Reference (the reference firewall OS 7.6.5, read only): Log & Report > System Events > Logs has a type selector with
General System Events, Router Events, VPN Events, SD-WAN Events, User Events, Endpoint Events, HA Events,
Security Rating Events, WiFi Events, SDN Connector Events, CIFS Events and Web Service Events
(`get log eventfilter`: system, vpn, user, router, wireless-activity, wan-opt, endpoint, ha, security-rating,
extender, connector, sdwan, cifs, switch-controller, web-svc, webproxy). Its columns per type:
- System: Date/Time, Level (7-step bar), User, Message, Log Description.
- VPN: Date/Time, Level, Action, Status, Message, VPN Tunnel.
- Each record also has a subtype, logdesc, action, status, user, ui/method, srcip and msg.

## Types we build (lib/events.py)

| Type | Category (finer group, kept for older links) | Sources |
|---|---|---|
| system | config, login, access, configd, system, firmware, update, service, resource, rollback, loadbalance | audit log: configuration changes (`user U@IP changed configuration ... in <page>`, plus "X created/changed/deleted by U" lines of the fork's modules), GUI login/logout/failure/session expiry, CLI console sessions, API key use, access denied (uri not accessible, read-only refusals), unknown or refused configd actions. sshd: login/logout/failure/timeout. Console `login`. kernel `---<<BOOT>>---`, `shutdown` (reboot/halt), `pkg` (installed/upgraded), `policy_updates` (update ok/failed, firmware check), crashes (`exited on signal`), out of swap, file system full, `WARNING: failed to start`, IPS instance up/down/fail-closed/not ready, squid exits, monit, `[FATAL]` and the last line of service tracebacks, Local-In rollback (armed/confirmed/restored), policy engine auto-revert, administrative access (listen interfaces) changes, load balancer real server up/down |
| router | link, gateway, route, wan, neighbor, dhcp | kernel link state UP/DOWN, dpinger alarm/clear (`/var/log/gateways`), gateway down state kill, default route set, unresolved route gateways, skipped policy routes, interface address renewals (rc.newwanip), DHCP client failures, ARP resolution failures, DHCP leases (dnsmasq DHCPACK/RELEASE/NAK/DECLINE/REPLY, Kea LEASE_ALLOC) |
| vpn | vpn | IPsec (charon): IKE_SA up/down, peer not responding, authentication / proposal / traffic selector failures, no matching tunnel; dial-up users signed in / disconnected / refused (policy_vpn); tunnels brought up/down by an administrator (audit). OpenVPN: client connected/disconnected/auth failed per instance (instance description from the config as VPN tunnel), client tunnels up/restarting, instance start/stop, single sign-on plugin errors. WireGuard: instance start/stop, peer handshake stale/resumed |
| sdwan | sdwan | policy_sdwan: health check member alive/dead, SLA met/missed, member alive/dead, rule member changes, default route changes, sessions of a dead member ended, default route not set |
| user | auth, logon, login | firewall user authentication success/failure (policyuser, OpenVPN user auth), authentication server errors (LDAP bind, RADIUS), credential tests, "all firewall users signed out", logged-on user detection / single sign-on logons, logoffs and removed mappings, domain controller connected/unreachable, WireGuard user mappings, lockouts (sshlockout: locked out, skipped by the never-lock-out list, unlocked) |
| ha | carp, pfsync | kernel CARP state changes (`carp: VHID@if: A -> B`), pfsync bulk update failures |
| debug | debug | the lines left out on purpose (see Noise); stored only with Settings > Record debug events |

Not built (no counterpart in this product): Endpoint, Security Rating, WiFi, SDN Connector, CIFS, Web Service.
Security engine events stay on Log & Report > Security.

Every record carries `type, category, subtype, severity (level), action, status, object, logdesc, user, src_ip,
interface, message, raw`, plus `repeat` / `last_time` for collapsed repetitions. `object` is the VPN tunnel,
health check or rule, authentication server or peer, service, page or script, depending on the type.
Levels: debug, info, notice, warning, error, critical, alert, emergency (state changes to up/alive/connected are
notices, to down/dead/unreachable warnings).

## Log files read (lib/sources.py EVENT_LOGS)

`/var/log/audit`, `system`, `openvpn`, `ipsec`, `dnsmasq`, `kea`, `haproxy`, and new: `wireguard`, `gateways`
(dpinger, only present when gateway monitoring runs). All stock OPNsense syslog-ng targets; no own protocol code.
Lines of quiet programs (charon, openvpn, dnsmasq, kea, haproxy, kernel, wireguard, dpinger, squid) that match no
pattern are dropped; an audit log line that matches nothing is still kept as system / audit (so new
administrator actions are not lost).

## Noise handling

- configd `action allowed <action> for user <u>` (GUI polling, about 180,000 lines a day on the lab): debug, not
  stored by default. Unknown / refused configd actions (`action X not found`) are system warnings.
- sshd protocol chatter (post-quantum warning, Received disconnect, Connection closed, preauth, Server
  listening, `Failed none`): debug. Accepted / Failed / Disconnected / Timeout stay as login events.
- `user X authenticated successfully for WebGui` and `could not authenticate for sshd` (duplicates of the
  login lines), `no active session, user not found`, CLI console `connected`: debug.
- configuration saves by internal scripts (rc.filter_configure, rc.routing_configure, rc.newwanip, migrations):
  debug; other script saves (rollback, apply scripts) stay as "Configuration changed by the system".
- update `skipped` / `updating`, `LDAP containers search`, traceback lines except the last: debug.
- Debug events are only listed when a filter names the type (`type:debug`): the query adds
  `type != 'debug'` otherwise (lib/query.py `hidden`), so they are never counted on dashboards (the SD-WAN widget
  counts category `sdwan` only, debug records have category `debug`).
- Repetitions: a message equal to an earlier one of the same type, subtype and program (ports, pids, embedded
  time stamps and config backup names ignored) within 10 minutes of its last repetition, and within an hour of
  the first, increments `repeat` / `last_time` of that record instead of adding a row (shown as an `n×` badge
  before the message, last time on hover). syslog-ng's own "Last message 'x' repeated N times" adds N to the
  program's previous record when that record was kept, otherwise it is dropped.

Records of older versions (no type) are classified again from their raw line after the upgrade, 2000 per
collector loop; old audit noise rows are deleted then (lab: 58,000 rows a day of configd polling).

## Page (report.volt, report_view.js)

- Type selector next to the time range ("All Events", "System Events", ..., "Debug Events"), with icons. It sets
  a `type:<x>` filter chip, so saved filters, links, the CSV export and live mode keep the type; editing the chip
  updates the selector.
- Default columns per type (column choice saved per type, `policy_report.columns.v5.events.<type>`):
  - All: Time, Level, Event type, User, Message, Log Description
  - System: Time, Level, User, Source, Message, Log Description
  - Router: Time, Level, Status, Interface, Message, Log Description
  - VPN: Time, Level, Action, Status, User, Source (remote address), VPN Tunnel, Message
  - SD-WAN: Time, Level, Status, Interface, Health Check / Rule, Message
  - User: Time, Level, Action, Status, User, Source, Server / Peer, Message
  - HA: Time, Level, Status, Interface, Message
  - Debug: Time, Level, Message
  Subtype and category are available in the column picker. Level is a seven-step bar like the reference.
- New search fields: `type`, `action`, `status`, `object`, `logdesc`, `repeat`; aliases `level` (severity) and
  `eventtype`. The details panel shows type, log description, object, repetitions and the raw line.

## Settings

Log & Report > Settings > Record debug events (advanced, default off, `events_debug`).

## Tests (lab, 2026-12-01)

- Classifier run over the lab's full log history (audit, system, openvpn, wireguard, dnsmasq, haproxy, ipsec):
  every family above produced typed events (system 22k logins incl. automation SSH, 1.6k config changes,
  405 unknown configd actions, IPS/rollback/updates; router link, routes, WAN renewals, DHCP; SD-WAN 900+;
  VPN IPsec / dial-up / OpenVPN / WireGuard; user auth, logons, lockouts, credential tests).
- Deployed, collector restarted: 55,397 old records typed or removed within a minute, no collector errors.
- Real events: GUI login and logout of gui-test (Firefox), saved filter add/delete (two configuration
  changes with page and user), automation SSH logins collapsed (`30×`), configd `policy_vpn.dialup.sync not
  found` warning collapsed (`6×`). VPN, user, SD-WAN, router history visible per type.
- Screenshots: `vm/shots/ev2`, `vm/shots/ev3`, `vm/shots/ev4` (ours), `vm/shots/ref-events*` (reference).

## Gaps / follow-ups

- No IPsec phase 2 (CHILD_SA) events and no per-tunnel byte counters on down events.
- OpenVPN client/server events name the instance; IPsec ones the connection name (no description lookup).
- No certificate expiry warnings (nothing in the logs reports them; would need a scheduled check).
- No "VPN login limit" events (no such limit exists in the dial-up / OpenVPN modules).
- Captive portal: not used by the product, no patterns.
- Gateway (dpinger) patterns are written against the documented dpinger format; the lab uses SD-WAN health
  checks instead, so they are untested on real lines.
- HA: CARP patterns untested (no CARP on the lab).
- Sorting by level sorts by name, not rank.
- Collapsed records keep their first time; live mode shows a growing `n×` badge rather than new rows.
- The lab logs `action policy_vpn.dialup.sync not found for user root` every minute: a missing configd action
  in the IPsec dial-up module (bug to fix there).
