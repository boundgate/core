# User & Authentication (phase 1)

Implementation of option A of [users-auth-research.md](users-auth-research.md): firewall users and user groups are
separate from administrators (own store, never a GUI / SSH / console login); LDAP and RADIUS servers are the stock
authentication servers, defined once and shared. Companion of [administrators.md](administrators.md).

## Model `//OPNsense/PolicyUser` (module PolicyUser)

- `users.user`: name, type (`local` | `ldap` | `radius`), server + remote_name (remote users), password
  (`password_hash` Argon2id, like the stock user store; never sent to the GUI), otp_seed (TOTP, code in front of
  the password like stock Local + TOTP), enabled, expires (last day), email, comments; guest accounts: guest_group,
  expires_at, created, sponsor, company.
- `groups.group`: name (referenced by name, e.g. web filter Authenticate / override), type (`firewall` | `guest`),
  members (user uuids), remote (one row per entry: `<server>` = every user of the server, `<server>|<group>` = LDAP
  memberOf DN or its CN / RADIUS Class), comments, guest settings (user id auto / e-mail / specify, password auto /
  specify, lifetime minutes, name prefix, sponsor, max accounts).
- `settings`: auth_timeout, timeout_type, prompt (Off / When needed / Always, default Off), certificate, lockout
  threshold / duration (stored; used by the login prompt later, the web filter sign-in keeps its own limit).
- Migration M1_0_0: user `guest` (random password nobody knows) and group `Guest-group` (member guest), both
  deletable when unreferenced; authentication server **Firewall Users** (type `policyuser`) for stock services;
  web filter groups (stock group names in `auth_category_groups` / `auth_groups` / `override_groups`) become user
  groups of the same name, non-administrator members copied with their hashes; report in
  `/var/db/ospolicy_user/migration.log` and syslog. Lab: `admins` -> empty user group `admins` (members root and
  gui-test are administrators, not copied).

## Authentication of firewall users (`library/OPNsense/PolicyUser/Authenticator.php`)

1. User record: local (enabled, not expired, TOTP, hash) or remote (its server, remote name).
2. No record: the servers named in firewall groups' remote entries, in group order; the first server that accepts
   the password wins, its answer alone gives the groups. Checks skip the stock 2 s failure padding per server
   (`Connectors\*::check`); a failed login is padded once to 2 s and logged with every server's reason (see
   [lab-multi-directory.md](lab-multi-directory.md)).
3. Groups: groups listing the user, guest group of a guest account, groups whose remote entry matches the server
   (and the returned memberOf / Class).

Never consults the stock user store or the GUI server list. Remote checks use `Connectors\Ldap` / `Connectors\Radius`
(stock connectors with group synchronisation replaced by collecting memberOf / Class: no stock users created).
Consumers: web filter portal (`scripts/policy_proxy/authcheck.php`), the `Firewall Users` authentication server
(`Auth/PolicyUsers.php`: OpenVPN, captive portal, IPsec can select it). Interactive logins (WebGui / System services)
require a stock user record (`PolicyAdmin\Access::loginAllowed`), so a firewall user can not log in to the GUI / SSH
even when "Firewall Users" is selected for the administrator login.

## Identity store (`scripts/policy_user/identity.py`)

sqlite `/var/db/ospolicy_user/identity.db`, table identities {user, groups, ip, mac, source, method, server, since,
last_seen, expires}, one row per (ip, user, source). Producers: web filter sign-in (`web-auth`) and override
(`web-override`) via portal.py. Later producers call `identity.py login --source ...` (logged-on user detection,
RADIUS accounting, VPN, captive login). configd: `policyuser identity list|deauth|deauthall`. Deauthenticate also
ends the web filter grants of that user on that address. Not built yet: pf tables per group (`<osp_grp_*>`) filled
from current rows for the policy User/group field, idle-timeout refresh (`last_seen`).

## Logged-on user detection (`scripts/policy_user/logon_ad.py`, 2026-11-30)

Windows Active Directory LDAP servers (User & Authentication > LDAP Servers, preset *Windows Active Directory*) have
a section **Logged-on user detection** (toggle *Detect logged-on users*). Not called "SSO" anywhere user-visible (that
word means SAML/OIDC sign-in); until 2026-11-30 it was a separate page "Single Sign-On" (migrated, see below).
Agentless: the firewall polls the domain controllers' Security log over WinRM (pywinrm, NTLM over HTTPS 5986 with
channel binding; plain HTTP was dropped with the move) with a least-privilege account (Event Log Readers + Remote
Management Users; WinRM RootSDDL needs Remote Management Users GXGR on a default DC). Guide for the Windows side and
the GUI: [logged-on-user-detection.md](logged-on-user-detection.md). Packages: py313-pywinrm / requests_ntlm /
pyspnego / xmltodict, not in the OPNsense 26.7 package set, built by `boundgate/ports/winrm` (pinned wheels, FreeBSD
port layout and names) and `PLUGIN_DEPENDS` (our repository until upstream:
[upstream-request-winrm.md](upstream-request-winrm.md)). Phase 0 finding: the FreeBSD repository has the ports only
for py312 (default flavour), OPNsense runs 3.13.

- Model `//OPNsense/PolicyUserLogon` (`models/OPNsense/PolicyUserLogon`): sources.source per LDAP server (`server` =
  authserver refid, enabled, dcs one host per line - empty: the LDAP host -, credentials bind|separate, username,
  password, verify, caref - empty: the LDAP connection's CA -, poll_interval 10 s, idle_timeout 480 min, logon_history
  8 h - reference fsso-polling: polling-frequency 10, logon-history 8; collector agent dead entry timeout 480 min -,
  ignore_users regexes, ignore_addresses, multiuser_hosts networks / address objects, all one per line). Saved with
  the LDAP server (`Api/ServersController`: record keys `logon_<field>`, `logon_status/<id>` GET, `test_logon[/<id>]`
  POST = write, tests the unsaved editor values via `logon_test.json`); deleting the LDAP server deletes its source;
  a Generic LDAP server never has detection on. List column *User detection* (Off / On n/n domain controllers read).
- "Use the bind account": the bind DN is turned into the WinRM account by an LDAP lookup (userPrincipalName, else
  sAMAccountName@domain of the DN). Recommended in the help: a separate account.
- Several sources: every DC host is read once (sources sorted by name, the first one owns it; the others show it as
  "Read by <server>"). State (record position) per host.
- Migration `PolicyUserLogon\Migrations\M1_0_0`: the old `//OPNsense/PolicyUserSso` DCs move to their LDAP server
  (a DC without LDAP server to the only AD server), on only if the old collector and the DC were on; the old node is
  removed; report in syslog and `/var/db/ospolicy_user/migration.log`.
- Events read (wevtutil + XPath from the last EventRecordID): **4768** (TGT, Status 0x0: domain logon, user + client
  address, primary), **4624** types 2/3/10/11 (network logons incl. NTLM clients, RDP client address; noisy, filtered),
  **4769** (service ticket: activity, refreshes the idle timeout, maps only an unmapped address, never takes over
  another user's address). Not used: 4776 (no address), logoff events (on a DC they end network sessions, not the
  user's logon). `::ffff:` stripped; loopback / link-local / `-` dropped; the firewall's own addresses (its LDAP binds
  and WinRM sessions), the ignore lists and the reading account itself are never mapped. Lab: the agents' own
  `test-admin` / `Administrator` logons over sshd are 4624 type 3 with address `-` and drop out.
- Identity store: `identity.seen_logon()` (source `ad-logon` "Windows logon", method `eventlog` "DC event log",
  server = DC host, ttl = idle timeout, restarted by every logon activity); a 4768 / 4624 of another user on the same
  address replaces the row; multi-user hosts get one row `(multiple users)` without groups. Groups: LDAP memberOf of
  the source's own LDAP server (ldap3, cached 10 min, a failed lookup keeps the last answer for a minute, else no
  groups = fail closed), turned into user groups like `Authenticator::groupsOf()`. Old rows / history with source
  `sso-ad` are labelled "Windows logon" too.
- Status: `/var/db/ospolicy_user/logon_status.json`, positions `logon_state.json`, configuration `logon.json` (0600,
  `PolicyUser\LogonDetection::export()`, written on every LDAP server save by `configctl policyuser logon apply`,
  which starts / reloads / stops the collector, daemon(8) `policy_user_logon`, service in `policy_user_logon.inc`).
  Logs: syslog `policy_user_logon` (system log) -> Log & Report > Events, category `logon` (logon, logoff,
  multi_user, connected / unreachable).

## Policies with users / user groups (Phase 2, `PolicyUser\PolicyTables`)

Policy field `source_users` (`group:<name>`, `user:<name>`), the **User** tab of the source picker in the policy
editor (`/api/policy/policy_users/picker`, Firewall Policy privilege). The compiler replaces the policy's source by
`<osp_pu_<12 hex of the uuid>>` (anchor `ospolicy`, `persist file /var/db/ospolicy_user/tables/<t>.txt`), the spec
(groups, users, resolved source addresses) goes to `/var/db/ospolicy_user/policy_tables.json` after the load;
`identity.py sync_tables()` fills each table with the identified addresses of those users / groups inside the source
addresses, after every identity change, every collector tick and by cron (every minute while policy tables exist and
the collector is off). Unidentified addresses fall through to the next policies (login prompt stays off). Negated
source with users: the policy is skipped (logged).

## User attribution in Log & Report (2026-11-30)

- History: table `history` of identity.db {identity_id, user, groups, ip, source, method, server, start, until, ended,
  reason expired | removed | deauth | changed}, written by sqlite triggers on `identities` (every producer, also
  logon_ad.py writing rows directly, is covered; schema of `identities` unchanged). A newer logon replacing another user
  of the same source ends the old mapping at the new logon's time. Kept for the Log & Report retention
  (`maintenance.py` -> `prune_history()`), at most 400 days / 1M rows. API: `lookup()`, `lookup_address()`,
  `attribution()`, `MULTI_USER`; CLI `identity.py history|prune`.
- policylogd (`lib/enrich.py` Identities, read-only, cached until the store changes): user of the session's client
  address (the original client: after NAT resolution, the proxy's client for proxied traffic) at the session start,
  security records at their time (else their session's user), DNS queries at their time. Columns user, user_groups,
  user_source in sessions / security / dns (added by `common.MIGRATIONS`, NULL in older records). An address
  without own mapping uses the mappings of the other addresses of its MAC (sign-in over IPv4 covers the device's
  IPv6 traffic). Web filter sign-ins cover records starting up to 2 s before them (the sign-in request itself).
  More than one user at a time, or a multi-user host of logged-on user detection: `(multiple users)`, never one name.
- Viewer: User column (forward / local / security), fields `user:`, `group:` (one entry of the list),
  `usersource:`, user hover card (`/api/policy_report/records/identity`: groups, source, method, server, since /
  until, signed in now, Firewall User Monitor link), Top Views > Users (sessions, bytes, denied, security events),
  Dashboard > Security > Most Events > Users. Firewall User Monitor: log link per user, `#q=<text>` filter.

## Pages (User & Authentication)

User Definition (wizard: type first), User Groups, Guest Management | LDAP Servers, RADIUS Servers, Authentication
Settings | Firewall User Monitor. Ref. columns from `Policy\References` (kinds `usergroup` by name, `fwuser`,
`authserver` by server name: user groups, remote users, administrator login, OpenVPN, captive portal, IPsec);
referenced objects are not deleted / renamed. Servers used for the administrator login: only super_admin changes them.
ACL `page-policyuser-*` -> area User & Authentication (`configctl policyadmin sync`).

Stock System > Access pages (2026-11-30, user decision "keep the legacy in To Sort until we work out VPNs"): Users,
Groups, Privileges and Servers are in To Sort marked "(replaced)", the Authentication Test unmarked; they work as
stock (no redirect, no 403). Reason: OpenVPN per-user certificates (stock users) and the "enforce group" options of
OpenVPN / captive portal (stock groups) have no replacement yet. Only super_admin reaches Users / Groups / Privileges
(`page-system-usermanager` is super_admin only). Firewall users stay in our own store, are not listed there and still
never log in to the GUI / SSH / console; REST API administrators stay refused for interactive logins even with a
password set there. What those pages change on administrators is reported on System > Administrators (see
administrators.md, "Stock System > Access pages").

Switch: `PolicyAdmin\Access::RETIRE_STOCK_ACCESS` (now `false`). `true` restores the retirement for the later "retire
all stock pages" sweep: `PolicyUi/Menu/Menu.php` removes the three entries from the menu (`RETIRED_PATHS`),
`Auth\{User,Group,Priv}Controller::indexAction` redirect to Administrators / User Groups / Admin Profiles and the API
write actions of `Auth\Api\User|UserApiKey|Group|Priv` answer 403 for everyone (`Access::retiredDenied`).

## Browsing remote groups (User Groups, 2026-11-30)

Remote group rows have a **Browse...** button (LDAP) / **Seen values...** (RADIUS) that opens a slide-out with
multi-select and **Add Selected** (reference: the reference firewall OS remote group "Add" + LDAP browse). Selected groups become rows
stored exactly like typed entries (`<server>|<DN>`; RADIUS `<server>|<Class>`); typing stays possible. DN entries show
their CN as label, the DN in small text and as hover (editor and list).

- `GET /api/policy_user/groups/directory_groups?server=&q=&base=`: `PolicyUser\Directory::groups`, binds with the
  server's own settings (bind DN / password, transport, TLS verify + CA) through `Servers::connector`; filter
  `(|(objectClass=group)(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))` plus
  `(cn=*term*)` escaped with `ldap_escape(..., LDAP_ESCAPE_FILTER)`; base = the server's base DN or a DN below it
  (others fall back to the base DN); at most 500 rows (`truncated` -> "refine your search"); member counts only for
  up to 100 results (second search; AD ranged values shown as `1500+`). Rows: dn, cn, description, kind, members,
  selectable, note. Not selectable (shown with the reason): posixGroup (memberUid is never in memberOf) and AD
  primary groups (RID 513/514/515/516/521, e.g. Domain Users: not in memberOf).
- `GET .../directory_tree?server=`: OUs / containers below the base DN for "Search in" (AD containers with
  `showInAdvancedViewOnly=TRUE`, e.g. CN=System, are hidden with their subtree).
- `GET .../radius_seen?server=`: Class values seen per RADIUS server (`PolicyUser\RadiusSeen`,
  `/var/db/ospolicy_user/radius_seen.json`, 0600, 50 values per server, values + count + last seen only, no user
  names), recorded by `Connectors\Radius` on every Access-Accept (firewall user sign-ins, Test User Credentials,
  remote administrators). The slide-out says that RADIUS can not list groups and offers a free-text value too.
- All three are reads (`$ospReadActions` + GET). No bind password or secret is ever returned.

Lab test: AD "FW" -> FW-Admins / FW-Guests / FW-Staff with DNs, "domain" -> Domain Admins (+ primary groups shown
not selectable); OpenLDAP -> groupOfNames FW-Staff / FW-Admins selectable, posixGroup twins listed not selectable.
A group made with Browse stored the same values as Lab-AD-Staff / Lab-Multi-Staff; authcheck sign-ins of fwuser1,
fwadmin1, `LAB\fwuser1`, ldapuser1/2, raduser1 got it. Screenshots `vm/shots/ugbrowse-*`.
Fixed with it: the editor read the remote entries through the generic comma list reader, so a group with two or more
entries opened as one broken row (saving it would have merged them); `fromModel` keeps the array.

Gaps: no tree view (flat "Search in" list of containers), no nested-group expansion (memberOf is direct
membership only), Filter-Id is not parsed by the stock RADIUS connector (only Class is matched and suggested),
posixGroup membership is not matched (would need a memberUid lookup at sign-in).

## Remote administrators (System > Administrators)

Types `remote` (match a user on a remote server group) and `wildcard` (match all users in a remote server group),
fields remote_group (user group with remote entries), profile_attr (recorded only), via. The "Remote Administrators"
authentication server (type `policyadminremote`, `Auth/PolicyRemoteAdmins.php`) is appended to the GUI server list
after the configured ones, so local administrators are tried first; root, SSH and the console never use it. A
wildcard login creates a `remote` record (via = wildcard) and its stock user (random password) with the wildcard's
profile; a name that already has a stock user is never matched by a wildcard.

## Gaps

- Tested against the lab AD (LDAPS + NPS, see [lab-ad.md](lab-ad.md)) and with AD + OpenLDAP + NPS + FreeRADIUS
  together ([lab-multi-directory.md](lab-multi-directory.md): open points dead-server hold-down, server set per
  required group, NPS PAP password encoding). LDAP servers: Server type preset (Windows
  AD / Generic LDAP), per server Verify server certificate and CA (`ldap_tls_verify`, `ldap_caref`, honoured by the
  stock `Auth/LDAP.php` connect). RADIUS over TLS (RadSec) not built: design note in lab-ad.md.
- RADIUS secondary / tertiary servers, "include in every user group", LDAP+TOTP for firewall users, TACACS+, SAML,
  further SSO sources (LDAP, RADIUS accounting) and login prompt: later (design keeps a connector / source per kind).
- Guest accounts: no print templates / e-mail / SMS; expired accounts are purged manually (Purge expired).
- Stock services that enforce stock *group* membership (captive portal "enforce local group", OpenVPN group
  restriction) do not know user groups; use the Firewall Users server without group enforcement.
- Page strings of the new pages are English in the JS (not yet through `lang._`).
