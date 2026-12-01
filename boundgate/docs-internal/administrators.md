# System > Administrators and Admin Profiles

Built-in authentication moved under System like the reference firewall: **Administrators** (accounts that manage
the firewall) and **Admin Profiles** (None / Read / Read-Write per menu area). Stock OPNsense auth stays the
engine: an administrator is a stock user, a profile becomes stock privileges. We add a policy layer (read only
enforcement, trusted hosts, shell rules) through small hooks in stock code.

## 1. Research

### Reference firewall (lab 192.0.2.254, version 7.6.5, read only, nothing changed)

Menu: System > **Administrators**, **Admin Profiles**, Firmware & Registration, Settings | HA, SNMP, ... |
Certificates. Screenshots: `vm/shots/adm-ref1` (list, new administrator), `adm-ref2` (trusted hosts open),
`adm-ref3` (profile list, New Admin Profile).

Administrators list: grouped by type ("System Administrator (2)"), columns Name, Trusted Hosts, Profile, Type
(Local), Two-factor Authentication, IPv6 trusted host, Expiry. Toolbar: Create new (Administrator / REST API
admin), Edit, Delete, search.

Administrator editor (`config system admin`):

| GUI | CLI | Notes |
|---|---|---|
| Username | `edit <name>` | |
| Type | `remote-auth`, `peer-auth` | Local User; Match a user on a remote server group; Match all users in a remote server group; PKI group |
| Password / Confirm | `password` | |
| Comments | `comments` | 255 chars |
| Administrator profile | `accprofile` | super_admin, prof_admin, custom |
| Two-factor Authentication | `two-factor` (disable, token, email, sms) | needs the vendor token service, mail or SMS |
| Restrict login to trusted hosts | `trusthost1..10` (IPv4 mask), `ip6-trusthost1..10` | 0.0.0.0/0 = any |
| Restrict admin to guest account provisioning only | `guest-auth` | |
| (CLI only) | `ssh-public-key1..3`, `ssh-certificate`, `schedule`, `vdom`, `allow-remove-admin-session` | SSH keys only in CLI |

Admin Profiles (`config system accprofile`): name, comments, Access Permissions table with
None / Read / Read/Write (some + Custom with sub permissions) for Security Fabric (`secfabgrp`), traffic views
(`ftviewgrp`), User & Device (`authgrp`), Firewall (`fwgrp`), Log & Report (`loggrp`), Network (`netgrp`),
System (`sysgrp`), Security Profile (`utmgrp`), VPN (`vpngrp`), WAN Opt & Cache (`wanoptgrp`), WiFi & Switch
(`wifi`); "Set All"; "Permit usage of CLI commands" (Enable / Disable / Custom: `cli-get`, `cli-show`,
`cli-exec`, `cli-config`, `cli-diagnose`, `system-execute-ssh/telnet`); Override Idle Timeout
(`admintimeout-override`). A new profile defaults to Read/Write everywhere. Built-in: `super_admin` (hidden in
`show`, not editable, everything), `prof_admin` (all Read/Write, no global settings). Ref. column = number of
administrators.

Global (`config system global`): `admin-lockout-threshold 3`, `admin-lockout-duration 60`, `admintimeout 480`,
`admin-ssh-password`, ports.

Firewall users are separate: `config user local` / `config user group` (User & Authentication > User
Definition, User Groups) are policy / portal users, never administrators; administrators can be remote
(`remote-auth` + LDAP/RADIUS server group, wildcard admin matching a remote group).

### OPNsense 26.7.10 stock

- Model `OPNsense\Auth\User` (`/system/user`): name, disabled, scope, expires, authorizedkeys (base64),
  otp_seed, shell, password, priv (privilege list), apikeys, landing_page, descr, ...; `OPNsense\Auth\Group`
  (`/system/group`): gid, name, priv, member (uids), **source_networks** (26.x: the group's privileges only
  apply from these networks). Pages System > Access > Users / Groups / Privileges (`/ui/auth/user|group|priv`,
  one privilege `page-system-usermanager` for all three).
- ACL (`OPNsense\Core\ACL`): every module's `ACL/ACL.xml` defines privileges (`page-*`) with URL patterns
  (`ui/...`, `api/...`, legacy `*.php*`). A user's privileges = own priv + groups' priv. Every request (MVC
  `ControllerRoot::doAuth`, API `ApiControllerBase::beforeExecuteRoute`, legacy `authgui.inc`) checks the URL
  against the patterns. The menu (`/api/core/menu`) hides entries whose URL the user can not reach.
  **No read / write split**: patterns are URL only, method and action are not considered. `api/x/y/*` covers
  search and set alike, and bootgrid searches are POSTs, so method based checks do not work either.
- The only read only concept is the global token privilege **`user-config-readonly`**: `write_config()` and
  `ApiMutableModelControllerBase::save()` (throwReadOnly) refuse configuration writes for the whole user.
  Service actions (reconfigure, restart, captures) are not blocked by it.
- `page-all` = full administrator (stock group "admins", gid 1999). `throwNotFullAdmin()` protects sensitive
  endpoints. `userIsAdmin()` = page-all.
- Login: `AuthenticationFactory::authenticate(service, user, pass)` with services WebGui and System (aliases
  login, sshd, su, sudo) and their `checkConstraints()` (no constraints today besides installer). Auth servers:
  Local Database, LDAP, RADIUS, Local + TOTP (`type totp`, password = code + password), LDAP + TOTP, vouchers.
  GUI auth servers: System: Settings: Administration (`webgui/authmode`).
- Shell: a stock user gets a unix account only with a `shell` set; `local_user_set()` gives the shell and the
  primary group **wheel** only to page-all users (others: nologin, group nobody). sshd: generated
  `AllowGroups wheel`, `PermitRootLogin`, `PasswordAuthentication`, and `Include
  /usr/local/etc/ssh/sshd_config.d/*.conf` at the top. PAM `sshd` / `system`: pam_opnsense (auth),
  pam_login_access (account; `/etc/login.access` has no CIDR or IPv6 network matching). Keys:
  `~/.ssh/authorized_keys` from `authorizedkeys`. root: console menu `/usr/local/sbin/opnsense-shell` (requires
  uid 0). `/conf/config.xml` is `0640 wwwonly:wheel`: any wheel shell reads all secrets.
- GUI login check in `authgui.inc`; landing page = first reachable page; a URL without privilege redirects to
  the landing page (MVC: to `/`).

## 2. Design

### Model (`//OPNsense/PolicyAdmin`, module PolicyAdmin)

- `profiles.profile`: name, comments, builtin, one OptionField per area (`none|read|rw`), `shell` (permit SSH /
  console shell), derived `privs_rw`, `privs_read` (stock privilege names, recomputed on every save and by
  `configctl policyadmin sync`).
- `admins.admin`: username (the stock user), profile, trusted_hosts (addresses, networks, host / network
  address objects), shell (this administrator uses the shell the profile permits).
- Built-in profiles (migration M1_0_0): **super_admin** (everything, shell, not editable), **prof_admin** (Read
  /Write on all areas, no shell; still no administrator / user management, restore, CLI), **read_only** (Read
  on all areas). root and every page-all user (admins group or own page-all) become super_admin
  administrators; their shell flag mirrors whether they have a login shell (gui-test: none, unchanged).

### Areas (library/OPNsense/PolicyAdmin/Areas.php)

Dashboard, Network, Policy & Objects, Security Profiles, VPN, User & Authentication, System, Log & Report,
To Sort (stock pages). Every stock privilege goes to the area whose **menu pages** its patterns match; a stock
page in To Sort counts for the area of the stock section it came from (`Areas::TOSORT_SECTIONS`, 2026-11-30:
System -> System, Interfaces / Network (ours) -> Network, Firewall -> Policy & Objects, VPN -> VPN, Reporting ->
Log & Report, Dashboard -> Dashboard; Services and unknown sections stay To Sort), so System = None also hides
the stock System pages there. Our own sections outweigh To Sort pages when a privilege matches both. Dashboard
monitors that share the privilege of their configuration page follow the configuration page. Privileges without a menu page: explicit overrides,
else the area named in the description ("Network: ..."), else To Sort. Plugins installed later land
automatically (re-run `configctl policyadmin sync` to refresh the profiles).

- Always: own password / user portal, system status notices, `page-policyadmin-self` (own access for the
  header menus, `GET /api/policy_admin/self/menu`).
- Helpers (pickers, info cards, where used, header search): with any of Network, Policy & Objects, Security
  Profiles, Log & Report; writable when Policy & Objects or Security Profiles is Read/Write.
- super_admin only: page-all, user / group / privilege management (`page-system-usermanager`), Admin Access
  page, authentication servers, CLI console (root shell), configuration backups / history / factory defaults,
  wizard, XMLRPC, and changes to Administrators / Admin Profiles (other System readers may view them).

Current lab mapping (2026-11-30, after the To Sort mapping): Dashboard 11, Network 36, Policy & Objects 36,
Security Profiles 15, VPN 16, User & Authentication 5, System 35 (Authentication Test included, it lives under
To Sort > System now), Log & Report 8, To Sort 34 (Services) privileges.

### Stock writes (Sync.php, scripts/policyadmin/sync.php)

- super_admin: member of stock group `admins` (page-all), no own privileges, shell `/bin/csh` unless set ->
  wheel (stock).
- other profiles: not in `admins`; user `priv` = rw + read privileges, plus `user-config-readonly` when no area
  is Read/Write (blocks every stock config write, legacy pages included). Shell: unix account outside wheel,
  member of stock group `shelladmins`; sshd include allows it.
- sshd include `/usr/local/etc/ssh/sshd_config.d/ospolicy-admins.conf` (stock include directory, survives
  regeneration): `AllowGroups wheel shelladmins` (sshd accumulates AllowGroups, verified with `sshd -T`) and
  `DenyUsers name@*,!net1,!net2` per administrator with trusted hosts (root never). sshd restarts only when
  the file changes.
- Unix sync through the stock `sync_user.php` / `sync_group.php`.

### Enforcement hooks (each `class_exists()` guarded: without the plugin stock behaviour)

| Stock file | Hook | Effect |
|---|---|---|
| `Base/ApiControllerBase.php` | `checkAdminProfile()` after authentication (session and API key) | client address outside the trusted hosts: 403 for every endpoint (also those every user may call, e.g. `/api/core/menu`); write action on a URL that no Read/Write privilege of the profile covers: 403 `{errorTitle: Read only access, errorMessage}` (the layout shows it as dialog); accepted API key: `Access::apiKeyUsed()` (last use) |
| `Base/ControllerBase.php` + `layouts/default.volt` | `window.OSPolicyAccess = {readOnly, profile, areas}`, `html.osp-ro`, loads `ospolicy_readonly.css/js` for restricted administrators only | read only page UI |
| `etc/inc/config.inc` `write_config()` | `Access::legacyWriteDenied()` | legacy pages of a Read area do not save |
| `Auth/Services/WebGui.php` `checkConstraints()` | `Access::addressAllowed()`, `Access::loginAllowed()` | GUI login only from trusted hosts; never for REST API administrators |
| `Auth/Services/System.php` `checkConstraints()` | `Access::loginAllowed()` | no SSH / console / su / sudo password login for REST API administrators |
| `Core/ACL.php` `urlMasks()` / `hasPrivilege()` | `trustedHost()` | no privileges from other addresses (existing sessions, API keys) |
| `etc/inc/auth.inc` `local_user_set()` | `Access::shellAllowed()` | shell for profiles that permit it, without wheel |

Write action (`Access::isWriteAction`, first match wins; 2026-11-30, after a live test found noun-named writes):

1. per controller `public static $ospReadActions` / `$ospWriteActions` (action names, camelCase);
2. global read exceptions (`rollbackStatus`, `takeoverReport`, `dismissStatus`, `newOtpSeed`);
3. first camelCase word is a write verb (`Access::WRITE_VERBS`: set, add, del, toggle, apply, reconfigure, move,
   start, stop, sync, upload, import, unlock, reboot, ...): a write for **every** method, GET included;
4. **our controllers** (`OPNsense\Policy*`): every request that is not GET / HEAD is a write unless the first
   word is a read verb (`Access::READ_VERBS`: search, get, list, lookup, find, match, preview, status, stats,
   show, info, query, describe, count, export, download, view, read, detail(s), summary, overview, where, usage,
   history, log(s)). POST actions that only read under another name (tests without side effects, traces,
   validations, pickers, report queries, ...) are declared in `$ospReadActions` of their controller (audit of
   every `Policy*/Api` controller, 2026-11-30: 55 controllers); `settings`-style actions that read on GET and
   save on POST are deliberately not declared, so their POST is a write;
5. otherwise read (stock controllers keep the name rule only: bootgrid searches are POSTs there too).

Besides the URL of the request, `public static $ospWriteAlso = [action => area]` (area key of `Areas::AREAS`; a
value starting with `/` is a URL a Read-Write privilege must cover) makes a write also need Read-Write on the area
whose configuration it changes. Rule (2026-11-30, user decision): an action on a Dashboard monitor that changes
something needs Read-Write on its configuration area, Dashboard Read-Write alone is not enough (section 9). The 403
names the area ("... it changes Network and needs Network Read/Write."). New actions: name writes with a write
verb, or rely on POST; declare POST reads in `$ospReadActions`; Dashboard monitor writes get `$ospWriteAlso` and
`area:` on their buttons.

### Read only UI (central)

- `OSPolicy.isReadOnly()` (ospolicy_form.js). `OSP.List`: only `edit` stays (labelled View, double click opens
  it), no Create / Clone / Delete / Enable / Move / Paste / pending Apply banner. `OSP.Form`: fields disabled
  (FieldSet renderRow), Save hidden, Cancel = Close, no dirty prompt, subtitle "Read only: ...".
- `ospolicy_readonly.css`: hides `[data-osp-write]`, our create / save / apply / chip add-remove controls,
  stock bootgrid add / delete / copy / toggle, dialog save, `reconfigureAct`, legacy Save / Apply.
- `ospolicy_readonly.js`: disables controls in editors and stock dialogs (MutationObserver), hides custom
  buttons whose label starts with a write verb (New, Add, Delete, Apply, Save, Start, Stop, Deauthenticate,
  Reserve, Mark as, Drain, Maintenance, Re-sync, Address object, Check now, ...) as a fallback.
- Pages mark write buttons themselves: `[data-osp-write]` on own buttons, `write: true` on `OSP.List`
  `leftTools` / `tools` (sets the attribute), `area: 'network'` etc. on DHCP monitor / Asset Identity Center
  actions that change another area (`OSPolicy.mayWriteArea(area)` in ospolicy_list.js; `OSP.List` drops
  `leftTools` / `tools` with an `area` the profile has no Read-Write on, `PN.mayWrite` uses it). Dashboard (Read):
  no Add widget / edit pencil / restore / save; the firmware widget starts a check only with System Read-Write. Slide-out / dialog
  settings (Trust settings, DHCP settings) show only Close; `OSP.Form` hides "Enter saves, Esc cancels".
- `OSP.deniedMessage(data)` (ospolicy_form.js): the text of a 403 (read only, untrusted host) for page dialogs
  such as "Could not reserve"; it closes the layout's generic error dialog with the same text (one dialog).
- Header menus (theme.js): Reboot, Shutdown, General settings, Firmware & Updates, Process Monitor, Backup /
  Restore and Revisions follow `GET /api/policy_admin/self/menu` (page reachable; Reboot / Shutdown also need
  write access to their API), cached per user in sessionStorage; the header search hides the same entries.
- Landing page: no own landing page and "/" not reachable -> first reachable page in menu order
  (`Access::landingPage`, hook in `ACL::getLandingPage`) instead of the stock "first pattern of the first
  privilege" (which picked e.g. To Sort > Kea DHCP Control Agent).
- None areas: menu entries gone (stock ACL), direct URL redirects to the landing page (stock), API 403.

### Pages

- System > **Administrators** (`/ui/policy_admin/admins`): list grouped by profile; Name, Trusted Hosts,
  Profile, Type, Two-factor Authentication, Access (GUI / SSH / Console), Status, Expiry, Last login (audit
  log, `configctl policyadmin lastlogin`), Comments. Editor: Username, Type (Local; remote and PKI shown
  disabled), Password / Confirm, Comments, Administrator profile, Two-factor (stock TOTP seed, QR, warning when
  no TOTP server is used for the GUI login), Restrict login to trusted hosts (one per row), SSH / Console
  (shell switch, SSH public keys one per row), Status, Expiry. root: no rename / profile change / disable /
  expiry / trusted hosts; own account: no rename / profile change / disable / expiry, own address must stay
  trusted. Only super_admin may change (API checks); others see the page read only.
- System > **Admin Profiles** (`/ui/policy_admin/profiles`): list (name, comments, access summary, shell,
  Ref.), editor with Set All and None / Read / Read-Write per area (help lists the pages of the area), Permit
  SSH / console shell. super_admin locked, built-ins not renamed / deleted, profiles in use not deleted.
- Menu: System group 1 = Administrators, Admin Profiles, Firmware & Updates, Settings (reference order).
  User & Authentication has our User Definition / User Groups (firewall users) and the authentication servers;
  the stock Users / Groups / Privileges are in To Sort, marked "(replaced)" (section 7).

## 3. Files

New: `models/OPNsense/PolicyAdmin/{PolicyAdmin.xml,PolicyAdmin.php,ACL/ACL.xml,Menu/Menu.xml,Migrations/M1_0_0.php}`,
`library/OPNsense/PolicyAdmin/{Areas,Access,Sync}.php`, `controllers/OPNsense/PolicyAdmin/{Admins,Profiles}Controller.php`,
`controllers/OPNsense/PolicyAdmin/Api/{Admins,Profiles}Controller.php`, `views/OPNsense/PolicyAdmin/{admins,profiles}.volt`,
`www/js/policy_admin/{admins,profiles}.js`, `www/css/policy_admin.css`, `www/js/ospolicy/ospolicy_readonly.js`,
`www/css/ospolicy_readonly.css`, `scripts/policyadmin/{sync,lastlogin}.php`, `service/conf/actions.d/actions_policyadmin.conf`.

Changed (small hooks): `etc/inc/auth.inc`, `etc/inc/config.inc`, `Base/ApiControllerBase.php`,
`Base/ControllerBase.php`, `Auth/Services/WebGui.php`, `Core/ACL.php`, `views/layouts/default.volt`,
`PolicyUi/Menu/Menu.php` (separator group), `ospolicy_form.js` / `ospolicy_list.js` (read only), lab tooling
`vm/shot.sh` + `vm/winshot/shot.py` (`SHOT_CRED` = other login).

Install on a box: deploy, `run_migrations.php OPNsense/PolicyAdmin`, `service configd restart`,
`configctl policyadmin sync`.

## 4. Tests (lab, 2026-11-29)

Test administrator `osp-ro-test`, profile `net_read` (Network Read, rest None, shell permitted), trusted
192.0.2.0/24, SSH key; deleted afterwards with its profile and API key.

| Test | Result |
|---|---|
| Migration: root + gui-test -> super_admin, gui-test unchanged (no shell), GUI screenshots as gui-test work | ok |
| Stock records: priv = Network privileges + helpers + user-config-readonly, not in admins, unix account in nobody + shelladmins, authorized_keys written, sshd include | ok |
| GUI as osp-ro-test (Windows, LAN): menu only Network (+ Dashboard > Routing Monitor, shares the route privilege) | ok (`shots/adm-ro1..3`) |
| Static Routes / Interfaces / SD-WAN / DNS: no Create / Delete / Apply, editors with disabled fields and Close only, Diagnostics without New capture / Stop | ok |
| Policy & Objects page (None) by URL: redirected to the landing page | ok (stock redirect) |
| Forced write from the page (`add_route`): dialog "Read only access: Your administrator profile (net_read) allows viewing this page, not changing it." | ok (`shots/adm-ro5`) |
| API key from Windows: GET list 200, add_route / toggle_route 403 with the message, None areas 403 | ok |
| API key from the WAN (untrusted 86.21.133.10): 403 | ok |
| SSH key login from Windows: ok, uid in shelladmins, not wheel, `/conf/config.xml` not readable | ok |
| Trusted hosts 10.99.0.0/24: SSH "listed in DenyUsers", GUI login "failed constraints on WebGui" | ok |
| Shell off: unix account removed, SSH refused | ok |
| 2FA: seed via API, QR shown to super_admin, stock Local+TOTP authenticator accepts code+password, refuses the password alone | ok (CLI; no TOTP server added to the GUI login of the lab) |
| super_admin comparison (`shots/adm-super1`, `adm-ours1..3`) | Create New etc. present |

Failed logins from 192.0.2.178 during the tests: 3 SSH + 1 GUI (below the lockout threshold); sshlockout
table empty afterwards.

## 5. Gaps and follow-ups

- **Stock pages (To Sort) with Read**: API writes refused by action name, legacy pages cannot save the
  configuration (write_config hook); UI hiding by generic selectors only, not tested page by page. Legacy pages
  with GET actions that do not write the configuration (e.g. service restarts by link, diagnostics forms) are
  not blocked; legacy POST forms are disabled in the UI only.
- **Write detection on stock controllers** is still by name only: a stock action named like a read that
  changes something passes (our controllers use the method rule). Stock `user-config-readonly` (profiles
  without any Read/Write area) still blocks all config writes there.
- **Dashboard monitor actions**: with Dashboard Read-Write, actions of the monitors that live in the Dashboard
  area stay allowed (DHCP monitor Revoke, Firewall User Monitor Deauthenticate, Asset Identity Center Delete,
  firmware check of the status widget). Reserve / Address object need Network / Policy & Objects Read-Write.
- **User & Authentication** grants only the Authentication Test today: stock Users / Groups / Privileges is one
  privilege that also creates full administrators, so it is super_admin only. Follow-up: our own User
  Definition / User Groups pages for firewall users (no privileges), then the area becomes useful. Keep them
  pluggable: users may come from a local LDAP or RADIUS later, nothing here assumes local only users.
- **Remote administrators** (reference Type "Match a user / all users in a remote server group", PKI): shown
  disabled. Follow-up: admin records of type remote that bind an LDAP / RADIUS server (stock auth servers +
  `webgui/authmode`) and map a remote group to an admin profile (stock LDAP group sync creates the users; our
  Sync would assign the profile privileges per group).
- **Console menu**: `opnsense-shell` requires uid 0; super_admin administrators get `/bin/csh` in wheel (console
  menu via sudo when System: Settings allows sudo). Restricted profiles get an unprivileged shell: the areas do
  not apply to it (documented in the editor).
- **Trusted hosts and the console**: never applied (by design); root never restricted. Address objects are
  resolved when saving (sshd) and per request (GUI); FQDN entries are ignored.
- **None by URL**: stock redirect to the landing page, no explicit "access denied" page.
- **Override idle timeout** per profile, CLI command permissions (get / show / exec / config), guest
  provisioning, schedules: not implemented.
- Profiles are not recomputed automatically when a plugin adds pages; run `configctl policyadmin sync` (or save
  a profile).
- The stock group `shelladmins` stays (empty) after the last restricted shell administrator is removed.
- `/api/core/menu`, logout, user portal and status notices stay reachable for every administrator (stock).

## 6. REST API administrators (2026-11-30)

### Reference

Administrators > Create New is a menu: Administrator | REST API admin | SSO Admin. "New REST API Admin"
(`config system api-user`: `comments`, `api-key`, `accprofile`, `schedule`, `cors-allow-origin`, `peer-auth`,
`trusthost`): Username, Comments, Administrator profile, PKI Group (client certificates only from that group),
CORS Allow Origin, Restrict login to trusted hosts. OK generates the API key and shows it once (bearer token);
the editor offers Regenerate later; `execute api-user generate-key <name>` in the CLI. The list groups these
accounts as "REST API Administrator". Screenshots `vm/shots/apiadm-ref1` (menu, empty form), `apiadm-ref2`
(trusted hosts open). Nothing was saved on the reference (an `edit` probe was aborted; `show system api-user`
is empty).

### OPNsense 26.7.10

- API keys are key + secret pairs (`User.apikeys`, `ApiKeyField`: key and secret are 60 random bytes base64, the
  secret is stored as a SHA-512 crypt hash, created time and description kept). Clients send HTTP basic auth.
- **No bearer tokens**: `ApiControllerBase` takes the second word of the `Authorization` header as
  base64(key:secret) and does not check the scheme, so `Authorization: Bearer <base64(key:secret)>` happens to
  work (tested: 200), but it is the same key/secret credential, not a token. We keep key/secret and document
  the basic header.
- **No CORS**: the API sends no `Access-Control-*` headers and a browser preflight (OPTIONS, no Authorization)
  is treated as a session request (401). CORS allow origin is therefore omitted (noted in the editor help).
- **PKI group** (client certificates): not supported by the GUI web server setup; shown disabled ("Not
  available yet").
- Successful API key use is not logged by stock (only failures), so "last used" is recorded by our hook.

### Design

- Model `admins.admin.type` (`local` | `api`, version 1.1.0, no migration needed: default local). Chosen when
  creating (Create New > Administrator | REST API Admin, route `#new-api`), fixed afterwards.
- A REST API administrator is a stock user with: random password nobody knows (48 random bytes, hashed), no
  OTP seed, no SSH keys, shell off (no unix account at all), and `Access::loginAllowed()` refusing it in
  `WebGui` and `System` (sshd, login, su, sudo) `checkConstraints()`, so even a password set elsewhere does not
  log in. Profile privileges, read only enforcement and trusted hosts work as for every administrator.
- Default profile of a new REST API admin: `read_only`; super_admin only when chosen, with a warning in the
  editor. Trusted hosts switched on by default, warning when off (strongly recommended).
- Keys: `add` of a REST API admin generates the first key and answers with key + secret once; `generate_key`,
  `revoke_key` (by `ref` = first 16 hex of sha256(key), the key itself is never sent back) and Regenerate (new
  key first, then the old one revoked). Only super_admin (requireSuper, plus the read only checks); the secret
  exists only in that one answer. Deleting the account deletes the stock user and with it its keys (each
  logged as revoked).
- Trusted hosts for API keys: the ACL already removes privileges from other addresses; endpoints every user may
  call (e.g. `/api/core/menu/search`) were still reachable, so `checkAdminProfile()` now answers 403 "Not a
  trusted host of this administrator." for any request from outside (session or key).
- Last used: `Access::apiKeyUsed()` after an accepted key writes `/var/db/policyadmin/apikeys/<sha256(key)>`
  ("time address", at most once a minute or when the address changes) and an audit line "API key xxxxxxxx... of
  <user> used from <ip>" when the key was idle for an hour or the address changed.
- Log & Report (audit, Events): "REST API administrator "x" created / changed / deleted by y (profile p)",
  "API key xxxxxxxx... generated for "x" by y", "... revoked by y [(account deleted)]", key use, and
  "policyadmin: x is a REST API administrator, interactive login refused".
- List: Type "REST API Admin" (icon `</>`), Access "API" (local administrators with keys show API as well),
  Last login includes API key use; new view "By type" (System Administrator / REST API Administrator groups like
  the reference). Editor: Username, Comments, Administrator profile (+ super_admin warning), PKI group (disabled),
  Restrict login to trusted hosts, API keys (prefix, created, last used, Regenerate / Revoke, Generate new key),
  Status, Expiry. Key dialog (modal, not closable by Esc / backdrop): account, key, secret, curl example
  (`curl -k -u 'KEY:SECRET' https://<host>:<port>/api/core/menu/search`) and the basic header, each with Copy
  (clipboard API, textarea fallback on plain http).

Files: `PolicyAdmin.xml` / `PolicyAdmin.php` (type, root can not be api), `Access.php` (loginAllowed, keyRef,
keyLastUse, keyForget, apiKeyUsed, record.api, shellAllowed), `Sync.php` (never a shell for api),
`Api/AdminsController.php` (type, keys, generate_key, revoke_key, audit), `admins.volt`, `admins.js`,
`policy_admin.css`; stock hooks `Base/ApiControllerBase.php` (trusted host 403, key use),
`Auth/Services/WebGui.php`, `Auth/Services/System.php`.

### Tests (lab)

Account `api-net-ro`, profile `net_read` (Network Read, rest None), trusted 192.0.2.0/24; both deleted
afterwards.

| Test | Result |
|---|---|
| Create via API (`add`, type api): answer with key + secret; stock user: random hash, no shell / OTP / SSH keys, no unix account; profile privileges + `user-config-readonly` | ok |
| Windows (192.0.2.178), GET `/api/policy_route/routes/list` | 200 |
| Windows, POST `/api/policy_route/routes/add_route` | 403 "Read only access ... (net_read)" |
| Windows, None area `/api/policy_admin/admins/search` | 403 |
| Mac via WAN (86.21.133.10): routes list, system status | 403 (ACL) |
| Mac via WAN: `/api/core/menu/search` | 403 "Not a trusted host" (was 200 before the fix) |
| `Authorization: Bearer base64(key:secret)` | 200 (stock ignores the scheme) |
| Constraints: WebGui, sshd, su, login for api-net-ro refused; gui-test allowed | ok |
| GUI login from Windows with a temporarily known password | refused: "failed constraints on WebGui" + "interactive login refused" (1 failed GUI login, password re-randomised) |
| GUI as gui-test: Create New menu, New REST API Admin, edit with key list, Generate new key dialog, By type view | ok, no console errors (`vm/shots/apiadm-ours1`, `apiadm-ours2`) |
| Last used shown per key (time, address) | ok |
| Revoke the key, same request | 401 "Authentication Failed" |
| Delete the account: second key logged as revoked (account deleted), stock user gone | ok |

### Gaps

- No bearer tokens, CORS or PKI (client certificate) authentication (see above).
- "Last used" is per key: after the used key is revoked the list shows no last use for the account.
- The type is fixed after creation (no conversion local <-> api); delete and recreate.
- Stock System > Access > Users (To Sort) still lists the account and could add a password or keys there; logins
  stay refused, keys made there work (same as ours, but without the "shown once" dialog).
- Schedules (`schedule`) of the reference are not implemented.

## 7. Stock System > Access pages (2026-11-30)

Users, Groups and Privileges are back in To Sort, marked "(replaced)", fully working (OpenVPN per-user certificates
and stock group enforcement need them until the VPN work). Switch `Access::RETIRE_STOCK_ACCESS` (now false, see
users-auth.md) turns the retirement (menu removal, redirects, API 403) back on. Unchanged: our pages, the separate
firewall-user authenticator, firewall users and REST API administrators never log in to GUI / SSH / console.

The stock pages edit the same stock records our Sync writes, so an edit there can leave an administrator different
from its admin profile. Behaviour (kept simple, nothing reverts behind the user's back):

- Stock fields we do not derive (password, OTP seed, SSH keys, description, disabled, expiry, API keys, certificates)
  are the same fields our editor shows: edits there are simply visible here.
- Derived fields: user privileges, login shell, membership of `admins` / `shelladmins`, and the profile privileges
  (when pages were added or removed). Every save on Administrators or Admin Profiles and `configctl policyadmin sync`
  rewrite them for **all** administrators (`Sync::apply`), as before.
- Drift note: System > Administrators asks `GET /api/policy_admin/admins/drift` (`Sync::drift()`, read only; runs
  `Sync::apply` on unsaved model copies) and shows a yellow note listing each difference. super_admin gets a
  **Re-sync** button (`POST .../sync_stock` = `configctl policyadmin sync`, audit line "administrators re-synced to
  the stock users by x"). Listed but not changed by Re-sync (needs a decision, marked so in the note): administrator
  record whose stock user is gone (deleted / renamed on the stock page; the row also shows "missing"), administrator
  in another stock group that carries privileges (adds to its profile), stock user with GUI privileges (own or via a
  group, `admins` included) but no administrator record (no profile, trusted hosts or shell rules apply to it).
- Until re-synced the stock records are what counts: e.g. a restricted administrator added to `admins` on the stock
  page has page-all, while our read-only checks still follow its profile.

Files: `PolicyAdmin/Access.php` (flag, `retiredDenied`), `PolicyAdmin/Sync.php` (`apply(..., &$why)`, `drift()`),
`Api/AdminsController.php` (`drift`, `sync_stock`), `admins.volt` / `admins.js` / `policy_admin.css` (note),
`PolicyUi/Menu/{Menu.xml,Menu.php}` (entries back, "(replaced)", `RETIRED_PATHS`), `Auth/{User,Group,Priv}Controller.php`
(redirect only with the flag).

## 8. Read only leaks fixed (2026-11-30)

A live test (Read everywhere; Dashboard Read-Write + rest Read, where stock sets no `user-config-readonly`) found
writes that passed the name check and write buttons in read only pages. Fixed with the method rule above, the
`$ospReadActions` audit, `$ospWriteAlso`, the UI marks, the header menu check, the landing page and the To Sort
area mapping. Re-test with temporary `zz-ro-gui` (GUI, Windows) and `zz-ro-api` (REST API, trusted Mac +
LAN) on profiles `zz-ro-all`, `zz-ro-dash`, `zz-ro-nosys` (System + Dashboard None); all deleted afterwards.

| Check | Before | zz-ro-all | zz-ro-dash |
|---|---|---|---|
| POST policy_lb monitor/server/x/ready | accepted | 403 | 403 (Policy & Objects Read) |
| POST policy_cert certificates/settings | saved | 403 | 403 |
| POST policy_net interfaces/settings | saved | 403 | 403 |
| POST policy_net dhcp/settings | saved + dnsmasq restart | 403 | 403 |
| POST policy local_in/admin_services | accepted | 403 | 403 |
| POST policy_net dns/upstream_check | recheck ran | 403 | 403 |
| POST policy_dashboard status/firmware_check | check started | 403 | 200 (Dashboard RW; 403 since section 9) |
| POST policy_net leases/reserve | (Dashboard priv) | 403 | 403 (`$ospWriteAlso`: Network Read; section 9) |
| POST reads (interface search, flow trace, references counts, matrix validate, shaper test, report widget, DNS lookup) | 200 | 200 | 200 |
| GUI buttons Deauthenticate / Reserve / Revoke / Address object / Mark as Up / Drain / Maintenance / Re-sync | visible | hidden | hidden in Read areas; Dashboard monitors keep their own actions |
| Dashboard Add widget / edit pencil | visible | hidden | shown (RW) |
| Trust settings / DHCP settings dialogs | OK + Cancel / Save + Cancel | Close only | Close only (System / Network Read) |
| "Enter saves, Esc cancels" in read only editors | shown | hidden | hidden |
| Forced reserve (JS) on 403 | empty "Could not reserve" + generic dialog | one dialog with the read only message | - |
| Header menu Reboot / Shutdown / Backup / Revisions | shown | hidden (General settings, Firmware, Process Monitor stay: System Read) | same |
| Landing with System + Dashboard None | To Sort > Kea Control Agent | Dashboard > Routing Monitor (first reachable menu page); `/system_general.php` redirected, To Sort without System | - |

Screenshots `vm/shots/zzro-b1..b3` (zz-ro-all), `zzro-c1..c2` (zz-ro-dash), `zzro-d1` (no System), `zzro-super`
(super_admin unchanged). No PHP errors, no console errors except a stock-list one that super_admin gets too
(double click on a group header row of Policy & Objects > Addresses).

Files: `PolicyAdmin/Access.php` (`isWriteAction` method rule, `READ_VERBS`, `writeAlsoAllowed`, `landingPage`),
`PolicyAdmin/Areas.php` (`TOSORT_SECTIONS`, weights, `page-policyadmin-self` in ALWAYS), new
`PolicyAdmin/Api/SelfController.php` + ACL `page-policyadmin-self`, `Core/ACL.php` (landing hook),
`$ospReadActions` in 55 `Policy*/Api` controllers (PolicyUser Groups / Guests: one line each),
`PolicyNet/Api/LeasesController.php` (`$ospWriteAlso`), `ospolicy_readonly.js/.css`, `ospolicy_form.js`
(`deniedMessage`, no shortcut hint when read only), `ospolicy_list.js` (`write` on tools), `policycert/trust.js`,
`policynet/monitors.js`, `policynet/asset_detail.js`, `policy_user/monitor.js`, `policy_admin/admins.js`,
`widgets/PolicyStatusUpdates.js`, `themes/slate/build/js/theme.js`, views `PolicyLb/monitor.volt`,
`PolicyNet/dns.volt`, `Policy/local_in.volt`.

## 9. Dashboard monitor actions need their configuration area (2026-11-30)

User decision: an action on a Dashboard monitor that changes something needs Read-Write on the area whose
configuration it changes; Dashboard Read-Write alone is not enough. Done the same way as Reserve: `$ospWriteAlso`
(now `[action => area key]`, `Access::writeAlsoMissing`) on the server, the 403 names the area ("Your administrator
profile (X) allows viewing this page, not this action: it changes Network and needs Network Read/Write."), and the
buttons carry `area:` (`OSPolicy.mayWriteArea`, `OSP.List` drops `leftTools` / `tools` the profile can not use).

| Action | Endpoint | Needs |
|---|---|---|
| DHCP Monitor Reserve / Revoke | `policy_net leases/reserve`, `leases/revoke` | Network RW |
| Asset Identity Center Delete (list + details drawer) | `policy_assets assets/delete` | Network RW |
| Asset Identity Center Address object | `policy address/add_item` (own URL) | Policy & Objects RW (unchanged) |
| Firewall User Monitor Deauthenticate / deauth_all (API only, no button) | `policy_user monitor/deauth`, `monitor/deauth_all` | User & Authentication RW |
| Status dashboard Updates widget firmware check | `policy_dashboard status/firmware_check` | System RW (the widget starts it only then) |
| Load Balance Monitor Mark as Up / Drain / Maintenance | `policy_lb monitor/server/<key>/<state>` | Policy & Objects RW (the URL already needed it; now named in the 403 and hidden) |
| Traffic Shaping Monitor | - | read only, no actions |

Stock dashboard widgets with actions (Services start / stop, IPsec connect, OpenVPN kill session) use their stock
APIs, whose privileges already sit in System / VPN, so the URL check covers them (their buttons are stock and
not hidden).

Test with temporary profile `zz-dw-dash` (Dashboard Read/Write, every other area Read), GUI administrator
`zz-dw-gui` (Windows, headless Edge) and REST API administrator `zz-dw-api`; deleted afterwards (no `zz-` left in
config.xml, passwd / group, sshd include, API key use files).

| Check | Before | zz-dw-dash after | super_admin (root key, gui-test) |
|---|---|---|---|
| POST leases/revoke | accepted (Dashboard RW) | 403 Network | 200 ("no such lease") |
| POST leases/reserve | 403 (generic text) | 403 Network | 200 |
| POST assets/delete | accepted | 403 Network | 200 |
| POST user monitor/deauth, deauth_all | accepted (privilege in Dashboard) | 403 User & Authentication | 200 (deauth of an unknown id) |
| POST status/firmware_check | started (by design then) | 403 System | 200 |
| POST lb monitor/server/x/ready | 403 (generic text) | 403 Policy & Objects | 200 ("failed", unknown server) |
| GET leases / user monitor search, lb state, sysinfo | 200 | 200 | 200 |
| DHCP Monitor buttons | Reserve hidden, Revoke shown | Reserve, Revoke hidden | shown |
| Asset Identity Center list / drawer | Delete shown | Reserve, Address object, Delete hidden | shown |
| Firewall User Monitor | Deauthenticate shown | hidden | shown |
| Load Balance Monitor | Mark as Up / Drain / Maintenance shown | hidden | shown |
| Forced revoke / deauth from the page (JS) | - | one "Read only access" dialog naming the area | - |

Screenshots `vm/shots/zzdw-gui`, `zzdw-drawer`, `zzdw-403` (zz-dw-gui), `zzdw-super`, `zzdw-drawer-super`. Side
effect of the super_admin probe: reserve created device dev-000099 (192.0.2.250), deleted and applied right away.

Files: `PolicyAdmin/Access.php`, `PolicyNet/Api/LeasesController.php`, `PolicyAssets/Api/AssetsController.php`,
`PolicyDashboard/Api/StatusController.php`, `PolicyUser/Api/MonitorController.php`,
`PolicyLb/Api/MonitorController.php`, `ospolicy/ospolicy_list.js`, `policynet/monitors.js`,
`policynet/asset_detail.js`, `policy_user/monitor.js`, `widgets/PolicyStatusUpdates.js`, view `PolicyLb/monitor.volt`.
