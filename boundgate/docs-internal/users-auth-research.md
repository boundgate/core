# Users, groups and authentication servers: research

Status: research only (2026-11-29), nothing implemented. Goal: decide how firewall users (non-administrators),
user groups and authentication servers work, how administrators can authenticate against remote servers, and
how SSO fits later. Companion to [administrators.md](administrators.md) (System > Administrators / Admin
Profiles, done; remote and PKI administrators listed there as follow-ups).

## 1. Reference firewall (lab 192.0.2.254, version 7.6.5, read only, nothing changed)

Screenshots: `vm/shots/ua-ref1` (User Definition list, user wizard, User Groups list, New User Group, Guest
Management, New LDAP Server), `ua-ref2` (New RADIUS Server, New Single Sign-On (SAML), Authentication
Settings), `ua-ref3` (policy editor with its own User/group field), `adm-ref1` (administrator types).

### Menu: User & Authentication

| Entry | CLI | Notes |
|---|---|---|
| User Definition | `config user local` (+ remote user stubs) | list: Name, Type, Two-factor Authentication, Status, Ref. |
| User Groups | `config user group` | list: Name, Group Type, Members, Remote Groups, Ref. |
| Guest Management | guest groups' users | needs a group of type Guest first ("No Guest Groups Configured") |
| LDAP Servers | `config user ldap` | |
| RADIUS Servers | `config user radius` | |
| (TACACS+ Servers) | `config user tacacs+` | CLI exists, GUI entry only with feature visibility; user wizard offers "Remote TACACS+ User" |
| SCIM Clients | `config user scim` | user/group provisioning pushed by an identity provider |
| Single Sign-On | `config user saml` | SAML SP/IdP definitions |
| Authentication Settings | `config user setting`, `config authentication setting` | |
| (vendor tokens) | `config user <vendor>token` | vendor hardware / mobile OTP tokens |

Policy & Objects also has **Authentication** (`config authentication scheme` / `rule`: explicit / transparent
proxy authentication methods, empty in the lab).

### Users

User wizard (User Type, Login Credentials, Contact Info, Extra Info), types:
- **Local User**: name + password stored in the config (reversibly encrypted `ENC ...`), status, two-factor
  (vendor token, e-mail, SMS), e-mail/SMS contact, password policy, password expiry, per-user auth timeout.
- **Remote RADIUS / TACACS+ / LDAP User**: a local stub record naming the user and the server; the password
  stays on the server. Lets a policy / group reference one remote user and lets a remote user get local
  two-factor.
- Agent SSO user, vendor NAC user, **SAML User** (SAML server binding).

Default config (lab): local user **`guest`** (type password, two-factor off, enabled, Ref. 1), group
**`Guest-group`** (type Firewall, member `guest`, Ref. 0), group **`SSO_Guest_Users`** (type agent SSO, no
members, Ref. 1: used for unknown SSO users). The guest user is just a sample local user, not a special
account; the separate "Guest" group type is the provisioning feature.

### Groups

Types (New User Group): **Firewall** (members: local users, remote user stubs, or remote servers with
optional *Remote Groups* filters), **agent SSO** (members are directory groups reported by a collector agent),
**RADIUS SSO (RSSO)** (identities learned from RADIUS accounting), **Guest** (provisioned guest accounts:
generated ID / password, expiry, sponsor, e-mail/SMS/print, admins restricted to guest provisioning).

Remote matching (documented behaviour; no server configured in the lab):
- Firewall group member = a server (any user that authenticates there) or server + remote group names.
- LDAP: user found by Common Name Identifier under Distinguished Name (Simple / Anonymous / Regular bind,
  Secure Connection, Browse, Test Connectivity / Test User Credentials); group match by `memberOf` (group
  DN, picked with Browse) or a custom group filter / member attribute (CLI). Nested groups optional.
- RADIUS: group from a vendor-specific attribute "group name" (or Class); "Include in every user group"
  (`all-usergroup`) adds the server to every firewall group. Authentication method Default / Specify
  (PAP, CHAP, MS-CHAP, MS-CHAPv2), NAS IP, primary / secondary / tertiary server.
- TACACS+: server, key, authorization (groups via attribute).
- SAML: SP (this firewall: address, entity ID, ACS URL, SLO URL, certificate) + IdP (entity ID, SSO / SLO
  URLs, certificate); user and group attribute names; AD FS claim switch.

### Administrators against remote servers (System > Administrators, Type)

- **Local User**: password in the config.
- **Match a user on a remote server group**: admin record named like the remote user, `remote-auth enable`,
  `remote-group <firewall group>`; password checked on the server, profile from the record.
- **Match all users in a remote server group**: wildcard admin (`wildcard enable`): any member of the group
  logs in; profile from the record, or per user from a server attribute (`accprofile-override`).
- **PKI group**: client certificate (`peer-auth`, peer group), optionally plus password.
- Local administrators always work when the server is down; remote ones do not. Two-factor per admin.

### Where users and groups are used

- Firewall policy **User/group** field (separate from Source address, `ua-ref3`): traffic matches only for
  identified users. Unknown users on HTTP / HTTPS / FTP / Telnet get the captive login (`auth-on-demand
  implicitly`, protocols from Authentication Settings), then the user is bound to the source IP (and MAC,
  `auth-src-mac`) until the timeout. SSO identities (agent / RSSO / SAML) match without a prompt.
- Web filter: category action **Authenticate** (groups per category) and **override** (groups), DNS filter
  none.
- Explicit / transparent proxy: authentication schemes (Basic, Digest, NTLM, Kerberos, form, SAML, ...) and
  rules (Policy & Objects > Authentication).
- VPN: IPsec dial-up (XAuth / EAP) and the SSL VPN / agent VPN use user groups.
- Interface captive portal / WiFi portal, guest SSIDs.
- Administrators (above), and logs / traffic views show the user name per session.

### Authentication Settings (lab values)

`auth-timeout 5` min idle (`auth-timeout-type idle-timeout`, hard / new-session options), protocols HTTP,
HTTPS, FTP, TELNET, HTTP redirect off (`auth-secure-http`), certificate for the HTTPS login page (factory
cert), `auth-invalid-max 5`, `auth-lockout-threshold 3`, `auth-lockout-duration 0`, `auth-blackout-time 0`,
`auth-src-mac enable`, `per-policy-disclaimer disable`, captive portal type FQDN / IP, ports 7830 / 7831,
`persistent-cookie`, `cookie-max-age 480`. Password policy object (`config user password-policy`) optional.

## 2. OPNsense 26.7 stock (and what the fork does today)

### Users, groups, servers

- `system/user` (`OPNsense\Auth\User`): one store for everybody: administrators (privileges, `admins`
  group) and plain users. Fields: name, disabled, expires, password (Argon2id via `password_hash`, or SHA-512
  crypt when "password compliance" is on), `otp_seed` (TOTP), authorized keys, shell, e-mail, comment,
  landing page, API keys. `system/group`: name, privileges, members, source networks.
- In the fork the stock pages are linked as User & Authentication > User Definition / User Groups /
  Privileges, but only super_admin may use them (`page-system-usermanager` also creates full administrators,
  see administrators.md). So today there is **no separation** between firewall users and administrators.
- Authentication servers (`system/authserver`, legacy page `system_authservers.php`): **Local Database**
  (built-in), **LDAP** (bind DN, base / auth containers, extended query, user naming attribute, TLS / StartTLS,
  CA; read properties; **synchronise groups** from `memberOf` (attribute name configurable, limited to
  selected groups, constrained to containers); **automatic user creation** (local stub user on first login);
  default groups; "Import users" page), **LDAP + TOTP**, **RADIUS** (PAP / MS-CHAPv2, NAS IP, timeouts,
  accounting start / stop / interim, **group sync from the Class attribute**, automatic user creation,
  default groups), **Local + TOTP** (code appended to the password), **Voucher** (captive portal).
  No TACACS+, no SAML, no OIDC in core.
- Group sync is name based: the server returns group names / DNs, only **local groups with the same name**
  get the user as member (`Base::setGroupMembership`), which requires a local user record (auto-created or
  imported). There is no "remote group" object: a remote group is modelled as an equally named local group.
- `AuthenticationFactory`: connectors are pluggable (`Auth/*.php` implementing `IAuthConnector`), services
  are pluggable (`Auth/Services/*.php`, each with its own server list), SSO login links are pluggable
  (`Auth/SSOProviders`, `listSSOproviders()`, shown on the login page per service). `authenticate()` tries the
  service's servers in order and returns on the first success.

### Who uses which server list

| Consumer | Server selection |
|---|---|
| GUI login (`WebGui` service) | System: Settings: Administration "Authentication: Server" (`webgui/authmode`, ordered list, default Local Database) |
| SSH, console `login`, `su`, `sudo` (`System` service via PAM `pam_opnsense`) | the same `webgui/authmode` list |
| **Our web filter Authenticate / override portal** (`scripts/policy_proxy/authcheck.php`) | service `login` = the **same list as the admin GUI**; groups = local groups the (local or auto-created) user belongs to |
| OpenVPN instances | per instance `authmode` |
| IPsec (mobile, EAP-RADIUS / XAuth) | IPsec `user_source` (own `IPsec` service), EAP-MSCHAPv2 secrets separate |
| Captive portal zones | per zone `authservers` + "enforce local group" + vouchers; sessions map user to IP/MAC in the zone; RADIUS accounting optional |
| Proxy authentication | stock Squid moved to the `os-squid` plugin (with LDAP / RADIUS / local auth); `os-web-proxy-sso` adds Kerberos. Our policy proxy is intercept only (no 407 proxy auth); identity only via the portal page |
| Firewall rules / policies | **no user or group source** in stock pf rules or in our policies today |

Consequences for the fork:
- Firewall users authenticate through the admin login server list, and a firewall user (stock user without
  privileges) passes the **GUI authentication** too (it only reaches the always-allowed pages). Both need a
  separate service.
- Policies have no User/group field yet; pf has no notion of users, so every user match needs an
  **IP-to-user table** fed by a login source (portal, VPN, captive portal, SSO) and turned into pf tables.

### Packages on the lab (firmware API, read only, nothing installed)

- Plugins: **os-freeradius** 1.10.3 (FreeRADIUS server: users, clients, EAP, LDAP backend, accounting, VLAN
  assignment), **os-radsecproxy**, **os-squid**, **os-web-proxy-sso** (Kerberos for Squid). No LDAP server,
  Samba / AD, TACACS+, SAML or OIDC plugin.
- Packages in the repository: `openldap26-server` (no GUI plugin), `freeradius3`, `krb5` and
  `cyrus-sasl-gssapi` (installed), `py313-ldap3` (installed), `xmlsec1` (XML signatures). Not available:
  Samba, lldap / Kanidm / 389-ds, a TACACS+ daemon or client library, a SAML SP library (php-saml / pysaml2),
  WMI / WinRM clients (impacket). PHP has `ldap` and `radius` extensions.

## 3. Options

Terms: **built-in users** = users created on the firewall (reference "Local User"); **remote users** = users
of an external LDAP / RADIUS / TACACS+ / SAML server; **identity** = user + groups bound to a source IP.

### A. Built-in user database in the config + external servers as "remote" sources

Our own User Definition / User Groups (model `//OPNsense/PolicyUser`, say), separate from administrators:
- users: name, password hash (Argon2id, never reversible), status, expiry, two-factor (TOTP seed), e-mail,
  comments; remote user stubs (name + server) like the reference.
- groups: type Firewall (members: built-in users, remote user stubs, remote servers + remote group names,
  one per row), Guest later; SSO types later.
- an auth connector (`Auth/PolicyUsers.php`, type registered as `system/authserver`) and a service
  (`Auth/Services/PolicyUser.php`) with its own ordered server list (built-in + LDAP / RADIUS / ...), used by
  the web filter portal, the policy captive login, VPN and captive portal zones; never by the GUI / SSH.
- remote servers stay the stock LDAP / RADIUS definitions (one list, shared with administrators); we give
  them reference-style pages (LDAP Servers, RADIUS Servers with Test buttons) writing the same stock records.
  Group membership of remote users is evaluated per login from the server's answer (memberOf / Class) against
  the group's remote group list, without auto-creating stock users.
- administrators: local (today) or remote (admin type "match a user" / "match all users in a remote group" ->
  profile), via the GUI server list + our `PolicyAdmin` records; built-in firewall users never log in to the
  GUI.

| Aspect | A |
|---|---|
| Reference mapping | 1:1 (local users + remote servers + group types, admin remote types) |
| Password storage | Argon2id in config.xml (like stock admins); no cleartext, so no CHAP / MS-CHAP / EAP for built-in users (PAP-style only: portal, OpenVPN, IPsec XAuth / EAP-GTC via RADIUS not possible) |
| 2FA | stock TOTP code (`otp_seed`) reusable; tokens / SMS / e-mail later |
| Policies | identity table from our portal / captive login / VPN sessions / later SSO -> pf tables per group |
| Server down | built-in users and local administrators unaffected; remote ones fail (as reference); root / console always works |
| HA / backup | everything in config.xml: covered by backups and (later) config sync |
| Packaging | no new daemon |
| Effort | medium: model + 2 pages + connector + service + group evaluation + migrate the web filter portal; remote admin mapping medium |
| Risk | must keep firewall users out of the GUI / SSH (separate service, no `system/user` record) |

### B. A directory on the firewall as the store for built-in users (FreeRADIUS or OpenLDAP)

Built-in users live in a local server; GUI, portal, VPN point at it as just another LDAP / RADIUS server.

| Aspect | B (FreeRADIUS plugin) | B (OpenLDAP) |
|---|---|---|
| Reference mapping | poor: the reference keeps local users in its config, a local RADIUS server is a separate feature | poor, same |
| Password storage | os-freeradius keeps users in config.xml **reversibly** (written as `Cleartext-Password`) so it can do CHAP / MS-CHAP / EAP | slapd database with SSHA / Argon2 hashes, outside config.xml |
| 2FA | own (FreeRADIUS modules / OTP) or none | none built-in |
| Policies | still needs an identity table; RADIUS accounting gives IP binding only for 802.1X / VPN clients | same |
| Server down | daemon down = no built-in user (and no remote admin) login; local Database fallback still needed for admins | same |
| HA / backup | config.xml (FreeRADIUS) | separate DB: own backup, replication (syncrepl) for HA |
| Packaging | existing plugin, extra daemon, its own GUI pages and model | no plugin: we package slapd, schema, TLS, GUI from scratch |
| Effort | medium (integration) but two user stores (plugin users vs our groups) | high |
| Risk | cleartext-equivalent secrets; two places to manage users | large attack surface, new daemon on the firewall |

Gains: external devices (switches, APs, 802.1X, other appliances) could authenticate against the firewall.
That is a separate product (a RADIUS server feature), not a reason to store the firewall's own users there.

### C. Hybrid

A as the model, plus optional **export** of built-in users / groups to a local RADIUS server (os-freeradius,
or a small FreeRADIUS config generated from our model with `rlm_rest` / `exec` calling our connector for
PAP, groups as reply attributes) for devices that need RADIUS (WiFi 802.1X, switches, VPN appliances). Only
PAP / EAP-TTLS-PAP would work with hashed passwords; MS-CHAP / PEAP would need reversible secrets per user
(opt-in field). Do it only when a RADIUS-server use case appears.

### Cross-cutting points

- **User -> IP mapping** (needed for any group in a policy): one identity service (daemon or configd + state
  file) with entries `{ip, mac?, user, groups, source (portal | captive | vpn | sso-agent | rsso | saml),
  expiry}`; pf tables per group referenced by policies with a User/group field (`<osp_grp_<name>>`), idle /
  hard timeout from Authentication Settings; VPN sessions add their tunnel address; the web filter portal
  already keeps grants per client (`ospx_state.py`) and becomes one producer.
- **Policy login prompt** (reference auth-on-demand): an unauthenticated client matching a policy with a
  User/group field gets redirected (pf rdr of 80/443 for clients not in any identity table) to a login page;
  the existing portal page can be reused. HTTPS redirect shows a certificate warning unless the page uses a
  trusted certificate (same as the reference).
- **GUI login and remote servers**: keep Local Database first in `webgui/authmode` so local administrators work
  when a server is down (stock tries in order); root on the console always works (does not use the list).
- **Lockout**: firewall user logins get their own failure counter (reference `auth-lockout-threshold`), not the
  admin `sshlockout` table, so wrong portal passwords never lock the admin GUI.
- **Migration**: web filter groups today reference stock groups by name (`auth_category_groups`,
  `override_groups`): migrate to our group names (create one group per used stock group, members = the stock
  group's non-admin users, password hashes copied, since both are PHP `password_hash`).
- **Security**: built-in users never get unix accounts or GUI sessions; secrets of remote servers (bind
  password, RADIUS secret) stay in the stock records; LDAPS / StartTLS with CA check by default.

## 4. SSO later

| Reference approach | What it does | Possible implementation on OPNsense / FreeBSD |
|---|---|---|
| Collector agent (Windows service on a domain member) | reads DC logon events, pushes user + IP + groups to the firewall | accept a feed from a small agent we write (or an existing open one) over TLS; or poll directly (next row) |
| Agentless DC polling | firewall reads the DC security log (4624 / 4768 events) over WMI / WinRM / SMB | no WMI / WinRM / impacket packages in the repository; options: Windows Event Forwarding (WEF) to a syslog collector on the firewall, or NXLog / Winlogbeat on the DC sending JSON to syslog-ng on the firewall; LDAP (`py313-ldap3`, installed) resolves groups |
| RADIUS accounting SSO (RSSO) | listens for Accounting-Start / Stop from NAS / VPN / WiFi controllers: Framed-IP + user + Class | small UDP 1813 listener (Python, shared secret per client) or FreeRADIUS (os-freeradius) with an `exec` / `rest` hook writing identities; straightforward |
| SAML (admin GUI, portal / VPN) | firewall as SP, IdP (Entra ID, Okta, ...) authenticates | no SAML library packaged; `xmlsec1` exists; PHP / Python SAML libraries would have to be vendored (php-saml / pysaml2); stock `Auth/SSOProviders` already adds SSO links to the GUI login page per service. OIDC is simpler (only HTTPS + JWT): consider OIDC first, SAML when required |
| Kerberos / NTLM for proxy | browser authenticates silently to the proxy | needs explicit proxy (407); `os-web-proxy-sso` (Squid + krb5) exists; our intercept proxy cannot do 407 |
| TACACS+ (admin auth) | admin login / authorisation | no library; protocol is small (TCP 49, MD5 obfuscation), a PHP connector (`Auth/Tacacs.php`) is feasible |

Design requirements so SSO is not blocked: groups must allow **external group names** as members (directory
group DNs / names from agent, RSSO Class, SAML attribute), identities must have a **source** field and
per-source timeouts, the policy User/group field matches pf tables filled by any source, and the auth service
must accept non-password logins (SAML / OIDC assertions) as a separate path.

## 5. Recommendation

**Option A**: our own built-in user database in config.xml (separate from administrators), groups with
remote members, stock LDAP / RADIUS connectors as remote servers, a dedicated authentication service for
firewall users, and an identity table feeding pf for policy User/group matching. Reasons: it maps the
reference 1:1, keeps every user and secret in the config (backups, HA sync, no extra daemon), stores only
hashes, keeps the admin GUI independent of any server, and the identity table is the same building block all
SSO sources need later. B moves complexity and a new daemon onto the firewall without matching the reference
and either needs reversible passwords (FreeRADIUS) or a separate database (OpenLDAP). A local RADIUS server
(C) stays an optional later feature for third-party devices.

Suggested order: (1) users / groups pages + connector + service, web filter portal switched to it with
migration; (2) LDAP / RADIUS server pages (reference style) and remote group members; (3) remote
administrators (match user / match all users in group -> profile); (4) identity table + policy User/group
field + login prompt; (5) guest groups; (6) SSO sources (RSSO first, then OIDC / SAML, then AD agent).

## 6. Decisions needed

- Option A (recommended), B or C?
- Built-in users in our own model (clean separation) or as stock `system/user` records with a marker (stock
  OpenVPN / captive portal "Local Database" keep working without changes, but admins and users mix)?
- Default `guest` user and `Guest-group` like the reference, or start empty (a default password-less guest is
  a risk; reference sets a password)?
- Remote group membership: evaluated live per login (no stub users) or synchronised into local stub users
  (stock "automatic user creation")?
- Policy User/group field and the identity table in scope now, or only portal / VPN use first?
- Login prompt for policies with users (redirect of HTTP / HTTPS to a login page): wanted, and which
  certificate?
- Remote administrators: both types (match one user, match all users of a group) and per-user profile from a
  server attribute?
- TACACS+ needed (own connector), or LDAP / RADIUS only?
- Two-factor for firewall users: TOTP only, or also e-mail codes?
- Guest management (generated accounts, expiry, print / e-mail) now or later?
- SSO priority order: RADIUS accounting, OIDC / SAML (admin GUI vs portal), AD logon events?
- Local RADIUS server for third-party devices (option C): wanted at all?
