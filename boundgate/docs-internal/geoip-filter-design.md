# Geo Blocking security profile

Request: "a geoblocking set of profiles that we can apply to a policy, but that also stops traffic from/to the
firewall itself, so geoblocking acts on VPNs also." Round 2 (user feedback): named "Geo Blocking"; no own blocked
traffic tab, the blocks show in Log & Report and on the Security dashboard; geo blocking of the traffic to the firewall
is chosen in Local-In (settings and Local-In policies), not on the profile.

The reference firewall has no geo profile: it uses geography address objects (`config firewall address`,
`set type geography`, `set country "CN"`) as source / destination of firewall policies and of Local-In
policies (`config firewall local-in-policy`: `intf`, `srcaddr`, `srcaddr-negate`, `dstaddr`, `action deny`, `service`,
`schedule`), plus `config system geoip-override`. Checked read only on the lab unit (the reference firewall OS 7.6.5); nothing changed
there. Geography addresses stay available; the profile makes the common case one setting.

## 1. Objects, pages, API

| Item | Value |
|---|---|
| Module | `PolicyGeo` (internal identifiers keep "geo" / "geoip": type `geoip`, field `geoip_profile`, `/ui/policy_geo/profile`) |
| Model | `//OPNsense/PolicyGeo` 1.0.1, `profiles.profile` (migration `M1_0_1`: a 1.0.0 profile with "this firewall" becomes the Local-In Geo Blocking setting) |
| Menu | Security Profiles > Geo Blocking (list + full page editor, `#new`, `#edit=`, `#clone=`) |
| Profile API | `/api/policy_geo/profiles/` search/get/add/set/del/toggle `_profile`, `list`, `apply`, `stats` (table sizes) |
| ACL | "Security Profiles: Geo Blocking" (admin profile area Security Profiles; read only users see list / editor without writes) |
| Firewall policy | field `geoip_profile`, PolicySecurity type `geoip` (flow allowed, proxy limited, deny hidden); editor row "Geo Blocking", list badge GEO |
| Local-In | page tabs "Local-In Policy" / "Settings" (the former gear slide-out); settings `general.geo_profile`, `geo_interfaces`, `geo_out`; Local-In policy field `geoip_profile` (ACCEPT only); API `/api/policy/local_in/geo` (profiles), `geo_check` (POST, read only) |

## 2. Profile fields

| Field | Values | Default |
|---|---|---|
| `enabled`, `name`, `description` | | on |
| `mode` | `block` Block-list (listed countries blocked) / `allow` Allow-list (only listed countries pass) | block |
| `countries` | ISO codes, country picker with flags, search, continent headings | |
| `direction` | `source` / `destination` / `both` (firewall policies; Local-In always checks the remote address) | source |
| `exceptions` | address objects and addresses, one per row, never blocked | |
| `log` | blocked connections logged (Log & Report, Security dashboard) | on |

Never blocked: private / special ranges (`10/8 172.16/12 192.168/16 100.64/10 169.254/16 127/8 0/8 224/4 240/4 ::1
fc00::/7 fe80::/10 ff00::/8`) and the exceptions. For traffic to the firewall also the "Never lock out" list
(Login lockout) and, for the Local-In setting, the networks connected to the selected interface.

Addresses without a country: the mode decides (Block-list: pass, Allow-list: blocked). The opposite needs a table of
every country (3.8 million networks with the lab's ipinfo database per profile); in practice "no country" is bogon
space, handled by "Block bogon networks".

## 3. Tables

Per enabled profile managed aliases `pol_gf_<id>` (geoip, the countries) and `pol_gfx_<id>` (network, never blocked
+ exceptions); `pol_gf_never` (the Never lock out list) while traffic to the firewall is geo blocked. `<id>` = first 8
hex digits of the profile uuid. Rules waiting for an empty table are left out (an empty Allow-list table would block
everything): the applies fill the tables first (alias updater, waits up to 45 s) and reload once more.

## 4. Firewall policies (anchor `ospolicy`)

Implicit DENY of the policy's own traffic from / to blocked countries, in front of its egress rules (inline anchors,
because pf can not AND the policy addresses, a country table and an exemption table on one side of a rule):

```
anchor "g<n>" out on <dstif> <af> <policy hosts> received-on <srcif> {
    anchor "gs<prof6><pol6>" from ! <pol_gfx_<id>> { block out log quick from <pol_gf_<id>> label "geo:<id>:<policy>" }
    anchor "gd<prof6><pol6>" to ! <pol_gfx_<id>>   { block out log quick to <pol_gf_<id>> ... }   # destination / both
}
```

Allow-list: `! <pol_gf_<id>>`. Proxy-based policies: the redirected web / DNS connections get the source check on the
tagged admission pass (destination check not possible after the redirect).

## 5. Traffic to and from the firewall: Local-In

- **Local-In settings** (Policy & Objects > Local-In Policy, page tab "Settings", section Geo Blocking; `#settings`): profile
  (default Off), interfaces (usually WAN), "Also connections from this firewall" (off). Own anchor `ospolicy_geo`
  at the head of the main ruleset, before `ospolicy` and `ospolicy_local`, so it is evaluated first and **also works
  while the Local-In policies are off**:
  ```
  anchor "l<id>_<if>" in on <dev> from ! (<dev>:network) to (self) {
      anchor "m" from ! <pol_gf_never> { anchor "gi<prof6>" from ! <pol_gfx_<id>> { block in log quick from <pol_gf_<id>> } }
  }
  anchor "o<id>_<if>" out on <dev> from (self) to ! (<dev>:network) user != squid { anchor "go<prof6>" to ! <pol_gfx_<id>> { block out ... } }
  ```
  The outbound check skips the web proxy's connections (`user != squid`): they carry clients' forwarded web traffic
  (proxy-based policies), decided by the firewall policies. Before (2026-12-01) proxied clients got the proxy error
  "(13) Permission denied" for every destination outside the Allow-list (e.g. security.ubuntu.com's SE addresses).
  Packets without a socket user (ICMP) still match.
  Covers everything addressed to the firewall on the interface: IPsec IKE / NAT-T / ESP, OpenVPN, WireGuard,
  GUI / SSH, DNS, NTP, ping. VPN clients from blocked countries are dropped before authentication.
- **Local-In policies** (ACCEPT): optional Geo Blocking profile, an inline anchor with the policy's match in front of
  it in `ospolicy_local` (`gi<prof6><pol6>`, Never lock out list exempt). Only while the Local-In policies are on.
- **Safety**: the setting is part of the Local-In section, so it is applied with the Local-In apply and its 60 s
  rollback timer (`policy_firewall` compiles the confirmed Local-In snapshot while changes are pending,
  `Filter::localInModel()`); the confirm refuses (-> rollback) when the session's address would be geo blocked; the
  settings slide-out shows whether the administrator's current address would be blocked; Never lock out list,
  interface networks and private ranges exempt; off by default, no interface pre-selected.
- Established connections are not cut (states). Inner VPN traffic: firewall policies of the tunnel interfaces.

## 6. Visibility (Log & Report, Security dashboard)

The filter log only reports the innermost anchor name of a logged rule (`0,0,gde0859703557d,0,vtnet1,match,block,...`),
so it is `g<kind><profile 6 hex>[<policy 6 hex>]` (`Filter::anchorName()`, max 15 characters). The collector
(`scripts/policylog/lib/geoblock.py`, `policylogd.on_filterlog()`) maps it to profile and policy:

- session (Forward / Local Traffic): denied, policy name of the firewall policy, "Local-In <seq>: <name>" or
  "Local-In: Geo Blocking", label `geo:<prof6>:<policy|kind>`, countries as usual, security summary;
- security event, category `geoip` ("Geo Blocking"), action block, signature "Blocked by Geo Blocking '<profile>':
  source|destination <CC> (to|from this firewall)", class = country, profile and policy, linked to the session;
- Security dashboard: KPI tile "Geo Blocking blocked", engine in the timeline and "Events by Engine and Action",
  widget "Geo Blocking" (tabs Countries with flags / Profiles), drill-down to the security events; "Denied Traffic by
  Country" includes the blocks.
- Profile list: table entries and Ref. only (no own blocked list).

## 7. Gaps

- Established states are not killed when a profile starts blocking.
- Destination check of proxied web traffic.
- Policy diagnostics (PolicyMatcher / Local-In matcher / Tracer) do not evaluate Geo Blocking.
- With Log & Report "local traffic" collection off, Local-In geo blocks are not recorded (as other local traffic).
- Unreferenced inline anchors of an earlier ruleset stay as empty anchor nodes until reboot (no rules, not evaluated).
- The Log & Report filter chip shows the raw category key ("Category is geoip").

## 8. Lab results, round 2 (2026-12-01)

| Test | Result |
|---|---|
| Firewall policy, Block-list AU, destination (Windows client -> 1.1.1.1 / 9.9.9.9 :443) | 1.1.1.1 blocked, 9.9.9.9 passes; log anchor `gde0859703557d` |
| Log & Report | security event Geo Blocking / Blocked / "destination AU" / profile "Lab test AU" / policy "Geo test (temporary)" / session; session: forward, deny, policy #139, country AU, summary |
| Security dashboard | KPI Geo Blocking 2, timeline + engines row, widget Geo Blocking: Australia 2 |
| Local-In setting (KP, opt1, outgoing on) + Local-In ACCEPT policy with KP | `ospolicy_geo` `l..._opt1` / `o..._opt1` with Never lock out level; `ospolicy_local` `gl1` with `gi<prof><pol>`; applied with rollback timer, confirm ok (own address: Never lock out list) |
| `geo_check` own address, profile on opt1 | not affected (arrives on WAN), reason never_lockout |
| Management | GUI / API via WAN and LAN fine after every apply |
| Cleanup | test policy, Local-In policy, setting and profiles removed (rollback-confirmed apply), no `pol_gf*` alias or rule left |

## 9. Round 1 results (before the rework, anchors were named gfs_/gfd_/gfi_/gfo_<id>)

Built as designed (module `PolicyGeo`; shared edits: `PolicyCompiler` `geoRules()` / `geoRedirect()`, `policy.inc`
`policy_firewall()` registers `ospolicy_geo` first, PolicySecurity matrix / engines / sources, `Policy.xml`
`geoip_profile`, `References` kinds `geoip` + provider `geoprofile`, policy editor row and list badge `GEO`).

| Test | Result |
|---|---|
| `pfctl -nf` of nested inline anchors with `received-on` / `tagged` | parses; the parent anchor lists an inline anchor as one rule (rule numbers / generations unchanged) |
| Tables | `pol_gf_<id>` AU 137,375 entries (IPv4 + IPv6), `pfctl -T test` 1.1.1.1 in, 9.9.9.9 not; `pol_gfx_<id>` 13 entries |
| Anchor order | `ospolicy_geo`, `ospolicy`, `ospolicy_local` at the head of the main ruleset |
| Policy, Block-list AU, destination (Windows client -> 1.1.1.1 / 9.9.9.9 :443) | 1.1.1.1 blocked, 9.9.9.9 passes; counters `geo:<id>:<policy>` 5 packets; Blocked Traffic: AU, tcp/443, 1.1.1.1 |
| Exception 1.1.1.1 | passes |
| Allow-list AU, both sides | 1.1.1.1 passes (private source exempt), 9.9.9.9 blocked |
| Block-list GB, source, IPv6 (client 2001:db8:...::178 = GB -> 2606:4700:4700::1111) | blocked and logged as GB; IPv4 from the private address passes |
| This firewall on opt1 (OVHWAN), Block-list KP, in + out | `l<id>_opt1` / `o<id>_opt1` loaded, `pol_gf_never` = 4 entries (Never lock out list), anchors evaluated; management via WAN and LAN fine after every apply |
| Admin check (our address, Block-list GB on WAN) | affected, not blocked: reason `never_lockout` |
| Delete a profile in use | refused, names the policy |
| Cleanup | test policy and profiles removed, no `pol_gf*` alias or anchor rule left |

Finding: the filter log prints only the innermost anchor name (`0,0,d,0,vtnet1,match,block,...`) and no
ridentifier for anchor rules, hence the `gf[sdio]_<id>` anchor names.
