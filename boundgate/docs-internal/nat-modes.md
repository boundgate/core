# NAT modes: central SNAT and policy-based NAT

Research on the reference firewall (version 7.6, lab VM at 192.0.2.254) and its public documentation,
and how the os-policy engine implements both modes.

Observed live on 2026-11-29. The reference box was switched from central NAT to policy-based NAT and
back with the user's permission. We created temporary objects (`zz-pool`, `zz-pool6`, `zz-vip`), put
references into policies 1 and 2, then removed everything. The original configuration (central NAT on,
central SNAT entry 1 `demo-snat`, policies 1 to 3, no VIPs or pools) was restored and checked with a diff
against a dump taken beforehand.
Screenshots: `vm/shots/ref-nat-central*`, `ref-nat-policy*`, `ref-nat-switch`, `ref-nat-settings2`,
`ref-implicit4`, `ref-deny`.

## 1. The switch

| | Reference |
|---|---|
| GUI | System > Settings > *System Operation Settings*: **Central SNAT** switch (next to "NGFW mode" and "Virtual Domains"), Apply at the bottom of the page |
| CLI | `config system settings` / `set central-nat enable\|disable` / `end` |
| Default | disabled (policy-based NAT) on a new box; the lab box ran with central NAT |

## 2. What is shown or hidden per mode

### Menu: Policy & Objects

| Entry | Central NAT | Policy-based NAT |
|---|---|---|
| Central SNAT | shown (after Firewall Policy) | **hidden** |
| Virtual IP page | named **"DNAT & Virtual IPs"** | named **"Virtual IPs"** |
| IP Pools | shown | shown |
| Protocol Options | shown | shown |

The other entries, including Firewall Policy, Local-In, Addresses and Services, are the same in both modes.

### Firewall policy list

| Column | Central NAT | Policy-based NAT |
|---|---|---|
| NAT | present (empty: translation comes from Central SNAT) | present: "NAT" with a green check when the policy translates |
| IP Pool | absent | **present**: the pools of the policy (IPv4 and IPv6 pool listed separately) |

### Firewall policy editor, section "Firewall/Network Options"

Central NAT:

* Inspection mode (Flow-based / Proxy-based).
* An info box: *"Central NAT is enabled so NAT settings from matching Central SNAT policies will be applied."*,
  with a link to the Central SNAT page.
* **NAT46 / NAT64** switch, the only NAT option left.
* Protocol options.

Policy-based NAT (new policy: NAT **on** by default):

* **NAT** switch, followed by a segmented choice **NAT | NAT46 | NAT64**.
* **IP pool configuration**: **Use Outgoing Interface Address | Use Dynamic IP Pool**. With a dynamic pool,
  a pool picker appears for the IPv4 pool and the IPv6 pool.
* **Source port translation**: **Always | When port conflicts | Never** (7.6 wording; CLI `port-random`,
  `port-preserve`, `fixedport`). The default is *When port conflicts*.
* Protocol options.
* The policy also gets a **Type: Standard | ZTNA** row. That row is unrelated to NAT, but it is only
  shown in this mode.

With NAT46 selected, the IP pool row has only the pool picker (an IPv6 pool) and "Never" is disabled.

DENY policies have no NAT rows in either mode. They show one switch, **"Log violation traffic"**, in place
of the logging options of ACCEPT policies.

### CLI of a firewall policy

| Attribute | Central NAT | Policy-based NAT |
|---|---|---|
| `nat` | unknown (`set nat` is "ambiguous", only `nat46` / `nat64` exist) | `nat enable\|disable` |
| `ippool`, `poolname`, `poolname6` | unknown ("command parse error") | present |
| `port-preserve`, `fixedport`, `port-random` | hidden | present (with `nat enable`) |
| `nat46`, `nat64`, `natip`, `match-vip-only`, `rtp-nat` | present | present |

### Virtual IPs

| | Central NAT | Policy-based NAT |
|---|---|---|
| Page tabs | Virtual IP, Virtual IP Group, IPv6 Virtual IP, IPv6 Virtual IP Group | same |
| List columns | Name, Interface, Mapped From, Mapped To, **Status**, Hit Count, Ref. | Name, Interface, Mapped From, Mapped To, Hit Count, Ref. (no Status) |
| Editor | Name, Comments, Color, **Status** switch, then Network (Interface, Type Static NAT / FQDN, External IP address/range, Map to IPv4 / IPv6 address/range), Optional filters, Port Forwarding | the same without **Status** |
| Effect | every VIP with status enabled is applied on its own; policies match the **mapped (real) address**; a VIP can not be a policy destination | a VIP does nothing on its own; it is applied by the policies that name it as **destination** |

The CLI `config firewall vip` keeps `status` in both modes (default enable). `portforward enable` adds
`protocol`, `extport`, `mappedport` and `portmapping-type`.

### IP pools

The page is the same in both modes. It has tabs **IP Pool** / **IPv6 IP Pool**, the cards "IP Pool
Utilization" and "Top IP Pools by Assigned IPs", and the columns Name, External IP Range, Ref., Type and
ARP Reply. Pools are used by policies in policy-based mode and by Central SNAT entries in central mode.

Editor ("New Dynamic IP Pool"): Name, Comments, **Type** (Overload, One-to-One, Fixed Port Range, Port Block
Allocation), External IP Range, NAT64, ARP Reply. The type changes the remaining fields:

| Type | Fields (CLI) | Behaviour |
|---|---|---|
| overload (default) | startip, endip, arp-reply, arp-intf, associated-interface, nat64 | port translation, the external address is chosen by source address (source IP modulo pool size) |
| one-to-one | startip, endip, arp-reply, arp-intf, associated-interface | one external address per internal address, no port translation; the pool is exhausted when every address is taken |
| fixed-port-range | startip, endip, startport 5117, endport 65533, **source-startip, source-endip**, port-per-user, permit-any-host, session quotas | deterministic mapping: each internal address gets a fixed external address and port block |
| port-block-allocation | startip, endip, startport, endport, **block-size 128, num-blocks-per-user 8**, pba-timeout 30, pba-interim-log, permit-any-host, session quotas | ports are given in blocks on demand, with optional interim logging |

## 3. Switching

* **Central NAT on** is **refused** while any firewall policy uses a VIP as destination or an IP pool:
  * `Cannot enable central-nat with firewall policy using vip (id=2).` / `Command fail. Return code -651`
  * `Cannot enable central-nat with firewall policy using ippool (id=1).`

  Only the first offending policy is named. Plain `nat enable` on policies does not block the switch: the
  setting stays stored but is hidden and not applied. VIP and pool objects themselves may exist, they
  carry over.
* **Central NAT off** is always possible. The central SNAT entries are kept and hidden: they show up again
  when the mode is switched back. Policies keep the NAT settings they had before central NAT was enabled.
  In the lab, policy 1 came back with `nat enable` and port-preserve, policy 2 with `nat disable`. Policies
  created while central NAT was on have NAT disabled.
* In policy-based mode, a dual-stack policy (IPv4 and IPv6 addresses) that uses IP pools needs an IPv6
  pool as well: `Should set poolname6 when dstaddr6 set.`

## 4. IPv6

* Policy-based mode: the same NAT switch covers IPv6 (NAT66) for the policy's IPv6 addresses, with the
  outgoing interface address or an IPv6 IP pool (`poolname6`). NAT46 and NAT64 are choices of the same
  row and use VIP46/VIP64 objects or pools with NAT64.
* Central mode: central SNAT entries have type ipv4 / ipv6 / nat46 / nat64. The policy only keeps the
  NAT46 / NAT64 switch.
* NAT66, NPTv6, NAT64 and NAT46: see section 6.

## 5. os-policy implementation

| Reference | os-policy |
|---|---|
| System > Settings, "Central SNAT" switch | **System > Settings**, section System Operation Settings, "Central SNAT" switch (`/ui/policy/system_settings`, API `/api/policy/system_settings/{get,set}` and `/api/policy/nat/{get,set}`), stored as `OPNsense.Policy.Policy.general.nat_mode` = `policy` (default, like the reference) / `central`; configurations with policy settings but no stored mode (written before model 1.0.3) keep `central` (migration MP1_0_3, `NatObjects::mode()`) |
| Central SNAT menu hidden in policy mode | `Policy/Menu/Menu.php`: the entry is removed in policy mode. The rules are kept and not compiled. |
| "DNAT & Virtual IPs" / "Virtual IPs" | same names, page `/ui/policy/vip` (model `OPNsense.Policy.Vip`) |
| VIP status (central only) | `status`, shown and applied in central mode only |
| Central: VIPs apply on their own, policies use the mapped address | rdr rules for every enabled VIP at the head of the `ospolicy` anchor (`NatObjects::centralRdr()`); a VIP as policy destination is refused by validation |
| Policy mode: VIP as policy destination | the destination picker gets a "Virtual IPs" tab. Per ACCEPT policy, one rdr rule per incoming interface and source (`policyVipRules()`); the policy's own rules match the mapped address after translation. |
| NAT switch, outgoing interface address / dynamic IP pool | policy fields `nat`, `nat_pool` (`interface` / `pool`), `ippools`; compiled to `nat-to (<if>:0)` or the pool on the egress rule |
| Source port translation Always / When port conflicts / Never | `port_translation`. *Always* gives `port 1024:65535` (random); *Never* gives `static-port`. pf has no "keep the source port unless it is taken", so *When port conflicts* compiles like *Always* (see the test notes). |
| IP pool types | overload: the range, `round-robin sticky-address` (`source-hash` for a single network), ports as above. one-to-one: the same with `static-port` (pf does not limit the number of sources per pool). fixed-port-range: one rule per internal address (at most 256) with its own external address and port block, behind a `match ... tag pnat_<n>`; other sources fall back to the pool. **port block allocation: not supported**, because pf can not hand out port blocks on demand. The type is shown, and saving it is refused with an explanation. |
| ARP reply | IPv4 pool and VIP addresses in use that are not addresses of the firewall but lie in a connected network are published as proxy ARP entries (`arp -s <ip> auto pub only`, state in `/var/db/policy_proxyarp.json`) |
| Enabling central NAT refused while policies use VIPs / pools | `Policy::validateNatMode()`. Unlike the reference, **all** offending policies are listed, with the VIP and pool names. |
| Dual-stack policy with pools needs an IPv6 pool | the same check (`Policy::validateNat()`): one pool per IP version that the policy matches |
| Pool / VIP in use can not be deleted | API refuses deletion with the list of policies; a VIP used by policies can not be renamed |
| Policy list: NAT and IP Pool columns | policy mode: NAT (on/off) and IP Pool columns; central mode: the NAT column shows the matching Central SNAT rules (as before) |

Not implemented (gaps):

* Port block allocation (no pf equivalent).
* One-to-one pool exhaustion.
* VIP groups.
* `arp-intf` of pools (the associated interface is implemented, section 6).
* Hit counts of VIPs.
* VIP hairpin (LAN clients using the external address).

## 6. IPv6 NAT: NAT66, NPTv6, NAT64, NAT46

Built and lab-tested 2026-11-29 (unit test `boundgate/tests/nat6_compiler_test.php --pfctl`: 82 assertions, every
compiled anchor parsed by pfctl; reference checked by CLI with `abort`, nothing saved; screenshots
`vm/shots/nat6-ours*`, `vm/shots/nat6-ref`).

### 6.1 Reference (lab VM, 7.6.5)

| Object | Reference (verified) |
|---|---|
| IPv6 IP pool | `config firewall ippool6`: type **overload** (startip, endip, `nat46`) or **nptv6** (`internal-prefix`, `external-prefix`); GUI "New Dynamic IP Pool": Type Overload \| NPTv6, Internal prefix, External prefix |
| IPv4 IP pool | `nat64` (disable by default), `arp-reply`, `arp-intf`, `associated-interface` |
| IPv6 virtual IP | `nat66` / `nat64` (+ `add-nat64-route`, `embedded-ipv4-address`), `ndp-reply` |
| IPv4 virtual IP | `nat44` / `nat46` + `ipv6-mappedip` (+ `add-nat46-route`) |
| Central SNAT | `type ipv4` (orig-addr, dst-addr, `nat46`, nat-ippool) / `type ipv6` (orig-addr6, dst-addr6, `nat64`, nat-ippool6), `port-preserve` |
| Policy (central NAT) | `nat46` and `nat64` attributes (ours: one NAT46 / NAT64 choice) |
| DNS64 | `config system dns64`: status (disable), `dns64-prefix 64:ff9b::/96`, always-synthesize-aaaa-record |

### 6.1.1 Lab results (Windows client, central NAT)

| Test | Result |
|---|---|
| NAT66 many-to-one via WAN2 (central SNAT IPv6, outgoing interface address; policy route to WAN2) | source `2001:db8:e00:6a00::200` 4/4, ports translated; `(vtnet2:0)` picks the global address |
| NPTv6 via WAN2 (pool 2001:db8:0:5000::/64 -> 2001:db8:100:6a01::/64, associated interface WAN2) | source `2001:db8:100:6a01:1414:1212:5418:89e5` 3/3 (client host bits kept) |
| One-to-One (1:1) forms via WAN2 (central SNAT with the pool): single `...:89e5` -> `6a01::178`; range `...:89e3-...:89e8` -> `6a01::a0-::a5`; prefix /64 -> /64 | `6a01::178` 2/2; `6a01::a2` 2/2 (offset kept, misaligned range per address); `6a01:1414:1212:5418:89e5` 2/2 |
| SD-WAN zone, IPv6 per session over WAN1 + WAN2 (same SNAT rule on the zone) | 8/8: alternating native `2001:db8:...:89e5` (WAN1) / `2001:db8:100:6a01:...:89e5` (WAN2) |
| NAT64 (`64:ff9b::/96`, literal and with DNS64 on: api.ipify.org / ipv4.icanhazip.com AAAA synthesized) | server sees `203.0.113.2`; ping `64:ff9b::1.1.1.1` 2/2 -- **only with Shared forwarding off** (below) |

Findings on FreeBSD 15.1 / OPNsense 26.7:
* **Shared forwarding** (Firewall > Settings > Advanced, `net.pf.share_forward` / `share_forward6`, on by
  default) breaks af-to: the translated packet is handed to the forwarding path with a forward tag and dropped
  (NAT64: SYN out, replies never reach the LAN). With both sysctls at 0 NAT64 works. The compiler does not change
  the setting (it affects shaper / policy routing); NAT46 / NAT64 policies get the note `af_share_forward`.
* **route-to on an af-to rule** does not steer the translated packet (it left by the routing table / was lost even
  with shared forwarding off), so `PolicyCompiler::AFTO_ROUTE_TO` is false and NAT64 uses the outgoing interface
  holding the IPv4 default route (SD-WAN zone: the member with the default gateway). NAT64 via a non-default WAN
  is a gap.
* The NAT64 af-to rule loads with a table destination and with `af-to inet from (if:0)`.

### 6.2 pf facts used (FreeBSD 15.1)

* `af-to` only on inbound pass rules. The state translates both ways; `pf_route()` / `pf_route6()` forward the
  translated packet **without an outbound ruleset pass** (`skip_test` for `af != naf` with an inbound state), so
  egress rules and the implicit deny never see it.
* route-to with `af-to`: accepted by pfctl but did not steer the packet in the lab (see 6.1.1); NAT46 ignores it
  in the source as well.
* An af-to rule does not translate when a legacy nat / rdr rule already matched the packet.
* For 6 -> 4 without an explicit `to`, the IPv4 server is extracted with the prefix length of the rule's
  destination network: `to 64:ff9b::/96` works, a single embedded host (/128) does not, so hosts get an explicit
  `to <IPv4>` and narrower embedded networks go through a table (the rule's destination has no mask then; to
  verify on the box).
* NPTv6 style mapping: `nat-to <prefix> bitmask static-port` keeps the host bits (stateful).
* `(if:0)` for IPv6 picks the global address (lab: `2001:db8:e00:6a00::200` on WAN2).

### 6.3 Model

| Model | Field | Meaning |
|---|---|---|
| IpPool | `type` + `nptv6` | IPv6 pools are Overload or **One-to-One (1:1)** (stored value `nptv6`, the reference's "NPTv6" type, renamed in the GUI). `internal_prefix` -> `external_prefix` each an address, a range "a-b" or a network, of equal size, mapped by position: ::178 -> ::178, ::10-::20 -> ::110-::120, /64 -> /64 (host bits kept). Cut into the largest blocks aligned on both sides (`NatObjects::nptBlocks()`), one `nat-to <block> bitmask static-port` (or `nat-to <address>`) each, at most 1024 blocks (refused beyond); startip / endip are required for the other types only |
| IpPool | `interface` (associated interface) | the pool translates only towards this outgoing interface (one pool per SD-WAN member) |
| IpPool | `nat64` (IPv4), `nat46` (IPv6) | source of NAT64 / NAT46 policies; an IPv6 /96 range embeds the IPv4 client (RFC 6052) |
| Vip | `extip` / `mappedip` may be networks of the same length | prefix to prefix rdr with `bitmask` (inbound side of NPTv6) |
| Vip | `mappedip_alt` | mapping to the other IP version (VIP46 / VIP64), used by NAT46 / NAT64 policies only; `mappedip` is optional when it is set |
| CentralSnat | `af_translate` | IPv4 rule: NAT46, IPv6 rule: NAT64; gives the source of NAT46 / NAT64 policies, not a classification rule |
| CentralSnat | mode `ippool` + `ippool` | IP pool object as translation (fixed port range and NPTv6 included) |
| CentralSnat | poolopts `bitmask` | network target as prefix translation |
| Policy | `nat_af` = nat46 / nat64 | policy-based NAT: the NAT \| NAT46 \| NAT64 choice under the NAT switch; central NAT: the policy's NAT46 / NAT64 choice |

The NAT64 prefix is the DNS64 prefix of the DNS service (Network > DNS, `dns64prefix`), else of the resolver,
else 64:ff9b::/96 (lengths 32, 40, 48, 56, 64, 96). DNS64 itself is the existing switch of the DNS service.

### 6.4 Compilation

```
# NAT66 many to one (policy-based NAT, outgoing interface address; central: tagged snat_<n> variant)
pass out quick on vtnet2 inet6 from any to any received-on vtnet0 nat-to (vtnet2:0) port 1024:65535 keep state label "<uuid>"

# NPTv6 pool bound to WAN2 (policy-based); towards WAN1 the IPv6 traffic stays untranslated
match out on vtnet2 inet6 from any to any received-on vtnet0 tag pnat_1
pass out quick on vtnet2 inet6 from 2001:db8:0:5000::/64 to any received-on vtnet0 tagged pnat_1 nat-to 2001:db8:100:6a01::/64 bitmask static-port keep state label "<uuid>"
pass out quick on vtnet1 inet6 from any to any received-on vtnet0 keep state label "<uuid>"

# central SNAT with an IP pool object of per source translations: refined tag after the rule's classification
match out on vtnet2 inet6 from any to any received-on vtnet0 tag snat_1 label "<snat uuid>"
match out inet6 from 2001:db8:0:5000::/64 tagged snat_1 tag snat_1_1 label "<snat uuid>"
pass out quick on vtnet2 inet6 from any to any received-on vtnet0 tagged snat_1_1 nat-to 2001:db8:100:6a01::/64 bitmask static-port keep state label "<uuid>"

# inbound side: virtual IP prefix to prefix, used by a policy (policy-based NAT) or on its own (central NAT)
rdr on vtnet2 inet6 from any to 2001:db8:100:6a01::/64 -> 2001:db8:0:5000::/64 bitmask

# NAT64 (admission rule, no egress rule; earlier DENY policies repeated as inbound blocks in front)
block in quick on vtnet0 inet6 from 2001:db8:0:5000::66 to 64:ff9b::/96 tagged pin_lan label "<deny uuid>"
pass in quick on vtnet0 inet6 from any to 64:ff9b::/96 tagged pin_lan tag pin_lan keep state af-to inet from (vtnet1:0) label "admit:<uuid>"
pass in quick on vtnet0 inet6 from any to 64:ff9b::101:101 tagged pin_lan tag pin_lan keep state af-to inet from (vtnet1:0) to 1.1.1.1 label "admit:<uuid>"

# NAT46 with a VIP46 (IPv4 198.51.100.83 -> IPv6 server), IPv6 /96 pool embedding the client
pass in quick on vtnet2 inet from any to 198.51.100.83 tagged pin_opt1 tag pin_opt1 keep state af-to inet6 from 2001:db8:0:5000:46::/96 to 2001:db8:0:5000::80 label "admit:<uuid>"
```

* Policy-based NAT: pools are chosen per IP version and outgoing interface: the pool bound to the interface, else
  the pool without associated interface, else (all pools of that version bound to other interfaces) no
  translation. Validation: at most one pool per IP version and associated interface.
* Central NAT: a rule whose IP pool has an associated interface classifies only on that interface, so on the
  other members of an SD-WAN zone the next rule applies (e.g. "No NAT" for native IPv6 on WAN1).
* SD-WAN: zones expand to their members before any of this, so a zone policy steering IPv6 to WAN2 gets WAN2's
  translation (member address, or the pool bound to WAN2) and WAN1's on WAN1. NAT64 / NAT46 use one outgoing
  interface (NAT64 with a zone: the member with the IPv4 default gateway) because af-to has a single source per rule
  and the translated packet follows the routing table.
* NAT64 / NAT46 policies: no security profiles (no divert / redirect after af-to), no SD-WAN steering, no policy
  routes, no internet services; counters on the `admit:<uuid>` admission rules.
* NAT mode switch: virtual IPs of NAT46 / NAT64 policies (with a mapping to the other version) do not block central
  NAT.

### 6.5 One-to-One (1:1) / NPTv6 here vs RFC 6296

| | RFC 6296 NPTv6 | os-policy One-to-One (1:1) pool |
|---|---|---|
| state | stateless, per packet | stateful (pf state per session) |
| checksum | checksum neutral (one 16-bit word of the address adjusted) | host bits kept unchanged, transport checksums recomputed |
| direction | both directions, inbound sessions work without extra rules | only sessions from the inside; inbound needs a virtual IP (prefix to prefix) and a policy |
| ports | unchanged | unchanged (`static-port`) |
| sizes | prefixes of any length, the adjustment word must be outside the prefix | address, range or network, both sides of the same size, mapped by offset |

### 6.6 Open

* NAT46 / NAT64 need Shared forwarding off (kernel); a policy note says so, the setting is not changed automatically.
* NAT64 / NAT46 over a WAN that does not hold the default route (route-to does not steer af-to), several outgoing
  interfaces, SD-WAN steering of NAT64. NAT46 was only unit / parse tested, not with traffic.
* PREF64 in router advertisements (RFC 8781): router advertisements are sent by dnsmasq (PolicyNet), which has no
  PREF64 option; the stock radvd has `nat64prefix` but does not run on dnsmasq-managed interfaces. Not done.
* NDP proxy for external IPv6 addresses / prefixes that are on-link on the WAN (reference `ndp-reply`); the lab's
  external prefixes are routed to the firewall.
* The reference central-mode policy has separate `nat46` / `nat64` switches, ours one choice.
* The policy lookup / traffic test tools do not model af-to.
