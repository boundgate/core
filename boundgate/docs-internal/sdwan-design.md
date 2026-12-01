# SD-WAN (design, internal)

Status: phase 1 built and lab tested (model, API, pages, gateways, prober, monitor, compiler integration,
failover); see section 7 for what was built and where it deviates from this design. Target: os-policy on OPNsense 26.7.10 / FreeBSD 15.1 (pf).
Menu: **Network > SD-WAN** with the tabs **SD-WAN Zones**, **SD-WAN Rules**, **Performance SLAs** (plus
monitor data inside those tabs and a dashboard widget), like the reference firewall.

Screenshots of the reference firewall (7.6.5, SD-WAN disabled there, dialogs opened and cancelled, nothing
saved): `vm/shots/sdwan-ref/`. CLI attribute dumps (`get` on new, aborted entries): `vm/shots/sdwan-ref/sdwan-cli-*.txt`.

---

## 1. Reference behaviour

### 1.1 Zones and members

- A **zone** is a named group of member interfaces; factory zone `SD-WAN` (always present). The zone
  is what policies, static routes and central SNAT reference as an interface. Zone dialog: Name, Interface
  members (`05-zone-dialog.png`). CLI extras per zone: `service-sla-tie-break` (cfg-order), `minimum-sla-meet-members`.
- **Members** (`04-member-dialog.png`, CLI `sdwan-cli-defaults.txt`): `seq-num`, `interface`, `zone`, `gateway`
  (0.0.0.0 = learnt from DHCP/PPPoE), `gateway6`, `source`/`source6`/`preferred-source`, `cost` (0..),
  `priority` / `priority6` (route priority, IPv6 default 1024), `priority-in-sla` / `priority-out-sla`,
  `status`, `comment`. GUI: Interface, SD-WAN Zone, Gateway, IPv6 Gateway, Cost, Fallback priority
  (Default / Specify), Status.
- Depending on the implicit load-balance mode (`sdwan-cli-lb.txt`) a member also has `weight` (weight-based),
  `volume-ratio` (measured-volume-based); spillover thresholds live on the *interface*
  (`spillover-threshold`, `ingress-spillover-threshold` in kbit/s, usage-based); the interface also carries
  `estimated-upstream/downstream-bandwidth`, `measured-*-bandwidth`, `monitor-bandwidth` (used by the
  bandwidth quality criteria).
- An interface can only become a member when nothing else references it (policies, routes); afterwards
  policies reference the zone, not the member.
- Zone list (`02-zones-list.png`): Interface (zone row, members nested below), Gateway, IPv6 Gateway, Cost,
  Download, Upload. Create new is a split menu: SD-WAN Member / SD-WAN Zone (`03-zones-create-menu.png`).
  The first visit shows a "SD-WAN Setup" dialog (wizard needs a licence, "Configure SD-WAN manually"
  otherwise, `01-setup-dialog.png`).
- Static route to the zone: `config router static / set sdwan-zone "sdwan"` creates one route per
  member (ECMP); the default route normally points to the zone. Without a matching SD-WAN rule, sessions follow
  this ECMP route = the **implicit rule** (`06-rules-list-implicit.png`: "Implicit (sd-wan)", all/all, members
  any, Criteria "Source IP", all SLAs listed).

### 1.2 Implicit rule / load balancing (global `load-balance-mode`)

| Mode (CLI) | GUI | Behaviour |
|---|---|---|
| `source-ip-based` (default) | Source IP | hash of the source address, a client stays on one member |
| `weight-based` | Sessions | sessions distributed by member `weight` |
| `usage-based` | Spillover | first member until its `spillover-threshold` (kbit/s) is exceeded, then the next |
| `source-dest-ip-based` | Source-Destination IP | hash of source + destination |
| `measured-volume-based` | Volume | new sessions to the member furthest below its `volume-ratio` share of traffic |

### 1.3 Performance SLAs (health checks)

List (`10-sla-list.png`): Name, Detect Server, Protocol, Latency, Packet Loss, Jitter (live values per member
when SLA is running; selecting one shows charts). Factory checks: Default_DNS (system DNS servers, DNS),
Default_Gmail (ping), Default_Google Search / Default_Office_365 / Default_the reference vendor's service-like (HTTPS, 120 s).

Dialog (`11-sla-dialog.png`): Name, IP Version, Probe mode (Active / Passive / Prefer Passive), Protocol
(Ping / HTTP / DNS in the GUI), Server (up to two), Participants (All SD-WAN Members / Specify),
**SLA Target** toggle (list of targets: latency ms, jitter ms, packet loss %), **Link Status**: Check interval
(ms, default 500), Failures before inactive (5), Restore link after (5 checks), **Actions when Inactive**:
Update static route (on: the member's routes are withdrawn while dead).

CLI (`sdwan-cli-defaults2.txt`, `sdwan-cli-hc.txt`):
- protocols: `ping`, `tcp-echo`, `udp-echo`, `http`, `https`, `twamp`, `dns`, `tcp-connect`, `ftp`;
  per protocol: `port`, `http-get` (/), `http-agent`, `http-match` (expected content), `dns-request-domain`,
  `dns-match-ip`, `system-dns`, `quality-measured-method` (tcp-connect: half-open / full), `security-mode` +
  `password` (twamp), `ftp-mode`, `ftp-file`;
- `interval` / `probe-timeout` (ms), `failtime`, `recoverytime`, `probe-count` (30, samples averaged),
  `diffservcode` (DSCP of probes), `probe-packets`, `detect-mode` (active / passive / prefer-passive: measure
  real traffic TCP RTT instead of probes), `source`, `members`, `vrf`;
- `update-static-route`, `update-cascade-interface` (bring a dependent interface down);
- per SLA target (`config sla / edit <id>`): `link-cost-factor` (latency jitter packet-loss mos remote),
  `latency-threshold` (ms), `jitter-threshold` (ms), `packetloss-threshold` (%), `mos-threshold`,
  `priority-in-sla` / `priority-out-sla`; `mos-codec` (g711, g722, g729);
- logging: `sla-fail-log-period`, `sla-pass-log-period` (periodic SLA logs, 0 = state changes only),
  `threshold-warning-*` / `threshold-alert-*` (latency, jitter, packet loss);
- weights for a custom quality profile (`packet-loss-weight`, `latency-weight`, `jitter-weight`,
  `bandwidth-weight`), `embed-measured-health`, `sla-id-redistribute` (routing protocols, out of scope).

Measurement: latency = mean RTT over the last `probe-count` probes, jitter = mean absolute difference of
consecutive RTTs, packet loss = lost / sent over the window. Link dead after `failtime` consecutive failures,
alive after `recoverytime` consecutive successes. With `update-static-route` a dead member's routes are removed,
so ECMP / implicit rule skips it.

### 1.4 SD-WAN rules ("service rules")

List (`06-rules-list-implicit.png`): ID, Name, Source, Destination, Members, Criteria, Performance SLA,
Protocol, Status; drag to reorder; "SD-WAN routes" view; implicit rule last (only Edit is offered, Clone /
Set Status / Delete are disabled, `12-implicit-rule-actions.png`; Edit changes the algorithm). First matching rule wins; evaluated when the session is created (route lookup of the first packet),
*before* the firewall policy lookup (the policy is looked up with the selected member's zone as outgoing interface).

Rule dialog (`07-rule-manual.png`, `08-rule-best-quality.png`, `09-rule-lowest-cost.png`; CLI `sdwan-cli-modes.txt`):
- Name, Status, Comment, IP version (IPv4 / IPv6);
- **Source**: Address, User group (CLI also `users`, `input-device` + negate, `input-zone`, `src-negate`);
- **Destination**: Address, Internet service (CLI: `internet-service-name`, `-group`, `-custom`, `-custom-group`,
  `-app-ctrl` (applications), `-app-ctrl-category`); CLI also `protocol`, `start-port`/`end-port`,
  `start-src-port`/`end-src-port`, `dst-negate`, `tos` + `tos-mask`;
- **Outgoing interfaces**, strategy (CLI `mode`):
  - **Manual** (`manual`): Interface preference (ordered members), Zone preference; first alive member in order;
  - **Best quality** (`priority`): + Measured SLA (one health check), Quality criteria (`link-cost-factor`:
    latency, jitter, packet-loss, downstream / upstream / bi-directional bandwidth, custom profile),
    `link-cost-threshold` (%, default 10, hysteresis before switching), `hold-down-time`;
  - **Lowest cost (SLA)** (`sla`): + Required SLA target(s) (health check + target id); among members meeting
    the targets pick by `tie-break` (zone / cfg-order / fib-best-match / input-device) and cost; when none meets
    the SLA, the first alive member in preference order; `minimum-sla-meet-members`, `zone-mode`,
    `sla-compare-method`, `sla-stickiness` (keep sessions on a member that still meets SLA);
  - **Load balancing** toggle on Lowest cost = the former "Maximize bandwidth": spread sessions over all members
    that meet the SLA (`load-balance enable`, algorithm from the zone / global mode);
- Forward DSCP / Reverse DSCP (mark traffic of the rule), `gateway` (also require a gateway route), `default`
  (use the rule even without a matching route), `passive-measurement`.

Application-based rules: the application is only known after a few packets. The reference keeps an
**application cache** (destination IP, port, protocol -> application, learned from identified sessions); later
sessions to a cached destination match the application rule at their first packet, the first session of an
unknown destination goes by the next matching rule / implicit rule. Internet-service (address database) rules
match at the first packet.

### 1.5 Failover and sessions

- A session keeps its member for its lifetime while the member is alive (route cached in the session).
- Member dead (health check `failtime`) with `update-static-route`: its routes are withdrawn; non-NAT sessions
  are re-routed at the next packet; SNATed sessions keep the old member unless `snat-route-change` (system
  setting) is enabled (they would need a new source address anyway); clients reconnect.
- Recovery after `recoverytime` good probes; new sessions return to the preferred member; existing sessions stay
  (`sla-stickiness` for SLA rules).
- Best quality switches only when the new best is better by `link-cost-threshold` %.

### 1.6 Monitoring and logs

- Zones tab with members: per-member Download / Upload columns, and charts (bandwidth, volume, sessions per
  member) above the table once members exist; Performance SLAs tab: per member latency / jitter / packet loss
  (coloured by SLA target met / missed), chart over time for the selected check.
- Dashboard widget "SD-WAN" (Latency / Jitter totals, `00-dashboard-widget.png`), monitor views per rule
  (selected member, "SD-WAN routes").
- Event log, SD-WAN subtype: health check member status changed (alive <-> dead with latency, jitter, loss),
  SLA status changes (pass <-> fail per target), service (rule) member changes ("member changed from X to Y"),
  periodic SLA logs (`sla-*-log-period`), threshold warnings / alerts. Forward traffic logs carry the SD-WAN
  rule and the quality of the chosen member.
- CLI diagnostics: `diagnose sys sdwan member | health-check | service | intf-sla-log | sla-log`.

### 1.7 Interplay

- **Policies**: the zone is an interface (src or dst) in firewall policies; members do not appear individually.
- **NAT**: SNAT to the outgoing interface address = the *member's* address (per member); central SNAT entries
  reference the zone as outgoing interface; IP pools per member through the pool's own logic.
- **IPv6**: members have `gateway6`, health checks and rules have an IPv6 address mode; same logic per family.
- **Locally originated traffic** (management, DNS, updates) follows the routing table (ECMP to the zone).

---

## 2. What pf / OPNsense offers (verified on the lab firewall, `pfctl -nf` parse tests, no load)

| Need | pf / OPNsense | Notes |
|---|---|---|
| choose the egress at the first packet | `route-to` on the **pass** rule creating the state | the state keeps the route: per session stickiness for free |
| route-to on `match` rules | **not allowed** on FreeBSD 15.1 ("route-to ... must not be used on match rules") | steering must sit on the admission pass rules |
| pool over several members | `route-to { (if1 gw1), (if2 gw2) } round-robin [sticky-address]` | lists across interfaces **only round-robin** ("r.route.opts must be PF_POOL_ROUNDROBIN"); `source-hash` / `random` only with one interface + table |
| weights | repeat an entry (stock gateway groups do this) or `probability N%` rule chains | |
| source-IP stickiness | `sticky-address` (src nodes, `set timeout src.track`) | = source-ip-based |
| source+destination hash | no pool type; kernel ROUTE_MPATH (`net.route.multipath`, currently 0) hashes flows but is per-packet routing, not per state | not in MVP |
| AND of policy and SD-WAN rule criteria | pf has one from/to per rule and **one tag**; anchors with criteria give AND: `anchor "x" in on vtnet0 inet from <A> to any tagged pin_lan { pass in quick route-to ... }` (parses) | quick inside an anchor ends the whole evaluation (pf.conf ANCHORS) |
| replace steering without touching states | load only a sub-anchor: `pfctl -a ospolicy/sdw_... -f -` | states keep their route-to |
| end sessions of a dead member | `pfctl -k gateway -k <gw>` (stock "filter kill gateway_states", `monitor_killstates`) | |
| gateway monitoring | dpinger 3.7: ICMP only, one target per gateway, reports avg RTT, RTT stddev, loss; alarms on latency / loss only; gateway_watcher + gateway groups (tiers 1-5, trigger down / loss / latency / both, pool round-robin(+sticky)) | no jitter (stddev is only a proxy), no HTTP / DNS / TCP probes, one monitor IP per gateway with a host route through it, no SLA targets per rule |
| probes per member | bind the probe socket to the member address; stock "force gw" rule `pass out route-to (if gw) from (if)` sends it via the member | dpinger adds host routes for monitor IPs, two members probing the same server would conflict: do not use dpinger for members |
| impairment for tests | dummynet + ipfw are loaded on the lab box (shaper) | |
| NAT per member | egress rules run per actual outgoing interface (route-to re-runs pf out on the new interface), `nat-to (if)` | |
| IPv6 | route-to inet6 lists, NAT66 (`nat-to`) and prefix translation (`binat-to`, NPTv6 page) | |

---

## 3. Design

### 3.1 Concepts

- **Zone** = virtual interface for policies, central SNAT, policy NAT and static routes. Offered by
  `PolicyInterfaceField` as an extra option (like `any`), key `sdwan:<zone name>` (no clash with lan/wan/optN/groups).
  An interface that is a member may not be selected elsewhere in policies / SNAT (validation), mirroring the reference.
- **Member** = interface + gateway (IPv4 and/or IPv6). Gateway "dynamic" (default) = the interface's stock gateway
  (`Gateways::getInterfaceGateway()`, DHCP / PPPoE learnt) or an explicit stock gateway item / IP.
- **Performance SLA** = probes run by our daemon `policy_sdwand` (not dpinger) per (check, member).
- **SD-WAN rule** = ordered steering rule; strategy manual / best quality / lowest cost (+ load balancing).
- **Implicit rule** = last rule per zone, load balance over alive members.
- Decision at the first packet, kept in the pf state.

### 3.2 Model `//OPNsense/PolicySdwan` (new module `PolicySdwan`)

```
general:    enabled, load_balance (source_ip | session | spillover | volume), log_sla_fail_period,
            log_sla_pass_period, kill_states_on_dead (Y), sticky_timeout (src.track seconds)
zones/zone: name (unique, SD-WAN factory), comments
members/member: enabled, sequence, interface (InterfaceField, unique), zone (relation),
            gateway (dynamic | gateway item | IP), gateway6 (same), cost (0..4294967295), priority (1..65535,
            fallback order), weight (1..255), volume_ratio (1..255), spillover_up / spillover_down (kbit/s, 0 = off),
            est_up / est_down (kbit/s, for bandwidth criteria), comments
healthchecks/check: name, family (inet|inet6), mode (active; later passive), protocol (ping | http | https | dns |
            tcp-connect; later tcp-echo, udp-echo, twamp), servers (1-2, host / IP; "system DNS" for dns),
            port, http_path, http_agent, http_match, dns_domain, dns_match_ip, members (empty = all), interval_ms
            (500), timeout_ms, failtime (5), recoverytime (5), probe_count (30), dscp, update_routes (Y),
            sla targets (list: id, latency_ms, jitter_ms, loss_pct, [mos]), warn/alert thresholds
rules/rule: enabled, sequence, name, family, srcintf (input interfaces, empty = any), source (+negate),
            users/groups (when user identification exists), destination (+negate), services (protocol/ports,
            same ServiceResolver as policies), isdb (internet services, PolicyIsdb), applications (phase 2),
            tos/tos_mask, strategy (manual | best_quality | lowest_cost), load_balance (bool, lowest_cost only),
            members (ordered preference), zones (preference), healthcheck (best quality), quality
            (latency | jitter | loss | bw_in | bw_out | bw_bi), cost_threshold_pct (10), sla (list of check:target),
            tie_break (cost | order), hold_down_s, sla_stickiness, comments
```

Separate model (not inside `Policy.xml`) so the policy engine keeps loading when the module is absent
(same pattern as PolicyIsdb / security profile modules, see `Policy::isdbAvailable()`).

### 3.3 Pages (`/ui/policy_sdwan/...`, Network > SD-WAN)

Same look as our other pages (slate theme, slide-in editors, right info pane).
- **SD-WAN Zones**: tree table zone -> members; columns Interface, Gateway, IPv6 Gateway, Cost, Status
  (alive / dead / SLA badge), Download, Upload, Sessions; Create new split button (SD-WAN Member / SD-WAN Zone);
  above the table three charts (Bandwidth, Volume, Sessions per member) with time range.
- **SD-WAN Rules**: ID, Name, Source, Destination, Members (with the currently selected member highlighted),
  Criteria, Performance SLA, Protocol, Status, hit count; drag reorder; implicit rule row (edit = algorithm);
  "SD-WAN routes" button = current decision per rule / member.
- **Performance SLAs**: Name, Detect Server, Protocol, Latency, Packet Loss, Jitter (per member chips, red when
  the target is missed); selecting a row shows the latency / jitter / loss charts per member.
- Dashboard widget "SD-WAN" (latency / jitter / loss per member, member status).
- Policy and SNAT editors: the zone appears in the interface pickers; Static routes (stock Routing page, or our
  own routes page if we add one) get "SD-WAN zone" as target.

API: `/api/policy_sdwan/{zones,members,checks,rules}/{search,get,set,add,del,toggle}`, `service/{reconfigure,status}`,
`monitor/{members,checks,rules,history}`.

### 3.4 Compiler changes (`PolicyCompiler`, new `SdwanCompiler`)

1. **Interface expansion**: `expandInterfaces()` maps `sdwan:<zone>` to the member interface keys (alive or not:
   egress rules must exist for every member, a member that comes back must not need a recompile).
   Egress rules (`out on <member> received-on <src>`) and SNAT (`nat-to (<member>)`, central SNAT rules with
   the zone as dstintf expanded per member) follow automatically; route-to re-runs pf's out pass on the member.
2. **Admission of policies whose dstintf contains a zone** (ACCEPT only). Today the admission pass carries
   `route-to` when the policy has a gateway, else `reply-to`. For zone policies it becomes an anchor call gated
   by the policy criteria, the decision lives in a sub-anchor:
   ```
   # in ospolicy, at the policy's position
   anchor "sdw_<n>" in on vtnet0 inet <policy hosts/ports> tagged pin_lan
   # ospolicy/sdw_<n>, one rule per applicable SD-WAN rule (same zone, input interface, family), in order
   pass in quick on vtnet0 route-to (vtnet1 203.0.113.254) inet proto tcp from <rule src> to <__isdb_x> port 443 tagged pin_lan tag pin_lan keep state label "admit:<policy uuid>"
   pass in quick on vtnet0 route-to { (vtnet1 gw1), (vtnet2 gw2) } round-robin sticky-address inet tagged pin_lan tag pin_lan keep state label "admit:<uuid>"   # implicit
   ```
   The anchor rule ANDs the policy's match with the SD-WAN rule's match (pf rules have one from/to and one tag,
   and route-to can not sit on match rules). Divert-to (flow IPS) and the redirect variants stay on the same pass
   rules as today. The implicit rule always closes the sub-anchor, so every packet entering it is decided there.
3. **Routing scope**: a zone policy must only steer traffic the routing table would send to the zone (a
   "LAN -> zone, all" policy must not hijack LAN -> DMZ / VPN traffic). The anchor call gets
   `to ! <__sdwan_local>`: a table of every prefix routed to a non-member interface (connected networks, static,
   VPN and dynamic routes, own addresses), kept current by the daemon from the routing socket. Traffic to those
   prefixes falls through to the next policy as today.
4. **Selection per rule** (computed from the daemon's state file `/var/run/policy_sdwan.json`):
   - manual: first alive member of the preference list (all dead: the list unchanged, route by table = blackhole
     avoided by falling back to the implicit pool of alive members);
   - best quality: best member of the measured check by the criterion, switching only when better by
     `cost_threshold_pct` and after `hold_down_s`;
   - lowest cost: members meeting all required targets, ordered by cost then preference (tie_break); none: first
     alive in preference order; with load_balance: pool of all members meeting the targets;
   - implicit: pool of alive members per algorithm: source IP = `round-robin sticky-address`, session =
     `round-robin` with entries repeated by weight, spillover = first member under its threshold (daemon swaps
     on crossing), volume = weights adjusted by the daemon toward the volume ratios.
   - dead members (failtime reached and update_routes on) never appear in a pool; members out of SLA only leave
     lowest-cost / load-balanced selections.
5. **Fast path for changes**: the compiler writes per-sub-anchor context (device, family, tags, label, divert,
   policy-independent rule text pieces) to `/var/db/policy_sdwan_ctx.json`; the daemon re-renders and reloads only
   `ospolicy/sdw_*` (`pfctl -a ospolicy/sdw_<n> -f -`) on a decision change: no full policy reload, no state loss,
   sub-second. A full policy reload renders the same sub-anchors from the current state file.
6. **Reply-to** on members (inbound connections, DNAT / VIPs to inside servers): admission on a member interface
   keeps `reply-to (<member> <its gateway>)` (existing replyto logic, gateway taken from the member), so replies
   leave by the member they came in on.
7. **Locally originated traffic**: the daemon maintains the kernel default route(s) for the zone ("static route to
   the zone"): the best alive member by priority/cost (failover; ECMP via `net.route.multipath` later). Probes and
   member-bound services use their member's source address (stock force-gw rules route them).
8. **Labels / logs**: SD-WAN pass rules keep the policy's admission label (`admit:<uuid>`); the decision is seen
   in the traffic log through the outgoing interface. Phase 2: label `sdw:<rule>:<uuid>` (<= 63 chars) to show
   the SD-WAN rule in Forward Traffic.

### 3.5 Prober / daemon `policy_sdwand` (Python, `scripts/policy_sdwan/`)

- One process (asyncio): per (check, member) a probe loop, sockets bound to the member's address (v4/v6);
  ICMP echo (raw socket, id per loop), HTTP(S) GET (TCP connect + request, status 2xx/3xx, optional content
  match; RTT = time to first byte of the response or connect time), DNS (UDP query A/AAAA, optional expected
  IP), TCP connect (handshake time, half-open: SYN/SYN-ACK then RST). Later: TCP/UDP echo, TWAMP light.
- Window of `probe_count` samples: latency mean, jitter = mean |RTT(i) - RTT(i-1)|, loss %. Link state machine:
  `failtime` consecutive failures -> dead, `recoverytime` successes -> alive. SLA state per target.
  MOS (phase 2): E-model R-factor from latency / jitter / loss per codec (G.711 / G.722 / G.729), as the reference.
- Bandwidth per member from interface byte counters (1 s), for spillover, volume and bandwidth criteria; sessions
  per member from the state table (`pfctl -ss` grouped by route / interface, every 10 s).
- Writes `/var/run/policy_sdwan.json` (members, checks, rule decisions), history ring buffers (10 s for 24 h,
  1 min for 7 days; small sqlite in `/var/db/policy_sdwan/`) for charts, maintains `<__sdwan_local>`
  (routing socket listener).
- On decision change: reload the affected sub-anchors, set kernel routes, kill states of dead members
  (`pfctl -k gateway -k <gw>`, setting), log the event.
- Started / stopped by `configd` actions (`policy_sdwan start|stop|reconfigure|status`), supervised like our other
  daemons (rc script, pid file); config change = SIGHUP. When SD-WAN is enabled, member gateways get
  `monitor_disable` semantics from dpinger's point of view (no host route for monitor IPs, no gateway group
  switching on member gateways) to avoid two controllers.

### 3.6 Failover behaviour (ours)

| Event | New sessions | Existing sessions |
|---|---|---|
| member dead | leave it at once (sub-anchor reload) | killed by default (`kill_states_on_dead`), clients reconnect on another member; off = they hang until timeout (like the reference with SNAT) |
| member out of SLA | leave lowest-cost / LB selections | stay (sla stickiness) |
| member recovers | return to preferred member after `recoverytime` (+ hold-down for best quality) | stay where they are |
| best quality change | new best when better by threshold % | stay |
| spillover threshold crossed | next member | stay |

### 3.7 NAT interplay

- Central SNAT mode: SNAT rules with the zone as outgoing interface expand per member; target "outgoing interface
  address" -> `nat-to (<member>)` per egress rule; IP pools: one pool per member (validation: a pool that
  does not belong to a member's network warns). Stock outbound NAT stays suppressed for admitted traffic (exempt
  rules as today, per member interface).
- Policy NAT mode (being built): the policy's NAT applies on each member egress rule the same way.
- DNAT / VIPs on members: reply-to keeps the replies symmetric; VIPs belong to one member.
- Coordination: the NAT agents' work in `PolicyCompiler` (egress variants, `nat_mode`) is the integration point;
  SD-WAN only changes interface expansion and the admission rules.

### 3.8 IPv6

- Members with gateway6, rules and checks per family; same compiler path with inet6 route-to lists.
- Problem: each WAN delegates its own prefix; a LAN source from WAN1's prefix sent via WAN2 is dropped upstream
  (BCP 38). Options per member: (a) **NPTv6** (`binat-to` prefix translation on the member egress, stateless
  mapping of the LAN /64 into the member's prefix; LAN keeps one prefix, ULA or the primary GUA), (b) NAT66
  (`nat-to (<member>)`) as a simple fallback, (c) no translation: IPv6 steering only within the prefix's own
  member (failover = IPv6 outage). Default: (a) for non-primary members when they have a delegated / static prefix.
- RA: optional lowering of the LAN prefix preferred lifetime when the member owning it is dead (phase 2).

### 3.9 DNS per WAN

- Firewall resolver: upstream DNS servers bound to members ("system DNS" health check), resolver traffic follows
  the zone default route maintained by the daemon. Per-member DNS servers (learnt by DHCP/PPPoE) stay with their
  member (force-gw by source address).
- Clients: unaffected (they use the firewall resolver).

### 3.10 Application steering

- **Phase 1**: internet services (PolicyIsdb pf tables `<__isdb_*>`) in SD-WAN rules: decided at the first packet.
- **Phase 2**: application cache like the reference: App Control (Suricata, flow-based) identifies applications
  after a few packets; `policylogd` already reads the App Control events: per identified flow add
  (destination IP) to pf table `<__sdwan_app_<id>>` with expiry (`pfctl -T expire`), SD-WAN rules with
  applications reference these tables (plus the app's ports). First session to an unknown destination goes by the
  next rule / implicit rule; later sessions by the application rule. Optional "re-steer" (kill the first session
  so the client reconnects on the right member) off by default.

### 3.11 Logging

- Event log category **SD-WAN** (policylog `events`): member alive / dead (latency, jitter, loss at the change),
  SLA target pass / fail per check / member, rule decision change ("rule X: member wan1 -> wan2, reason"),
  spillover / volume rebalancing, daemon start / config errors; periodic SLA log per `log_sla_*_period`.
- syslog facility local4 tag `policy_sdwan` (like dpinger) for System > Log Files.
- Forward Traffic: outgoing interface = member; phase 2 SD-WAN rule column via labels.

---

## 4. Phased plan

**MVP (phase 1)**
1. Model + API + three tabs (zones / members, SLAs with ping + HTTP(S) + DNS, rules), zone in interface pickers
   with validation, factory zone `SD-WAN`.
2. Daemon: ping / HTTP(S) / DNS / TCP-connect probes, latency / jitter / loss, link state, SLA targets, state file,
   history, routing-scope table, sub-anchor reload, kill states, default route failover, events.
3. Compiler: zone expansion (egress, SNAT, policy NAT), admission anchors with manual / best quality / lowest cost
   (+ load balancing), implicit rule source IP / session (weights), reply-to per member.
4. Monitor: member status, latency / jitter / loss charts, bandwidth per member, dashboard widget.
5. Tests: unit tests of the selection logic and the compiler output (fixtures in `boundgate/tests`), lab tests below.

**Phase 2**: spillover and volume algorithms, bandwidth quality criteria, application cache steering, MOS,
passive measurement (TCP RTT from pflow / states), NPTv6 automation, SD-WAN rule in traffic logs, users / groups
in rules, DSCP marking (forward / reverse), TCP/UDP echo and TWAMP probes.

**Later**: source-destination hash (ROUTE_MPATH), overlay / VPN members (IPsec, WireGuard members with
per-tunnel SLAs), dynamic routing integration, HA sync of the daemon state.

---

## 5. Risks

- **route-to + divert-to (flow IPS)** on the same admission rule: reinjected packets must keep the route-to;
  the existing policy gateway field has the same combination, verify in the lab before building on it.
- **Routing scope table** correctness (dynamic routes, VPN networks); a miss sends internal traffic to the WAN.
  Fallback: routing-scope also excludes RFC 1918 / ULA unless a rule explicitly targets them.
- **Ruleset size**: policies x applicable SD-WAN rules x families; mitigated by sub-anchors per policy and by
  skipping rules whose criteria cannot intersect the policy's (zone, family, input interface).
- **Kill on failover** drops long-lived sessions (VoIP, VPN through the box) that might have survived a short
  flap; failtime defaults keep flaps from triggering.
- **sticky-address** source nodes outlive the member being dead only until state kill; `set timeout src.track`
  needs a sane value, and the stock "sticky" global setting must not interfere.
- Two controllers: dpinger / gateway groups and the daemon must not both act on member gateways.
- Same-subnet members (two links into one upstream network) are not supported by the FreeBSD routing table;
  require distinct subnets.
- Concurrent work: NAT (PolicyCompiler egress / nat_mode), DHCP (PolicyNet) touch the same files; SD-WAN
  integration lands after the NAT rework.
- IPv6 multi-WAN needs NPTv6 decisions per deployment; users without a second prefix get IPv4-only SD-WAN.

---

## 6. Lab requirements

The lab firewall has one WAN (`vtnet1`, 203.0.113.2/25, gw .254, IPv6 2001:db8:0:ff01::200/64, our
management path, never to be disturbed) and LAN `vtnet0`. It also has **four unused vNICs `vtnet2`-`vtnet5`**
(no carrier, not assigned): what they are bridged to on the hypervisor is unknown. Needed:

1. **A second WAN path** (one of):
   - **A (preferred): simulated WAN via a small router VM** on a new isolated bridge (e.g. `vmbr-wan2`) with
     `vtnet2` of the firewall on it, transfer net e.g. 100.64.2.0/30 (firewall .2, router .1); the router NATs
     out through the hypervisor's uplink (or through its own address on the upstream network). Linux with
     `tc netem` or FreeBSD with dummynet to inject latency / jitter / loss / bandwidth limits on demand, without
     touching the firewall. A third path (`vtnet3`, `vmbr-wan3`, 100.64.3.0/30) allows 3-member tests.
   - **B: second address on the real upstream**: `vtnet2` on the same bridge as `vtnet1` with a second public
     IPv4 from a **different subnet** (same subnet on two interfaces is not workable on FreeBSD), or a VLAN on the
     upstream with its own network.
   - **C (minimum, no hypervisor change)**: only lab-local tests of the compiler with a fake member whose gateway
     is the reference firewall (`port2` / another LAN-side address) - covers rule generation, not real failover.
2. **Hypervisor access or a helper**: the hypervisor host key (`vm/keys/hypervisor_ed25519`) is not installed; either
   install it for us or the user creates the bridge / router VM / vNIC attachment.
3. **Impairment control**: on the router VM (netem / dummynet) through SSH from the lab; as a fallback dummynet on
   the firewall itself, restricted to probe / test traffic (never the management whitelist, never `vtnet1`
   management sessions).
4. **IPv6 for WAN2** (optional, phase 1 can be IPv4-only): a second /64 from the routed /48 (2001:db8:0::/48)
   towards the router VM, or ULA on the transfer net + NAT66 on the router, to test NPTv6.
5. **Test endpoints**: the Windows client (192.0.2.178) as LAN source; a reachable HTTP(S) target and an iperf3
   server on the internet side (or on the router VM) for bandwidth / spillover tests.
6. **Reference firewall** (optional, to study the live monitor pages): its `port2` attached to the WAN2 bridge
   with an address there, so SD-WAN can be configured there with two members (zone + member + SLA, restored
   afterwards). Its `port1` (only uplink, our access) would stay untouched; members port2 + a second path only.
7. **Lab lock** coordination with the NAT / DHCP agents while the second WAN is assigned and the anchor changes.

---

## 7. Phase 1a as built, phase 1b hook points

### 7.1 Built (phase 1a)

| Part | Files |
|---|---|
| Model `//OPNsense/PolicySdwan` (general, zones, members, checks, rules), factory zone migration | `models/OPNsense/PolicySdwan/` |
| API `/api/policy_sdwan/{zones,members,checks,rules,settings,monitor}/*`, apply on save | `controllers/OPNsense/PolicySdwan/Api/`, `library/OPNsense/PolicySdwan/ApiSupport.php` |
| Page Network > SD-WAN (tabs, editors, charts) | `views/OPNsense/PolicySdwan/index.volt`, `www/js/policy_sdwan/sdwan.js`, `www/css/policy_sdwan.css` |
| Member gateways (managed stock gateway entries, not upstream, monitoring off) | `library/OPNsense/PolicySdwan/Members.php` |
| Member force routes (filter rules `pass out route-to (<member gw>) from (<member if>)`, non upstream gateways only) | `etc/inc/plugins.inc.d/policy_sdwan.inc` |
| Prober `policy_sdwand` (ping / HTTP(S) / DNS / TCP connect, state file, history, syslog events) | `scripts/policy_sdwan/`, `actions_policy_sdwan.conf` |
| Selection + pf fragments (pure, unit tested) | `library/OPNsense/PolicySdwan/Compiler.php`, `State.php`, `boundgate/tests/sdwan_compiler_test.php` |
| Decisions file (`/var/run/policy_sdwan.decisions.json`), rule member change log | `scripts/policy_sdwan/decide.php` |
| Events: `health check <x>: member <dev> (<descr>) IPv4 is now dead|alive`, `... SLA target <n> met|missed` | `scripts/policylog/lib/sources.py` (category `sdwan`) |
| Local-In reply-to on interfaces with a non upstream gateway (WAN2 management) | `library/OPNsense/Policy/LocalInCompiler.php` (`replyGateways()`) |

Probe routing: sockets are bound to the member address; the member force route rule (loaded with the filter)
re-routes them to the member gateway. No host routes, no FIBs, the default route is never touched; upstream
(default route) gateways get no force rule, so WAN1 / management keeps its routing.

### 7.2 Hook points in PolicyCompiler (phase 1b, the plan; 7.3 = as built)

All SD-WAN logic stays in `OPNsense\PolicySdwan\Compiler`; PolicyCompiler only calls it. Guard every call with
`class_exists('OPNsense\\PolicySdwan\\Compiler')` (module absent = no zones).

1. **Interface picker** (`FieldTypes/PolicyInterfaceField`): offer `sdwan:<zone name>` options (one per zone, label
   = zone name, group "SD-WAN"). Validation: a member interface may not be selected directly when its zone exists
   (warning first, then refusal). Same for the SNAT and central SNAT interface fields.
2. **`compile()` start**: load once `$sdwan = new PolicySdwan(); $members = Members::resolve($sdwan);
   $state = State::read(); $decisions = Compiler::decideAll($sdwan, $members, $state, State::decisions());
   $sdRules = Compiler::rules($sdwan);` and keep `self::$sdwan = [...]`.
3. **`expandInterfaces(array $values)`**: before the `any` handling, replace every `sdwan:<zone>` by
   `Compiler::expandZones($values, $sdwan)['interfaces']` (member interface keys, dead or alive). This alone makes
   the egress rules (`policyRules()`, `out on <member> received-on <src>`), central SNAT (`SnatCompiler` must call
   the same expansion for `dstintf`) and policy NAT (`policyNatRules()`, `nat-to (<member>)`) per member.
   `reinjectPairs` in `compile()` uses `expandInterfaces()` already.
4. **`admissionRules()`**, inside `foreach ($specs as $spec)` per family, for ACCEPT policies whose `dstintf`
   contains a zone (`$zones = Compiler::expandZones($policy->dstintf->getValues(), $sdwan)['zones']`, non empty) and
   no policy gateway:
   - `$ctx = ['device' => $device, 'family' => $family, 'tag' => self::TAG_PREFIX . $srcintf, 'label' => $label,
     'divert' => $divert, 'state' => self::$stateOpts]`
   - `$applicable` = `$sdRules` with `family == $family` and (`srcintf` empty or contains `$srcintf`)
   - `$entries = Compiler::entries($applicable, $decisions, $members, $zones, $family, fn($r) => Compiler::ruleSpecs($r, $isdb))`
     where `$isdb` maps internet service names to `[['table' => '__isdb_x', 'services' => [...]]]` (reuse
     `isdbTuples()` / `isdbServices()`: make a public wrapper taking names instead of a policy node)
   - replace the policy's `pass in quick ... route/reply-to` rule by
     `Compiler::anchorBlock('sdw_' . $n, $ctx, $spec['hosts'], Compiler::subAnchorRules($ctx, $entries))`
     (`$n` a per compile counter; record `$n => ['ctx' => $ctx, 'zones' => $zones, 'policy' => uuid]` in
     `/var/db/policy_sdwan_ctx.json` for the fast path). The `ips == 'block'` branch stays unchanged.
   - If the zone's implicit pool is empty (no usable member for the family) fall back to today's rule.
5. **Routing scope table**: declare `table <__sdwan_local> persist` in the anchor text (next to the isdb table
   declarations); the prober fills it (prefixes routed to non member interfaces: connected networks, static,
   VPN routes, own addresses). Until the prober maintains it, fill it at compile time from the interface networks.
6. **Reply-to on member interfaces**: inbound admission on a member keeps `reply-to ( <member dev> <member gw> )`
   even with the global "disable reply-to" (`$ifmap[$srcintf]['gateway']` is empty for a static WAN without the
   interface gateway setting): use `Members::resolve()` gateways for member interfaces.
7. **`policy.inc` after a successful load** (`$after_load`): write the ctx file; `decide.php` then reloads only
   `ospolicy/sdw_<n>` (`pfctl -a ospolicy/sdw_<n> -f -` with `Compiler::subAnchorRules()` of the new decisions)
   on member state / SLA changes and runs `pfctl -k gateway -k <dead member gw>` when `general.kill_states` is on.
8. **Local traffic / default route**: out of scope of the compiler (prober: zone default route failover, later).

Test plan (needs the lab lock): zone with WAN1 + WAN2 members, policy LAN -> zone, Windows client sessions over
both members (implicit source IP), manual rule preferring WAN2, impair WAN2 only (`dnctl pipe 1 config plr 1`
+ `ipfw add 100 pipe 1 ip from 198.51.100.82 to any out xmit vtnet2`, never vtnet1), check member dead event,
sub-anchor reload, state kill, failover of new sessions to WAN1, recovery.

### 7.3 Phase 1b as built

- `PolicyInterfaceField`: option `<SdwanZones>Y</SdwanZones>` (Policy srcintf / dstintf, CentralSnat srcintf / dstintf)
  adds `sdwan:<zone name>` entries; Local-In and VIP interface fields do not get them.
- `PolicyCompiler`: `expandInterfaces()` maps zones to their enabled member interfaces (egress rules, central SNAT
  per member `nat-to (<member>:0)`, policy NAT via the same expansion); `sdwanAdmission()` replaces the admission
  pass rule of a zone policy by `anchor "sdw_<n>" in on <dev> <af> <policy match> tagged pin_<if>`;
  `sdwanMemberGateway()` adds `reply-to` for ingress on member interfaces (not upstream ones) even with the global
  "disable reply-to"; compile() returns `'sdwan' => [name => context]`.
- **Deviation: sub-anchors are separate rulesets, not inline.** pf does not accept table definitions inside inline
  anchor braces, and a child anchor does not see the tables of its parent (`ospolicy`), only the main ruleset's.
  `policy_sdwan_load_anchors()` (policy_sdwan.inc, called from policy_firewall() before the `ospolicy` load) loads
  each `ospolicy/sdw_<n>` with its own internet service table declarations; `policy_sdwan_loaded()` flushes the
  ones no longer called and keeps the contexts in `/var/db/policy_sdwan/anchors.json`. A sub-anchor failing to
  load leaves its policy admitting nothing (logged).
- **Deviation: routing scope is an inline list** (`to { (<non member if>:network) ... RFC 1918 / ULA / link-local }`),
  no `<__sdwan_local>` table (same table namespace reason); static / VPN / dynamic routes are not in it yet.
- Fast path: `decide.php` (run by the prober on state / SLA changes and every 30 s) re-renders the routes of every
  context (`Compiler::routed()` on the stored plan) and reloads only the changed sub-anchors; it ends the states of a
  member that went alive -> dead (`pfctl -k gateway -k <member gw>`, only route-to states, `general.kill_states`).
- Member force routes need a **NAT exemption**: the automatic outbound NAT of WAN1 (`nat on vtnet1 from
  (vtnet2:network)`) translated member sourced probes before the filter saw them; policy_sdwan.inc registers
  `no nat on <other ifs> from (<member if>)` per member force route.
- Internet service tables in sub-anchors are filled from their file at load; `isdb.py` only updates the tables of
  `ospolicy` in place, sub-anchor copies refresh at the next filter reload (gap).

Lab result (2026-11-29, Windows client, zone policy "SD-WAN test" seq 140, central SNAT "LAN to SD-WAN"):
rule "Prefer WAN2" sends sessions out vtnet2 (public source 198.51.100.82); WAN2 impaired with dummynet
(`ipfw pipe 9 plr 1`, rules `out xmit vtnet2` + `in recv vtnet2`; route-to'd packets bypass the `out xmit` hook,
the `in recv` rule is what kills the probes) -> Ping4 / Ping6 dead after ~5 s, member dead, rules failed over,
sub-anchor reloaded, WAN2 states ended, new sessions from 203.0.113.2; impairment removed -> member alive after
5 probes, back to WAN2. Test policy, SNAT rule and two test SD-WAN rules left **disabled**.

### 7.4 Default route

Phase 1 does **not** touch the kernel default route: WAN1's gateway stays the default (upstream) gateway, member
gateways created by SD-WAN are never upstream (`defaultgw` 0, monitoring off). SD-WAN steering applies only to
traffic admitted by zone policies (route-to in the sub-anchors); firewall-originated traffic follows the routing
table, except traffic sourced from a non-upstream member address (probes, services bound to the member), which the
member force route sends to its member gateway. A "default route to the zone" (static routes page) should keep
this split: route-to for policy traffic, and a kernel default fallback to the best-priority alive member gateway
for local / non-steered traffic, switched by the prober's member state (not implemented yet; dpinger must not
switch member gateways at the same time).

### 7.5 Load balancing methods (as built)

Lowest cost (SLA) + Load balancing, rule field `hash_mode` (reference `hash-mode`, default round robin):

| Method | pf / behaviour |
|---|---|
| Round robin | `route-to { m1, m2 } round-robin` (per session) |
| Source IP | `round-robin sticky-address` (source nodes) |
| Source-Destination IP | no pf hash over several interfaces: destinations split into 2^n address slices (IPv4 0/0, IPv6 2000::/3 + rest), one member each (weighted), as a nested anchor `e<n>` with the rule's match. A destination always uses the same member for every client (the reference also mixes the source in). |
| Inbound / Outbound / Bidirectional bandwidth | single member with the lowest measured rx / tx / rx+tx (prober, 5 s counters); switch only when lower by 20 % and 100 kbit/s; decisions every 5 s while such a rule (or Spillover / Volume) is configured; only the changed sub-anchors are reloaded, existing sessions stay |

Implicit rule (`general.load_balance`): Source IP (sticky round robin), Sessions (weights), Spillover (first member in
fallback order whose sent / received rate is under `spillover_up` / `spillover_down` kbit/s, all over: pool),
Source-Destination IP (slices as above), Volume (member furthest below its `volume_ratio` share of the bytes counted
since the prober started). Lab (2026-11-29): round robin 5/5 alternating, source IP 8/8 on one member with a source
node, inbandwidth moved new sessions to WAN2 while a 34 Mbit/s download ran on WAN1, spillover (WAN1 ingress 5000
kbit/s) spilled new sessions to WAN2 under a 24 Mbit/s download, source-destination split destinations by slice.

---

## 8. Static routes and SD-WAN

Module `PolicyRoute` (Network > Static Routes, Dashboard > Routing Monitor; model `//OPNsense/PolicyRoute`, apply
`scripts/policy_route/apply.php`). Reference screenshots: `vm/shots/rt-ref2` .. `rt-ref11` (list with IPv4 / IPv6
tabs, dialog, interface picker with ports, `SD-WAN`, Blackhole, Dynamic / Specify gateway, Advanced
Options = Priority, routing monitor). On the reference a route to `SD-WAN` is refused while SD-WAN is
disabled ("Please enable SD-WAN"); with SD-WAN it becomes one route per member (ECMP, member priority).

### 8.1 Agreed semantics

| Static route | Kernel / OPNsense | Forwarded traffic of zone policies |
|---|---|---|
| `0.0.0.0/0` / `::/0` -> interface + gateway (or Dynamic) | gateway entry of that interface becomes upstream (`defaultgw`), `priority` = distance; every other upstream gateway of the family loses the flag; the stock selection installs the lowest priority one | n/a |
| several default routes | lowest distance installed, others standby; with gateway switching + monitoring they take over (stock `getDefaultGW` skip list) | n/a |
| `0.0.0.0/0` -> SD-WAN zone | **only the best member's gateway** becomes upstream (member fallback priority, cost, the member whose gateway already is the default, member order) = kernel default for firewall-originated and non-steered traffic | decided per session by the SD-WAN rules / implicit rule (route-to on the admission pass rules, section 3.4); the kernel route is not consulted |
| other destination -> interface / gateway | system static route (`//staticroutes`, owned via `stock_routes`), lowest distance installed, the rest standby | n/a |
| other destination -> SD-WAN zone | static route via the best member's gateway (one kernel route, no ECMP) | steered by SD-WAN rules like the default route |
| -> Blackhole | `Null4` / `Null6` static route (`route -blackhole`); not allowed for the default route | n/a |

Distance <-> gateway priority (1..255). Equal distance to the same destination is refused (no ECMP, the kernel
has `net.route.multipath=0`); the reference priority field is kept as the tie-break of the standby order.

### 8.2 Why only the best member is upstream

- Upstream gateways get no member force route (`Members::forceRoutes()` skips them), so marking every member
  upstream would send the probes of the non-default members out of the default interface.
- Keeps one controller of the kernel default: until the prober fails it over (8.3) the default is static.
- On the lab (WAN1 + WAN2 members, equal priority and cost) the tie-break keeps WAN1 (current default =
  management path) instead of the configuration order.

### 8.3 Open points for the SD-WAN agent (not done by the routes module)

1. **Default route failover for local traffic** (section 3.4 item 7): when the member whose gateway is the zone
   default dies, `policy_sdwand` should switch the kernel default to the next alive member in the order of 8.2
   (`route change -inet default <gw>`) and back on recovery. Only when the static routes have a default route to
   the zone (read `//OPNsense/PolicyRoute`, `Sync::resolve()` gives `zone` and `member`); never touch the default
   for interface default routes. A routing reconfigure (`rc.routing_configure`) puts the configured member back.
2. **Zone deletion / rename**: `PolicySdwan::references()` should list static routes using `sdwan:<zone>`
   (`interface` field of `//OPNsense/PolicyRoute/routes/route`); today a deleted zone leaves the route unresolved
   (validation and the list show "no gateway").
3. **`<__sdwan_local>` routing scope**: static routes to non-member interfaces belong in the table (prefixes from
   `Sync::plan()['routes']` whose winner is not a zone route).
4. **Member interface used directly**: verified on the reference (section 7.7): a static route may use a member
   interface directly (or the zone), and such routes do not block adding the member. We do the same (resolved).

### 8.4 Safety

A change of the kernel default route (computed before the routing reconfigure: stock selection after the sync vs.
`route get default`) arms a 120 s rollback (`apply.php wait`, restores `//OPNsense/Gateways`, `//staticroutes`,
`//OPNsense/PolicyRoute` from the last confirmed snapshot `/var/db/ospolicy/routes.confirmed.xml` and reconfigures
the routing). The Static Routes page shows "Keep" with a countdown; API clients confirm with
`POST /api/policy_route/routes/confirm {token}` (token in the apply answer `route_confirm` or `rollback_status`).

### 7.6 Proxy-based policies (as built)

The proxy's outgoing connections are firewall originated and would follow the default route. Steering:
- `Listeners::rows()` marks the listeners of enabled proxy-based ACCEPT policies with a zone as outgoing interface
  (`Listeners::sdwanKeys()`): a DSCP mark for listeners without one, and for IPS listeners with the inspection hop
  (which mark only TLS, `!ospx_plain`) a second mark `tos_plain` for the rest (`tcp_outgoing_tos` line in
  ProxyConfig). IPS marks keep their values (assigned first); 16 marks in total.
- `PolicyCompiler::sdwanProxyRules()` adds, before the IPS proxy rules, per listener and family
  `anchor "sdwp_<n>" out <af> proto tcp from (self) to ! (self) user squid`; the sub-anchor (Compiler::proxyRules())
  passes the routing scope unsteered, then per SD-WAN rule / implicit rule `route-to (<member> <gw>) ... tos <mark>
  ... nat-to (<member>:0) scrub (set-tos 0x00)`, keeping the IPS `divert-to` of the TLS mark. Pools become a
  probability chain (weights); source based methods have no meaning with the proxy as the only source.
- Limits: the client and incoming interface are not visible on the proxy's leg, so SD-WAN rules with source or
  incoming interface conditions do not apply to proxied sessions (destination, internet service, protocol do).
  A listener is shared by all policies with the same profiles: a policy without zone sharing it is steered too.
  The IPS hop / ICAP replay paths (127.0.0.3/.4, ospx0) are untouched.
- Lab (2026-11-29, #150 "Windows" temporarily to the zone, round robin): proxied HTTPS (deep inspection + IPS)
  10 / 10 and 1 MB downloads OK, proxy connections 14 via WAN1 / 15 via WAN2 (translated to the member address);
  WAN2 impaired -> sub-anchors re-rendered to WAN1, WAN2 states ended, 8 / 8 OK; non-web traffic of the same policy
  (flow IPS divert + route-to) on both WANs; the firewall's own DNS (unbound, DoT) stays on the default route.
  Windows clients need `--ssl-no-revoke` (schannel revocation check of the re-signed certificate), unrelated to SD-WAN.

### 7.7 Member exclusivity (as built, verified on the reference)

Reference firewall test (2026-11-29, `vm/shots/sdwan-ref-excl/`, port2 as member of a test zone, all objects restored):

| Object | Existing reference blocks adding the member | Creating it while the port is a member | With the zone |
|---|---|---|---|
| Firewall policy, incoming interface | yes | refused | accepted |
| Firewall policy, outgoing interface | yes | refused | accepted |
| Central SNAT, incoming interface | yes | refused | accepted |
| Central SNAT, outgoing interface | yes | refused | accepted |
| Virtual IP, external interface | no | accepted | refused (zone not an option) |
| Static route, device | no | accepted | accepted (`sdwan-zone`) |
| Policy route, input / output device | no | accepted | - |

Refusals are "entry not found in datasource" (the member is not offered). Ours (`Exclusivity`, library PolicySdwan):
adding a member / changing its interface is refused while a policy or central SNAT rule uses the interface (list of
the references); `PolicyInterfaceField` with `<SdwanExclusive>Y</SdwanExclusive>` (Policy and CentralSnat `srcintf` /
`dstintf`) refuses newly added member interfaces ("port2 is a member of SD-WAN zone X, use the zone") and does not
offer them; virtual IPs, port forwards, static routes and policy routes are free. References saved before stay valid
and keep compiling as before. Conflicts: `GET /api/policy_sdwan/members/conflicts`, banner on the policy list and the
SD-WAN page with "Use the zone instead" (`POST .../convert_reference`) / "Edit" / "Remove <if> from the zone".
Deleting a zone used by policies, central SNAT rules or static routes is refused.

### 7.8 Zone default route failover (as built, section 8.3-1)

`DefaultRoute` + decide.php: for each family whose winning default route (PolicyRoute plan) is a zone, the kernel
default follows the best alive member (order: fallback priority, `priority6` for IPv6, cost, the member holding the
configured default gateway, configuration order). Leaving a dead member is immediate, returning waits 60 s alive
(hold-down), all members dead keeps the current gateway (never no default). Kernel only (`route change`); a routing
reconfigure reinstalls the configured member and the next decision (<= 30 s) corrects it. Prerequisites: member
force routes and Local-In / policy reply-to now also for the default-gateway member (WAN1), so probes and inbound
sessions (management) stay on their link when the default moves. IPv6 is handled like IPv4.
Lab: WAN2 preferred for IPv4 (WAN1 cost 5) and IPv6 kept on WAN1 (WAN2 priority6 2): IPv4 default moved to WAN2;
WAN2 impaired (inbound) -> dead after ~10 s, IPv4 default back to WAN1 within 12 s, management answered
throughout; recovery -> back to WAN2 after the hold-down (65 s); costs restored -> WAN1.
Test note: impair with `ipfw ... in recv vtnet2` only: an `out xmit vtnet2` rule drops packets the kernel routed to
vtnet2 before pf can re-route them (reply-to / force route), which a real outage does not do.
Open: SLA-based (not only alive/dead) default selection; PolicyRoute `Sync::memberOrder()` should use `priority6`
for IPv6 too, otherwise its apply installs another IPv6 member than the prober keeps.

---

## 9. Policy routes (Network > Policy Routes)

Module `PolicyRoute` (same model as the static routes, section `policy_routes`), page `/ui/policy_route/policy`
(tabs Routing Policy / IPv6 Routing Policy), API `/api/policy_route/policy_routes/*`, compiler
`library/OPNsense/PolicyRoute/PolicyRoutes.php` (called by `PolicyCompiler`), unit tests
`boundgate/tests/policy_route_compiler_test.php`. Reference screenshots `vm/shots/pbr-ref1` .. `pbr-ref3`, CLI dumps
`vm/shots/pbr-cli-*.txt`.

### 9.1 Reference behaviour

- `config router policy` / `policy6`: `seq-num`, `input-device` (+ `input-device-negate`), `src` / `srcaddr`
  (+ `src-negate`), `dst` / `dstaddr` (+ `dst-negate`), `internet-service-id` / `-custom` / `-the reference vendor's service`, `protocol`
  (number, 0 = any), with TCP / UDP / SCTP `start-port` / `end-port` and `start-source-port` / `end-source-port`
  (0 - 65535), `tos` / `tos-mask`, `action` permit ("Forward Traffic") / deny ("Stop Policy Routing", no gateway or
  output device), `gateway`, `output-device`, `status`, `comments`, `users` / `groups`.
- GUI dialog: "If incoming traffic matches:" (Incoming interface, Source IP/Netmask + Addresses, Destination
  IP/Netmask + Addresses + Internet service, Protocol TCP / UDP / SCTP / ANY / Specify, ports, Type of service + Bit
  Mask), "Then:" (Action, Outgoing interface toggle, Gateway address, Comments, Status). List: Seq.#, Incoming
  Interface, Outgoing Interface, Source, Destination, Hit Count; drag to reorder.
- Order: first match wins; policy routes are looked up before SD-WAN rules and the routing table; "Stop Policy
  Routing" ends the policy route lookup (SD-WAN / routing table decide).
- An SD-WAN zone is refused as output device (`SD-WAN` is not in its datasource). SD-WAN member interfaces
  are accepted as input and output device, and a policy route using an interface does not block making it a member
  (verified by the coordinator; the eval box here could not create a member). So policy routes have no exclusivity
  check, both pickers offer every interface (members marked "SD-WAN member (zone)"); incoming may also be a zone.

### 9.2 Compilation

pf accepts route-to only on pass rules and forwarded traffic is admitted by the pass rules of `ospolicy`, so the
routes are applied at the admission. In front of every admission rule (same match) for which a route can apply
(incoming interface, family, protocol: `PolicyRoutes::narrow()`):

```
anchor "pbr_1" in on vtnet0 inet proto tcp from 192.0.2.178 to ! (self) port 444:65535 tagged pin_lan
anchor "sdw_1" in on vtnet0 inet proto tcp from 192.0.2.178 to ! (self) port 444:65535 tagged pin_lan   # unchanged admission
# ospolicy/pbr_1 (one per policy, incoming interface, family; shared by its admission rules)
match in on vtnet0 inet proto tcp from 192.0.2.178 to 1.1.1.1 port 853 tagged pin_lan tag pbrs_lan ridentifier <stop>
pass in quick on vtnet0 route-to ( vtnet2 198.51.100.86 ) inet proto tcp from 192.0.2.178 to 1.1.1.1/32 port 853
     tagged pin_lan tag pin_lan divert-to 8101 keep state (pflow) ridentifier <fwd> label "admit:<policy uuid>"
match in on vtnet0 inet tagged pbrs_lan tag pin_lan
```

- The call ANDs the policy's match with the route's; forward routes pass (route-to); a stop route re-tags the packet so
  later forward routes do not match, the last rule restores the admission tag and the packet leaves the sub-anchor
  undecided: the admission rule after the call (reply-to, the SD-WAN sub-anchor `sdw_<n>`, IPS divert) decides it.
  Policy routes therefore precede SD-WAN rules; without a match nothing changes.
- Kept: IPS `divert-to`, admission tag (stock NAT exemption), pflow, the `admit:<uuid>` label (policy counters,
  schedule state kill). Egress rules, central SNAT and policy NAT run on the interface the packet really leaves
  (route-to re-runs pf out): a policy must allow incoming -> outgoing interface, like the reference where the policy
  lookup uses the route's outgoing interface. A sub-anchor failing to load only disables policy routing.
- Counters: every rule of a route carries `ridentifier <crc of uuid>`; `PolicyRoutes::counters()` sums the
  `pfctl -a ospolicy/pbr* -vsr` counters per identifier (Hit Count column, Routing Monitor tab "Policy Routes").
  Routes that no admission uses are flagged "not used".
- ToS: pf compares the ToS byte without the ECN bits; a mask is expanded into the values it allows (at most 16,
  validation). Negation needs a single entry (pf would OR negated list entries).
- Outgoing interface optional (reference toggle): without it the interface whose network holds the gateway; gateway
  "Dynamic" = the interface's gateway (DHCP / PPPoE). Unresolvable next hop: route skipped (logged).
- Sub-anchors are loaded by `policy_firewall_forward()` before `ospolicy` (`PolicyRoutes::loadAnchors()`), stale ones
  flushed after (`loaded()`, contexts in `/var/db/ospolicy/policy_routes.json`).
- Locally originated traffic (management, DNS, updates) is never policy routed (admission only sees forwarded,
  `to ! (self)` traffic tagged on ingress).

### 9.3 Proxy-based policies

Web sessions end at the proxy; its own connections are firewall originated. They are steered in `ospolicy/pbrp_<n>`
(one per family, called `out ... user squid` before the SD-WAN and IPS rules of the proxy), matched by the listener's
DSCP mark (IPS / SD-WAN listeners, `Listeners::rows()`) or `tos 0x00` for unmarked listeners, with `route-to` and
`nat-to (<out if>:0)` (the proxy bound the default route's address), the IPS divert of the mark kept, stop routes as
`match ... tag pbrs__proxy`. Limits: the client is not visible there, so a route applies to a mark only when it has no
source address / source port / ToS condition, protocol any or TCP, and its incoming interfaces cover the incoming
interfaces of every policy behind that mark. Routes with a source condition (e.g. "Windows -> 1.1.1.1/443") do not
steer proxied web traffic of that client (they still apply to its non-web traffic of the same policy).

### 9.4 Former per policy gateway

The hidden `gateway` field of the policies (route-to on the admission) is no longer applied nor shown in the policy
editor. Migration `Policy/Migrations/MP1_0_2.php`: each policy with a gateway becomes policy routes (same incoming
interfaces, addresses / internet service, one route per protocol / port fragment of its services, appended in policy
order) to that gateway's interface and address (dynamic for DHCP / PPPoE gateways), the field is cleared; gateway
groups / unknown gateways are kept (not applied) and logged.

### 9.5 Static route rollback

The static route confirmation snapshot holds the whole `//OPNsense/PolicyRoute` section; a rollback now keeps the
current `policy_routes` (`scripts/policy_route/apply.php rollback()`), so it does not revert policy route edits.

### 7.9 Member outages without a default route (as built after the 15:17 incident)

- Probes use one routing table per member (FIB 1..n, `net.fibs` raised at runtime, never lowered): only the member's
  connected networks and a default via its gateway, kept in sync with the interface addresses by policy_sdwand;
  every probe socket (ping, HTTP(S), DNS, TCP, IPv4 / IPv6) sets `SO_SETFIB` and binds the member address. No probe
  depends on the main table (the WAN1 disable removed the main IPv4 default, the probes of WAN2 failed with
  "No route" and WAN2 was declared dead). Server names of checks are still resolved by the system resolver
  (cached, kept when resolution fails).
- Interface down / disabled / without address of the family: the member is dead at once (link check every second,
  `link` in the state file), no waiting for probes.
- A missing main default route with a usable member triggers an immediate decision; DefaultRoute installs it via
  the best usable member (all members dead: keep the current one while its interface is usable, else the first
  usable one, never a member without address).
- Locally originated packets (management replies, proxy, the firewall's DNS) need a route in the main table before
  pf can reply-to / route-to them: without any default nothing answered on WAN2 during the incident.
- On a default route change the DNS over HTTPS proxy (DNS settings) is restarted and Unbound's upstream state flushed.
- policy_sdwand logs exceptions of its main loop and goes on (a restart loses the member states).

Lab 2026-11-29 (WAN1 disabled through the interface API, and `ifconfig vtnet1 down`, WAN2 surviving): default
IPv4 + IPv6 via WAN2 within 1 s, management (GUI, SSH) on WAN2 answered throughout, firewall HTTPS v4/v6 and
proxied client HTTPS via WAN2; recovery after the 60 s hold-down. DNS: the configured upstreams (Quad9 only) refuse
queries from WAN2's addresses (REFUSED, plain and DoH, v4 and v6; Cloudflare / Google answer), so name resolution
fails while only WAN2 is up until the DNS settings get an upstream that serves WAN2.

### 7.10 Shared forwarding off (product default)

Firewall > Settings > Advanced "Shared forwarding" (`system/pf_share_forward`, `net.pf.share_forward` /
`share_forward6`) is turned off once on install / upgrade (PolicySdwan migration M1_0_2, applied by the plugin's
post-install with `system_sysctl_configure()`); the stock setting stays visible and later admin choices are kept.
Lab 2026-11-29 with it off: SD-WAN round robin (11 / 11 new sessions) and source IP (8 / 8 on one member, source node),
IPv4 + IPv6 (NAT66 per member through a temporary central SNAT rule), proxy outbound legs on both WANs (7 WAN2 / 1
WAN1), policy route forward (1.1.1.1:853 via WAN2) and stop, Local-In reply-to on WAN2 (GUI 200, SSH), WAN1 disabled
(defaults to WAN2 within 1 s, management on WAN2, DNS via Cloudflare on WAN2, Windows DNS + HTTPS with a 6 s gap,
recovery after the hold-down), flow IPS divert on steered sessions (route-to + divert-to rule matched, connections
OK). Not testable on the lab: NAT64 (no af-to rules deployed), responder resets (no flow-mode blocking policy).

### 7.11 SLA hysteresis, member order, ordered preference (as built)

- SLA targets: a met <-> missed change has to hold for `failtime` (met -> missed) or `recoverytime` (missed -> met)
  consecutive evaluations (once per second, at least 3). (The 10 % recovery band of the first version was removed in
  7.12: the probe window makes it redundant.) Before: Ping4 target 2 (jitter <= 5 ms) flipped 13 times per hour on WAN1, each
  miss shrank "lowest cost + load balancing" to OVH only (and with both missing, the first member of the rule's
  interface preference, OVH, took everything).
- Member order (tie-break of the implicit rule, the zone default route and zone preference with equal priority /
  cost) = port order (Network > Interfaces names, port2 before port3, then natural device order); the current holder
  of the default no longer wins ties. A rule's interface preference keeps the order the user gives.
- Rule editor: interface and zone preference are ordered lists (shared picker option `ordered: true`: numbered
  entries, drag handles, up / down buttons, new entries appended); the rules list shows the order ("1 OVHWAN, 2 WAN").

### 7.12 SLA measurement window (reference-verified)

- Reference health-check settings (CLI defaults / ranges): `interval` 500 ms (20-3600000), `probe-timeout` 500 ms
  (20-3600000), `probe-count` 30 (5-30: number of most recent probes for latency / jitter / loss), `failtime` 5 and
  `recoverytime` 5 (consecutive probes for dead / alive), `sla-fail-log-period` / `sla-pass-log-period` 0 (0-3600 s,
  logging only). Window = interval x probe-count = 15 s by default; SLA targets are compared with the window averages.
- Ours: same fields and defaults (probe count 5-30, interval >= 20 ms, timeout default 500 ms); probe count shown in
  the SLA editor (no longer advanced) with the window formula in the help; SLA targets on the window averages, held
  for failtime / recoverytime evaluations; no extra band. The SLA list has a "Window" column and the chart heading
  shows it ("last 30 probes ≈ 15 s"); the status file carries `probe_count` and `interval` per check.

### 7.13 Estimated bandwidth: utilisation and load balancing (as built)

Source: the interface editor's estimated bandwidth (`//OPNsense/PolicyNet/Interfaces/interface` `bw_up` / `bw_down`,
kbit/s, 0 or empty = none), read through `OPNsense\PolicyNet\Bandwidth::estimates()` (shared by traffic shaping,
`ShapingCompiler::interfaceBandwidth()` delegates to it). "down" = received by the interface (download on a WAN),
"up" = sent. `Members::resolve()` adds `est_up` / `est_down` per member.

Reference: member `weight` / `volume-ratio` are manual, spillover thresholds are kbit/s on the interface; the
interface's `estimated-upstream/downstream-bandwidth` only feeds the bandwidth quality criteria and the monitor, it
is not used to weight load balancing. Ours goes further, opt-in by entering estimates:

| Method | Without estimates (unchanged) | With an estimate on every member of the pool |
|---|---|---|
| Sessions (implicit) | manual weights, unset = 1 | unset weights: ratio of the upstream estimates (downstream when an upstream is missing) |
| Source IP, Source-Destination IP (implicit), Round robin / Source IP / Source-Destination IP (rule load balancing) | equal (manual weights not applied, as before) | same automatic weights (route-to entries repeated, slices weighted, proxy probability chain) |
| Volume | manual volume ratios, unset = 1 | unset ratios: ratio of up + down estimates |
| Inbound / Outbound / Bidirectional bandwidth | lowest absolute rate | lowest utilisation (rx ÷ down estimate, tx ÷ up, (rx + tx) ÷ (down + up)); switch when lower by 2 points and 20 % of the current utilisation; reason `bw_util_lowest` / `bw_util_hold`, `utilisation` per member in the decision |
| Spillover | kbit/s thresholds | new member fields `spillover_up_pct` / `spillover_down_pct` (1..100 % of the estimate), used while the kbit/s threshold of the direction is 0, converted in `Members::resolve()` |

- Shares (`Compiler::weights()`): any manual value in the pool -> manual (unset = 1); else automatic when every member
  has the estimate; else equal. `Compiler::ratio()` makes small integers (2 % per member, at most 100, divided by the
  common divisor): 900000 : 100000 -> 9 : 1, 1000 : 300 -> 10 : 3, 1000 : 1 -> 100 : 1.
- Model 1.0.3: `weight` / `volume_ratio` optional (empty = automatic); migration M1_0_3 turns the old default 1 into
  empty. Without estimates automatic = equal = what 1 : 1 did, so nothing changes until estimates are entered.
- Pages: zone list Download / Upload with the utilisation ("12.3 Mbps 41 %", amber >= 80 %, red >= 95 %, tooltip
  with measured and estimate; nothing without an estimate), Weight column (effective value, "auto" badge; zone row
  "auto from estimates 3:1"); member editor: % spillover fields, weight / volume ratio placeholder "auto", effective
  shares of the zone; rule editor: effective shares of the rule's members or whether the bandwidth method compares
  utilisation or rate (`GET /api/policy_sdwan/members/shares?members=&zones=&family=`); rules list criteria and
  implicit row with "auto from estimates 3:1" or the compared utilisations. Dashboard: Bandwidth legend and
  interfaces faceplate show the utilisation per direction (`bw_up` / `bw_down` in `/api/policy_net/interfaces/search_item`).
- Tests: `boundgate/tests/sdwan_compiler_test.php` (ratio, shares, every method with / without estimates, hysteresis);
  compile harness over the lab's sub-anchor contexts (every implicit algorithm x rule hash mode, fake prober state,
  `pfctl -nf` of every text): without estimates byte-identical to the code before (also with the migrated empty
  weights), with estimates WAN 300 / OVHWAN 100 Mbit/s: 3 : 1 pools, utilisation decisions, all texts parse.
- Lab 2026-11-30 (rule "Prefer WAN2", lowest cost + round robin; estimates WAN 300 / OVHWAN 100 Mbit/s set for the
  test, then cleared again = original state): sub-anchor `route-to { OVHWAN, WAN, WAN, WAN } round-robin`, 16 parallel
  5 MB non-proxied downloads from the Windows test host: 66.3 MB WAN / 23.2 MB OVHWAN (2.9 : 1), same run without estimates
  44.6 / 45.1 MB; 12 proxied HTTPS sessions 10 / 2 (proxy legs use the 75 % probability chain, random per connection).
  Zone list and dashboard (faceplate, Bandwidth legend) showed 79 % plain, 91-94 % amber, 97 % red with estimates of
  40 / 10 Mbit/s under four 8.8 Mbit/s downloads. After clearing the estimates every `ospolicy/sdw*` sub-anchor was
  identical to the pre-change capture (also after a full filter reload with the new code).

---

## 10. Interface zones (as built 2026-11-30)

Reference firewall (7.6.5, probe zones created and removed, screenshots `vm/shots/zone-ref1` .. `zone-ref4`):
- Network > Interfaces > Create New: Interface / Zone / Virtual Wire Pair. Zone dialog: Name, Block intra-zone
  traffic (toggle, **on** by default, CLI `intrazone deny`), Interface members (picker), Comments (0/127).
- List (Group By Type): own group "Zone" with a row per zone (Type "Zone", members in the Members column, no nesting);
  with SD-WAN enabled an "SD-WAN Zone" group shows `SD-WAN` (Type "SD-WAN Zone"). Disabled SD-WAN: no row.
- An interface used by firewall policies can not join a zone; a member can not join a second zone; a zoned member
  is not offered in firewall policy interface fields (the zone is). Zones are no static route device.
- Tunnel interfaces can be members (accepted: `ssl.root`, `l2t.root`); others refused as not eligible (aggregate
  dedicated to the switch fabric, WiFi mesh).

Ours (module PolicyNet): model `InterfaceZones` (`//OPNsense/PolicyNet/Zones`: name, block_intrazone, members,
description), helper `library/OPNsense/PolicyNet/Zones.php`, API `/api/policy_net/zones/*` (apply on save),
editor `/ui/policy_net/interfaces/zone[/<uuid>]`, list rows from `Zones::listRows()` (interface zones + SD-WAN zones
while SD-WAN is enabled; SD-WAN rows open `/ui/policy_sdwan#edit-zone=<uuid>`).
- Key `zone:<name>` in `PolicyInterfaceField` (`<InterfaceZones>Y` offers zones, `<ZoneExclusive>Y` hides members and
  refuses newly selected ones): firewall policies, central SNAT, traffic shaping policies. Local-In has no interface
  selection any more; static / policy routes and virtual IPs keep using interfaces (zones are no route target).
- `PolicyCompiler::expandInterfaces()` and `PolicyMatcher::expand()` expand a zone to its members.
- Block intra-zone traffic off: `PolicyCompiler::intrazonePolicies()` adds one implicit ACCEPT per ordered member pair
  after every configured policy (stable uuid label, built in an unsaved model instance). On: nothing (needs a policy).
- Validation: member of another zone, SD-WAN member, used on its own by a policy / central SNAT / shaping policy,
  reserved names (SD-WAN zone, interface identifier / description, any); rename and delete refused while referenced
  (where-used kind `ifzone`; zone membership is listed as a reference of the member interface, so a member can
  not be deleted). SD-WAN member add refuses interface zone members.
- Members: any assigned interface but lo0, interface groups and dynamic tunnel groups, so assigned tunnel
  interfaces (IPsec VTI, WireGuard) can join later without code changes.
- Open: policy lookup / diagnostics do not model the intra-zone implicit accept; DoS policies (not built yet)
  should use the same field options.
