# Traffic shaping (design, internal)

Policy & Objects > Traffic Shaping (module `PolicyShaper`): shared shapers, per-IP shapers, traffic shaping policies,
class based traffic shaping profiles applied to interfaces, and a monitor (Dashboard > Traffic Shaping Monitor).
The stock Firewall > Shaper (ipfw) moves to To Sort as "(replaced)": ipfw does not see SD-WAN steered (pf route-to)
packets (sdwan-design.md 7.10).

## 1. Reference behaviour (vm/shots/ts-ref/, CLI dumps there)

- Tabs Traffic Shaping Policy / Traffic Shaper (Shared / Per-IP switch; live Bandwidth Utilization and Dropped Bytes
  in the list) / Traffic Shaping Profile. Dialogs slide in, API preview, references.
- Shared shaper: name, priority high/medium/low, bandwidth unit kbps/mbps/gbps, maximum (0 = no limit) and
  guaranteed bandwidth, DSCP (6 bit), CLI only: per-policy (default: one bucket for all policies), multi-stage DSCP,
  CoS, overhead, exceed class.
- Per-IP shaper: maximum bandwidth per address, max concurrent (TCP / UDP) sessions, forward / reverse DSCP.
- Shaping policy: srcaddr, dstaddr, service, dstintf required, srcintf optional, schedule, internet service,
  users / groups, application / category, URL category; Then: shared shaper (forward), reverse shaper, per-IP shaper,
  shaping class ID; DSCP forward / reverse. First match, drag to reorder, implicit last row.
- Profile: default class (needs guaranteed > 0), entries class ID 2-31 / priority top..low / guaranteed % / maximum %
  (sum of guarantees <= 100), type policing (default) or queuing; interface: outbound shaping profile + outbound
  bandwidth in the GUI, inbound profile / bandwidth CLI only.
- Forward = direction of the session originator, reverse = replies.

## 2. pf / dummynet on FreeBSD 15.1 (lab 2026-11-29)

- `dnpipe` / `dnqueue` on match and pass rules, together with route-to, divert-to, nat-to, `user`, `set ( tos )`
  all parse and load. `dnpipe N` alone means BOTH directions: always write `( fwd, rev )` with 0 for none.
- pf_rule_to_actions() sets dnpipe / dnrpipe separately when non zero: a later rule can not clear a pipe.
- A packet goes through dummynet once (PF_MTAG_FLAG_DUMMYNETED). After a queued in-direction packet is re-injected
  the next pf pass of that packet is skipped: a pipe on "in on LAN" (upload) skipped the egress pass (SYN left WAN
  untranslated); a pipe on "in on WAN" (download) means the admission state never sees those replies.
  So shaping is placed on the LAST pf pass of each direction:
  - upload: egress state, `match out on <wan> ... received-on <src> dnpipe ( n, 0 )`,
  - download: admission state, `dnpipe ( 0, n )` via sub-anchors `ospolicy/tsd_<n>` called before the admission rule,
  - proxy's own connections (one local state for both directions): `match out ... user squid dnpipe ( fwd, rev )`.
- route-to (SD-WAN, policy routes): pf_route() runs the egress pass with the admission actions as defaults, so the
  egress state inherits the admission's download pipe and the download is queued on "in on WAN" anyway. Measured:
  one session capped correctly (15 of 20 Mbit/s through IPS, 76 MB, no stall), but the admission state misses the
  queued replies: with flow IPS those skip the divert (IPS gap) and under contention sessions share unevenly.
  Earlier answer: no download shaping for flow-IPS SD-WAN admissions; replaced by the pass-through queue below.
- WF2Q+ queues under one pipe give weighted sharing (80/20 measured 3.3 / 0.9 MB); a FIFO pipe let one session
  starve another: shapers use `type fq_codel` (per flow fairness). Pipe parameters: `mask` before `type` (dnctl reads
  the words after `type` as scheduler options and still exits 0).
- `dnpipe N` does NOT use the scheduler configured on pipe N: pf sends the packets to flowset N + 131072, attached
  to the pipe's internal FIFO scheduler (N + 65536, 50 slots, droptail; `dnctl pipe show` lists its counters, the
  fq_codel scheduler N stays at "0 buckets"). Lab 2026-11-29: the "fq_codel" shaper pipes tail-dropped 12-14% of the
  packets, uploads starved behind downloads. Only a queue attached to the pipe (`queue Q config pipe N`, rule
  `dnqueue`) uses the fq_codel scheduler (drops 0.7%). pf keeps ONE pipe / queue flag per state for both slots, so
  all slots of our rules are queues (shapers, per-IP shapers, pass-through, classes).
- pfctl shows the slots of a state only for pipes (`dummynet pipe (a b)`); states using queues print nothing. Which
  queue a state uses can not be read back: the monitor classifies states itself (section 3), retired queues are
  deleted only when no state older than their retirement remains.
- Scheduler instances expire when idle (`net.inet.ip.dummynet.expire=1`, several times per second on a busy pipe)
  and take their counters with them: apply() sets `expire=0` (idle instances kept; per-IP shapers keep one instance
  per address seen).
- Flow IPS + SD-WAN (route-to): the egress state inherits the admission state's download slot. The egress pass rules
  of IPS policies set `dnqueue ( 0, <pass-through> )`: a queue on an unlimited pipe that never holds a packet
  (fast path, `net.inet.ip.dummynet.io_fast=1`, set by apply()), so the reply reaches the admission state, is diverted
  to the IPS and queued in the download queue after the inspection (last pf pass). Verified: a 20 MB download through
  policy #150 grew "re-injected as outbound" by 14.5k packets; an HTTP request with Host sqlmapff.com to port 8080
  was dropped by the IPS (sid 2024855).
- Counters: pf state byte counters count IPS diverted packets twice (admission state, proxy legs: before the
  divert and when the packet comes back); the WAN side state also counts what the download queue drops later.
- The stock ipfw pipe "via vtnet1" (Firewall > Shaper) also queues WAN1 inbound packets: two dummynet passes on one
  packet; do not combine both shapers on one interface.
- Pipes live states use are never reconfigured or deleted (a changed shaper gets a new number; an unused number is
  deleted at the first reload 5 minutes later with no state referring to it). The 18:40-18:56 outage on the lab was
  NOT dummynet: sshlockout of the shared admin address after 6 failed logins as "administrator" (an scp that hit the
  firewall's sshd instead of the Windows port forward); pf disabled on the console made it answer briefly.

## 3. Design (as built)

- Model `//OPNsense/PolicyShaper`: shapers, per_ip_shapers, classes (2-31), profiles (entries as JSON), policies
  (sequence, srcintf / dstintf incl. SD-WAN zones, source / destination / internet_service_dst / services, schedule,
  traffic_shaper, traffic_shaper_reverse, per_ip_shaper, class_id, DSCP forward / reverse), interfaces (egress /
  ingress profile per interface key). Delete of a referenced object is refused (list of references).
- `ShapingCompiler` (called by PolicyCompiler::compile(), failures disable shaping for the ruleset, never the
  policies): first match via tags (egress `tse_done`, proxy `tsp_done`, sub-anchor `tsd_<if>` restored to `pin_<if>`).
  One dummynet slot per state direction: shared shaper, else per-IP shaper, else the class queue of the profile of
  the outgoing interface (download: first outgoing interface of the firewall policy with an ingress profile).
  DSCP: forward code on the egress state, reverse on the admission state (`set ( tos )` acts on both directions of a
  state; the later state on a packet's path wins).
- Objects: pipes 40000-41999, queues 42000-43999 (stock shaper 10000+), state `/var/db/ospolicy/shaper_pipes.json`.
  Shared shaper: one fq_codel pipe + queue PER DIRECTION (a shaper used forward and reverse = N down + N up; per
  policy: per shaping policy and direction). The ACKs of a download go into the upload queue and vice versa. Per-IP:
  pipes with `mask dst-ip` (download) / `mask src-ip` (upload) + queue. Profile: pipe of the estimated bandwidth
  (interface editor, egress: upstream, ingress: downstream), one WF2Q+ queue per class, weight = guaranteed % x
  priority factor (top 8, critical 4, high 2, medium / low 1), capped at 100. Pass-through: queue on a `bw 0` pipe.
  A changed object gets a new number; the old pipe / queue is kept unchanged ("retired", with kind / uuid / direction
  for the monitor) and deleted at the first reload >= 5 min later when no visible pipe reference and no state older
  than its retirement remain (queues before their pipe). policy.inc creates the objects before the rules use them;
  when one can not be created the ruleset is compiled again without shaping (a rule naming a missing object drops
  the traffic).
- Default objects (migration M1_0_1, only when no class exists / no profile "default"): classes 2 Voice / real-time
  (EF), 3 Video / interactive (AF41), 4 Business critical (AF31), 5 Default / best effort, 6 Bulk / background (CS1);
  profile "default" (not applied to an interface): priorities top / critical / high / medium / low, guaranteed
  20 / 30 / 30 / 15 / 5 %, maximum 100 %, default class 5. The reference has no default classes or profiles.
- ISDB: `Microsoft-Windows.Update` = host names of the documented Windows Update / Delivery Optimization endpoints
  resolved by the firewall's own resolver every 5 minutes (source format `dns`, addresses kept 6 hours) plus the
  AzureUpdateDelivery service tag; isdb.py also refreshes the table copies of the policy sub-anchors.
- `ShapingMatcher` (library): read only first match of the shaping policies for one session with the compiler's
  semantics (forward: real outgoing interface; reverse: shaping policy outgoing interfaces against the firewall
  policy's; proxy legs: no source / incoming interface conditions, one policy for both directions), reusing the
  firewall policy matcher (`DiagMatcher` public wrappers: addressMatch, internetServiceMatch, serviceMatch,
  scheduleActive). For many sessions it tests copies of the pf tables in PHP (`cachedTableTest()`).
- Monitor (`Monitor` library, `GET /api/policy_shaper/monitor/usage`): ONE row per shaper object (shared shaper,
  per-IP shaper, profile on an interface): download (reverse) and upload (forward) rate / bytes / drops summed over
  its per direction objects of all generations (current and draining), from the dummynet counters (fq_codel
  scheduler instances of the pipe, class queues), which see each packet once after the IPS. Sessions: live outbound
  states (wire side, pre-NAT source, `origif`) classified with ShapingMatcher (cached 4 s). Details tooltip: queue /
  pipe numbers. Double click a row: live sessions (`GET monitor/sessions?key=`): source, destination + host name
  (the resolver's cache, CNAMEs followed back to the name asked), service, interfaces, rate per direction (state
  byte deltas, proxy legs with IPS halved) and bytes.
- Policy tester: Traffic Shaping Policy tab, tool "Test" (`POST /api/policy_shaper/policies/test`, `ShapingTester`):
  source address, destination address or host name (resolved; internet services containing it from the ISDB
  lookup), protocol / port, incoming interface (default: route back to the source), outgoing interface (default:
  route lookup + SD-WAN choice of the Tracer), inspection path (as the policy decides / flow / web via proxy). Shows
  the firewall policy and SD-WAN rule / member, per direction the matched shaping policy with why the earlier ones
  did not match, shaper / per-IP / class, queue + pipe numbers with the current rate, DSCP, notes. The same result
  is the "Traffic shaping" step of Network > Diagnostics > Debug Flow (Tracer hook, step id `shaping`).

## 4. Lab results (2026-11-29, Windows client, policy #150 proxy + IPS to the SD-WAN zone)

- 2 Mbit/s test pipes: flow 8080 (route-to + IPS) 1.6-1.9 Mbit/s, proxied HTTPS down 1.87 / up 1.63 Mbit/s.
- Shared 20 Mbit/s shaper on destination 80.249.99.148: proxied leg + flow session + both WANs together 19-20 Mbit/s
  in the monitor, Cloudflare at the same time unshaped (400+ Mbit/s).
- Windows Update ISDB (34 v4 / 17 v6 resolved addresses + 144 / 40 AzureUpdateDelivery prefixes): flow-mode WU download
  shaped (the WU CDN served only 1-6 Mbit/s to the lab, so the 30 Mbit/s cap could not be reached); proxy-mode WU
  .cab blocked by the lab's file filter profile (not by shaping).
- DSCP: upload on the WAN 0xb8 (101110), download on the LAN 0x28 (001010).
- Per-IP 4 Mbit/s: download 3.4 Mbit/s, dummynet bucket per client; upload bucket per translated address.
- Profile with classes 80 / 20 on both WANs (20 Mbit/s estimated): single class session 10.6 Mbit/s; under
  contention erratic (route-to inheritance above).

## 4b. Lab results (2026-11-29 evening, queues instead of pipes, policy #150 proxy + IPS, both WANs, shaper 100mb)

| Test (client NIC = delivered) | before (dnpipe -> FIFO) | after (dnqueue -> fq_codel) |
|---|---|---|
| down 8 conn (port 8080, flow + IPS) | "114" | 82 test + other users of the queue; queue output 98-103 Mbit/s |
| up 8 conn | 100.1 | 96-99 (NIC 98.8) |
| down + up 8+8 simultaneous | "down 139-144, up 26-47" | down 79-96, up 31-49; download queue at 98-103, upload queue 40 with 0 drops |
| same, unshaped (temporary DSCP-only policy) | | down 127, up 53 |
| single 50 MB download, queue counter | | +52.1 MB (headers + retransmissions) |
| proxied HTTP download 2 conn | | 93 (NIC 99) |
| Windows Update via proxy (real) | | sched 30M: 28.9-32 Mbit/s |
| drops in a shaper | 12-14% (50 slot FIFO) | 0.7% (fq_codel) |

- The "leak" was a measurement artefact: the old ookla.ps1 started its jobs one after the other (summed per-job
  averages) and the WAN side state counters include packets the download queue drops later (170 Mbit/s on the WAN
  for 75 delivered with the FIFO). Delivered download never exceeded the cap.
- Upload below the cap during a simultaneous download is not caused by shaping: with shaping removed the same test
  gives down 127 / up 53 (path through the single IPS worker / lab WAN carries ~180 Mbit/s in total); the upload
  queue is not even full (0 drops).
- Monitor: 100mb row 99.7-103 Mbit/s down / 42-45 up during the combined test (client NIC 81 / 54; the queue also
  carried other sessions of the client); rates are 0 kbps only when idle.

## 5. Gaps

- Upload / download caps are per direction; nothing enforces a combined cap.
- Per-IP upload behind source NAT counts the translated address; max concurrent sessions stored, not enforced.
- Guaranteed bandwidth / priority of shared shapers are stored only (no hierarchy above a pipe); profile maximum %
  stored only (WF2Q+ queues can not be capped); one dummynet slot per direction (shaper and class do not combine).
- Live sessions / session counts are a classification (same rules as the compiler), not read from the states: a
  session created before a policy change is shown with the new result; the firewall's own TCP connections carrying
  an "admit:" label count as proxy legs. Retired queues linger while any state older than the change exists.
- Monitor rates of the queue include headers and retransmissions (dummynet bytes); the session rates are state byte
  deltas (wire side). Per-IP shapers: one scheduler instance per address is kept (expire=0).
- Tester: source is an address (no device / user picker yet); the download check uses the firewall policy's
  outgoing interfaces like the compiler; the reverse anchor is only called when some policy has an action.
- io_fast and expire are global dummynet sysctls (also affect the stock shaper).
- Proxy legs: no source / incoming interface / per-IP conditions (the client is not visible), no DSCP (the proxy
  steering rules reset the ToS they use as listener mark).
- Users / groups, application, URL category conditions and multi-stage DSCP / CoS are not implemented.
