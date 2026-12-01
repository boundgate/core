# Scan protection and known-scanner feeds

Request: block internet scanners (port scans of the WAN addresses) also when they come from countries the Geo
Blocking allow-list lets in. Observed: sources in AS201814 doing one-connection-per-port TCP scans of the WAN
addresses. User decision (2026-12-01): nothing of this is created or switched on by default; the administrator
decides (feeds, the Local-In policy and the scan protection are all off until enabled).

Two layers:

1. **Known scanners and attackers** (existing features): threat feeds + a Local-In DENY policy.
2. **Scan protection** (new): automatic, temporary blocking of sources that scan, the reference firewall's DoS
   anomalies `tcp_port_scan` / `udp_scan` with `action block` and `quarantine attacker`.

## 1. Known scanners and attackers (configuration only)

Policy & Objects > Threat Feeds: enable *Spamhaus DROP*, *DShield top attackers*, *FireHOL level 2* (DShield and
FireHOL are CC BY-NC-SA: the licence must be acknowledged in the feed dialog, non-commercial use only). Then
Policy & Objects > Local-In Policy:

| Seq | Name | Source | Destination | Service | Action | Log |
|---|---|---|---|---|---|---|
| 10 | Management sources (exempt from source blocks) | mgmt_whitelist | This firewall | ALL | ACCEPT | off |
| 20 | Known scanners and attackers | pol_rep_spamhaus_drop, pol_rep_dshield, pol_rep_firehol_level2 | This firewall | ALL | DENY | on |

ACCEPT in Local-In opens nothing; it exempts the management sources from the denies below it, so a feed listing the
administrator's address can never cut management. Local-In policies apply to all interfaces (no interface
selection since MLI1_0_1); the feeds hold public addresses only (checked: no private, interface or gateway address
is listed), so in practice only WAN-side traffic matches.

## 2. Scan protection

### Reference firewall (checked read only on the lab unit, 7.6.5, nothing saved)

`config firewall DoS-policy` (and `DoS-policy6`): per policy `interface`, `srcaddr`, `dstaddr`, `service`, then
`config anomaly` with 18 fixed sensors, each `status`, `log`, `action pass|block`, `quarantine none|attacker`,
`quarantine-expiry` (default `5m`), `quarantine-log enable`, `threshold`:

| Anomaly | Default threshold | Anomaly | Default threshold |
|---|---|---|---|
| tcp_syn_flood | 2000 | icmp_flood | 250 |
| tcp_port_scan | 1000 | icmp_sweep | 100 |
| tcp_src_session / tcp_dst_session | 5000 | icmp_src_session | 300 |
| udp_flood | 2000 | icmp_dst_session | 1000 |
| udp_scan | 2000 | ip_src_session / ip_dst_session | 5000 |
| udp_src_session / udp_dst_session | 5000 | sctp_flood / sctp_scan | 2000 / 1000 |
| | | sctp_src_session / sctp_dst_session | 5000 |

The reference thresholds are per second (hardware-assisted sensors). The lab unit has no DoS policy configured.

### Placement (decision)

A full "DoS Policy" page (per-interface policies with 18 sensors) needs per-packet rate sensors that pf has no
equivalent for (pf's `max-src-conn-rate` / `overload` only counts *passed* connections with state, never the
blocked probes of a scan). The two scan sensors are the ones that can be built from the filter log, so the first
version is a **"Scan protection" section in the Local-In settings** (Policy & Objects > Local-In Policy > Settings,
below Geo Blocking), named after the reference sensors in the help text and the event class. It can later move
into a DoS Policy page (same settings per interface) without changing the engine. Board item: "LATER: DoS Policy".

### Settings (`//OPNsense/Policy/LocalIn/general`)

| Field | Meaning | Default |
|---|---|---|
| `scan_enabled` | Block port scanners | off |
| `scan_interfaces` | interfaces watched and protected (usually the WANs) | none |
| `scan_tcp_ports` | distinct TCP ports (SYN without ACK) that block the source, 0 = off | 10 |
| `scan_udp_ports` | distinct UDP ports, 0 = off | 10 |
| `scan_window` | detection window, seconds | 300 |
| `scan_duration` | block duration, minutes (reference `quarantine-expiry`) | 60 |
| `scan_log` | log the packets dropped because the source is blocked | off |
| `scan_exceptions` | address objects / addresses never blocked (picker, one per row) | |

Threshold = distinct destination ports within the window (not packets per second): the observed scanners send one
connection per port every few seconds, a per-second rate would never trigger. Defaults chosen from a dry run over
26 hours of the lab's WAN filter log (`scanwatch.py simulate`): 10 ports / 300 s catches 46 sources, among them the
slow one-port-at-a-time scanners; 20 / 300 s only 11. Applied with the Local-In apply and its rollback timer.

### Engine

- **Detection**: `scripts/policy/scanwatch.py run` (daemon(8)-supervised, `scanwatchd.sh`), a log watcher like the
  login lockout, no packet code. It follows `/var/log/filter/latest.log` (the stream Log & Report reads) and
  counts, per source and protocol, the distinct destination ports of **blocked inbound** connection attempts on
  the selected interfaces: any blocking rule counts (default deny, Local-In implicit deny, Local-In / firewall
  policy denies, Geo Blocking). Open ports (passed) never count. TCP: SYN without ACK only (late packets of expired
  connections do not count). UDP: traceroute probes (33434-33534) and late answers from source ports 53, 123, 443,
  3478 are not counted (found in the dry run: the uplink provider's traceroute monitoring would otherwise be
  blocked). Requirement: the blocks must be logged (default deny logging is on by default; with "Strict" implicit
  deny its log switch).
- **Block**: the source goes into the pf table `<pol_scan_block>` (static alias `policy_scan.json`, external, so it
  persists over filter reloads), its states are killed (`pfctl -k`), the block is written to the system log and
  as a json line to `/var/log/ospolicy_scan/blocks.json`.
- **Enforcement**: anchor `ospolicy_scan`, referenced first in the main ruleset (before `ospolicy_geo`,
  `ospolicy`, `ospolicy_local`), so it works also while the Local-In policies are off and covers traffic to the
  firewall and through it (port forwards, routed networks):
  `block in [log] quick on <dev> from <pol_scan_block> to any label "ospolicy_scan:<ifkey>"`.
  Loaded by `ScanProtection::load()` from `policy_firewall()`; never fails closed (a refused anchor is emptied).
- **Expiry**: the daemon ends blocks after the duration (checked every 10 s) and re-adds active blocks missing in
  the table (reboot, flushed table). State: `/var/db/ospolicy/scan-blocks.json`.
- **Settings hand-over**: `ScanProtection::write()` writes the effective settings (devices, thresholds, the Never
  lock out list, the exceptions) to `/var/db/ospolicy/scan.json` when the rules are loaded, so the daemon follows
  the Local-In apply / rollback; the daemon is started / stopped with it (and at boot by the filter load).

### Never blocked

Private / special ranges (`10/8 100.64/10 127/8 169.254/16 172.16/12 192.168/16 224/4 240/4 0/8 ::1 fc00::/7
fe80::/10 ff00::/8`), every network and address of the firewall's interfaces (ifconfig, refreshed every 5 min),
the **Never lock out** list (System > Settings, Login lockout; holds `mgmt_whitelist` on the lab) and the
exceptions. Address objects are checked against their pf table (current content of any alias type). An exempt
source reaching the threshold is only written to the system log ("not blocking ... (never lock out ...)").

### Visibility

- **Local-In > Settings > Scan protection > Blocked sources**: source, detection (protocol, ports, interface, sample
  ports), since, remaining time; Unblock selected / Unblock all (system log names the administrator); a note
  whether the administrator's current address is exempt and why; warnings when off with blocks left or when the
  daemon is not running. API: `GET /api/policy/local_in/scan_blocked`, `POST scan_unblock {addresses}`,
  `POST scan_unblock_all` (ACL: Local-In).
- **Log & Report**: one security event per block, category `portscan` ("Port scan"), action block, class
  `tcp_port_scan` / `udp_scan`, signature "Port scan blocked: TCP port scan, 10 ports within 300 s on wan,
  blocked for 60 min", policy name "Local-In: Scan protection". With `scan_log` on, the dropped packets of a
  blocked source are sessions (denied, policy "Local-In: Scan protection", label `scan:block`).
- **Security dashboard**: engine "Port scan" in the timeline and "Events by Engine and Action" (no own KPI tile).
- configd: `policy scan list|unblock|unblock_all|start|stop|restart|status`; plugin service "Scan protection"
  (System > Diagnostics > Services) while on.

## 3. Gaps

- Only the two scan sensors; floods, ICMP sweep and session limits of the reference DoS policy are not built
  (pf has no per-packet rate sensor; a DoS Policy page would need its own design).
- Detection depends on logged blocks; a scan of ports some rule passes is not counted (they are open).
- Unblock needs no apply; blocks stay in the table (not enforced) while the setting is off and expire after it is
  switched on again.
- `blocks.json` is rotated at 1 MB by renaming (lines written in the same second as a rotation may not reach Log &
  Report).
- The Local-In feed policy's denied sessions show no policy name in Log & Report (the collector resolves firewall
  policy labels only); the security dashboard's "Threat feeds" tile counts firewall policies only.
- Policy diagnostics (Local-In matcher, tracer) do not know the scan block table.

## 4. Lab results (2026-12-01)

| Test | Result |
|---|---|
| Feeds | Spamhaus DROP 1816, DShield 20, FireHOL level 2 15479 entries; admin source, WAN / OVHWAN gateways, LAN and private addresses in none of them (`pfctl -T test`) |
| Local-In 10 (ACCEPT mgmt_whitelist) + 20 (DENY feeds, log) | in `ospolicy_local` (`match ... tag ospolicy_local_exempt`, then one block per feed table), applied with the rollback timer, confirm ok (session exempted by policy 10); real drops within seconds (6 / 1 / 1 packets); Log & Report: denied sessions of US / DE sources on WAN and OVHWAN |
| Detector dry run, 26 h of WAN filter log | 46 sources at 10 ports / 300 s, 11 at 20 / 300 s; uplink traceroute (UDP 33434+) false positive found and excluded |
| Anchor | `ospolicy_scan` first in the main ruleset (before `ospolicy_geo`), `pfctl -nf` ok, table `pol_scan_block` declared by the static alias |
| Enabled on WAN + OVHWAN (10 / 10 / 300 s / 60 min) | Local-In apply with rollback, confirm ok; settings file, daemon running; own address reported "never lock out mgmt_whitelist" |
| Live scanners, 8 min | none reached the threshold in that time (expected ~2 per hour from the dry run) |
| Log injection (TEST-NET-2 source, default deny SYN records on vtnet1) | 10th port: blocked within 1 s, table entry, states killed, system log, `blocks.json`, list API with remaining 3597 s, Log & Report security event "Port scan" / tcp_port_scan / "Local-In: Scan protection" |
| Private source (10.99.99.98) injected | not blocked, system log "not blocking ... (private)" |
| Manual unblock (API) | removed, system log "unblocked ... (manual by api)", counter of the source restarts |
| Table flushed by hand | active block re-added within 10 s |
| Expiry (state `until` set to now) | removed within 10 s, "unblocked ... (expired)" |
| Management | API / GUI / SSH via WAN, GUI via LAN (Windows client, curl 200) after every apply |
| GUI | page script and secdash.js syntax-checked (JavaScriptCore); screenshot not possible: headless Edge on the Windows client timed out loading the login page (curl from the same client: 200 in 0.02 s), not compared with the reference GUI yet |
| Cleanup | test events / sessions deleted, block table and state empty, temporary files removed |

### Left on the lab (user decides)

- Feeds Spamhaus DROP, DShield, FireHOL level 2: enabled (downloaded, licence acknowledged for DShield / FireHOL).
- Local-In policy 10 "Management sources (exempt from source blocks)": enabled (opens nothing).
- Local-In policy 20 "Known scanners and attackers": **disabled**. Switch on: Local-In Policy list, toggle it, Apply,
  confirm within 60 s.
- Scan protection: **off**, pre-filled with WAN + OVHWAN and the defaults. Switch on: Local-In Policy > Settings >
  Scan protection > Block port scanners, Save (applies with the rollback timer).
