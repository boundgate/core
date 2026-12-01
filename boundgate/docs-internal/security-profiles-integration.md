# Security profiles: policy integration contract

How firewall policies (module `Policy`) attach the security profiles of the engine modules
(`PolicyIps`, `PolicyProxy`, `PolicyDns`) through the framework module `PolicySecurity`.
This is the contract the later integration phase implements. Nothing here exists in the policy
model or compiler yet.

| Module | Owns | GUI |
|---|---|---|
| `PolicySecurity` | compatibility matrix, engine status, profile aggregation, validation, menu, overview | `/ui/policy_security/overview`, `/ui/policy_security/app_control` |
| `PolicyIps` | IPS profiles, certificate inspection profiles, inspection instances (one per profile pair, own divert port) | `/ui/policy_ips/ips`, `/ui/policy_ips/certificate` (to be shipped by the IPS module with its own Menu.xml entries `SecurityProfiles/IntrusionPrevention` order 50 and `SecurityProfiles/CertificateInspection` order 95; until then the overview shows these types without a link) |
| `PolicyProxy` | web filter, deep (SSL/SSH) inspection, AntiVirus profiles, proxy listeners (one port per profile set) | `/ui/policy_proxy/webfilter`, `/ui/policy_proxy/ssl`, `/ui/policy_proxy/antivirus` |
| `PolicyDns` | DNS filter profiles and their source network assignments | `/ui/policy_dns/profile` |

## 1. Compatibility matrix (single source of truth)

`OPNsense\PolicySecurity\Compatibility` (library), JSON via `/api/policy_security/matrix/*`.

| Type (key) | Flow-based | Proxy-based | Needs (components) |
|---|---|---|---|
| AntiVirus (`antivirus`) | limited: plain HTTP / FTP / SMTP / SMB files blocked by SHA-256 hash (known malware list) in-line; HTTPS not decrypted (passes unscanned), POP3 / IMAP not inspected (no file tracking in the engine); optional virus scan after the transfer logs and learns the hash, the next transfer of the file is blocked (see "Flow-based AntiVirus and File Filter", "Shared AntiVirus database") | allowed (note): HTTP / HTTPS scanned by the proxy (virus signatures + shared hash list); FTP / SMTP / SMB blocked by hash by the IPS file rules of the policy (scope `nonweb`, see "Proxy-based policies: FTP, SMTP, SMB"); POP3 / IMAP not supported, FTPS / SMTPS / SMB encryption not inspected | flow: `ips`, `av_flow`; proxy: `proxy`, `antivirus` (+ IPS engine for FTP / SMTP / SMB) |
| Web Filter (`webfilter`) | limited: HTTPS by server name only (no paths), blocked with a TCP reset, no block page; plain HTTP full URL + block page; Warning / Authenticate enforced as block, no quotas, QUIC blocked (see "Flow-based web filter" below) | allowed | flow: `ips`, `webfilter`, `webfilter_flow`; proxy: `proxy`, `webfilter` |
| DNS Filter (`dnsfilter`) | allowed | allowed | `dns` |
| Application Control (`appcontrol`) | allowed | allowed: every HTTP transaction of the listener (decrypted HTTPS with deep inspection, plain HTTP) on the inspection hop with a block page naming the application, the proxy's connections and the non-web traffic as in flow mode (see "Application Control on proxied traffic") | `appcontrol` (module PolicyAppControl + IPS engine), `ips` |
| File Filter (`filefilter`) | limited: file types (by content) of plain HTTP / FTP / SMTP / SMB, HTTPS passes; block page for plain HTTP downloads when possible, else reset | allowed (note): HTTP + HTTPS (deep inspection) downloads and uploads with a block page in the proxy; FTP / SMTP / CIFS rules by the IPS file rules of the policy (reset); POP3 / IMAP not supported, encrypted variants not inspected | flow: `ips`, `filefilter`, `filefilter_flow`; proxy: `proxy`, `filefilter` (+ IPS engine for FTP / SMTP / CIFS) |
| IPS (`ips`) | allowed | limited: HTTPS TLS metadata only (server name, certificate, fingerprints of the proxy's connections); **allowed** with a deep inspection SSL/SSH profile (`with_ssl.deep`): IPS inspects the decrypted web traffic and the proxy's connections | `ips` |
| SSL/SSH Inspection (`ssl`) | limited: certificate inspection only | allowed | flow: `ips`; proxy: `proxy` |
| SSL variant `none` (proxy "no-inspection") | allowed | allowed | flow: `ips`; proxy: `proxy` |
| SSL variant `certificate` | allowed | allowed | flow: `ips`; proxy: `proxy` |
| SSL variant `deep` | hidden: decrypts, needs proxy-based | allowed | `proxy` |
| any type, action DENY | hidden: profiles apply to accepted traffic only | hidden | - |

- `with_ssl` (IPS): the cell is refined by the variant of the SSL/SSH profile selected in the same policy
  (`Compatibility::withSsl()`, `resolveAll()` returns `types.ips.with_ssl.<variant>`); the editor shows the
  refined reason under the IPS field and repaints it when the SSL/SSH profile changes.
- States: `allowed` offered; `limited` offered, `reason` explains the limitation (shown next to the field);
  `hidden` not offered, `reason` says why (help text only).
- A type that is not hidden but whose components are missing is offered greyed out:
  `available: false`, `unavailable_reason` (with the package to install, `install`).
- Components (`OPNsense\PolicySecurity\Engines`): `ips` (module PolicyIps + IPS engine binary),
  `proxy` (PolicyProxy + web proxy, package `squid`), `antivirus` (PolicyProxy + virus scanner + ICAP,
  packages `clamav c-icap c-icap-modules`; the proxy module runs private instances, not the os-squid /
  os-clamav / os-c-icap plugins),
  `filefilter` (PolicyProxy: File Filter profiles + the proxy's file filter ICAP service), `av_flow` / `filefilter_flow`
  (PolicyIps, reported by its provider while the engine is installed: AntiVirus / File Filter profiles in the
  inspection instance of flow-based policies),
  `webfilter` (PolicyProxy), `webfilter_flow` (PolicyIps: the web filter profile enforced by the policy's
  inspection instance, available while the IPS provider's `status()` returns `webfilter_flow: {available: true}`,
  i.e. the engine is installed), `dns` (PolicyDns + resolver), `appcontrol` (PolicyAppControl).
  An engine module overrides the package check with its provider's `status()` (see 4).
- Non-web services in a proxy-based policy fall back to flow-based inspection (IPS, Application Control,
  DNS Filter apply; AntiVirus and Web Filter only to HTTP/HTTPS). The editor shows this as a note.

## 2. Fields to add to the policy model (`Policy.xml`, `policies.policy`)

| Field | Type | Default | Notes |
|---|---|---|---|
| `inspection_mode` | OptionField `flow` / `proxy` | `flow` | the reference firewall "Inspection mode"; hidden for DENY |
| `av_profile` | TextField (uuid), empty = none | empty | flow (hash list / file extraction in the instance) and proxy (virus scanner) |
| `webfilter_profile` | TextField (uuid) | empty | |
| `dnsfilter_profile` | TextField (uuid) | empty | |
| `appcontrol_profile` | TextField (uuid) | empty | not selectable until application control exists |
| `ips_profile` | TextField (uuid) | empty | |
| `filefilter_profile` | TextField (uuid) | empty | File Filter profile (model of `PolicyProxy`), both modes |
| `ssl_profile` | TextField (uuid) | empty | flow: a certificate inspection profile of the IPS module; proxy: an SSL/SSH profile of the proxy module (none / certificate / deep). Switching the mode clears it |

The field names are returned by the matrix (`types.<type>.field`), so the editor can map generically.
Plain TextFields (validated by the framework, not ModelRelationFields) because the profiles live in
three different models and a missing engine module must not break loading the policy model.

Validation (`Policy::performValidation()`), for every changed policy:

```php
$errors = \OPNsense\PolicySecurity\Profiles::validateSelection(
    (string)$policy->inspection_mode,             // flow | proxy
    (string)$policy->action,                      // accept | deny
    [
        'antivirus' => (string)$policy->av_profile,
        'webfilter' => (string)$policy->webfilter_profile,
        'dnsfilter' => (string)$policy->dnsfilter_profile,
        'appcontrol' => (string)$policy->appcontrol_profile,
        'ips' => (string)$policy->ips_profile,
        'ssl' => (string)$policy->ssl_profile,
    ]
);
// $errors: type (or "mode" / "action") => message; map the type to its field via
// Compatibility::types()[$type]['field'] and add a Phalcon Message on "<policy ref>.<field>".
```

`Profiles::validateSelection()` checks matrix and engine availability always, and the existence, variant and
usability (disabled profiles are rejected) of a profile for every installed engine module: every source is
read without a controller (provider class, engine library or the engine model, see 4), so an empty list
means "profile not found". Only a type whose list could not be read at all skips the existence check (logged).
The API (`/api/policy_security/matrix/validate`) runs the same checks; the editor calls it before saving. When the action changes to DENY, the editor clears the profile fields (they are hidden);
the API rejects a DENY policy with profiles.

## 3. API for the policy editor

All GET unless noted; privileges: "Security Profiles: Select profiles in policies" (grant together with the
Firewall Policy page) or "Security Profiles: Overview".

| Endpoint | Returns |
|---|---|
| `GET /api/policy_security/profiles/list?mode=flow\|proxy[&action=accept\|deny]` | `{type: [{uuid, name, description, available, reason[, variant]}]}`; hidden types and hidden profiles (deep SSL in flow mode, profiles limited to the other mode) are left out; `[]` for deny |
| `GET /api/policy_security/profiles/options?mode=&action=` | `{mode, action, notes: [..], types: {type: {label, field, page, state, reason, available, unavailable_reason, install, installed, variants?, profiles: [list rows]}}}`, everything for the editor in one call |
| `GET /api/policy_security/matrix/get` | `{modes, actions, notes, types: {type: {label, field, page, modes: {flow, proxy, deny: {state, reason, requires}}, variants?}}, engines: {component: {label, available, reason, install, package, running?, memory?}}}` |
| `GET /api/policy_security/matrix/resolve?mode=&action=` | `{mode, action, types: {type: {label, field, page, state, reason, requires, available, unavailable_reason, install, variants?}}}` |
| `POST /api/policy_security/matrix/validate` `{mode, action, selections: {type: uuid}}` | `{result: ok\|failed, errors: {type\|mode\|action: message}, warnings: [..]}` |

Client helper: `/ui/js/policy_security/profiles.js` (`PolicySecurity.options()`, `.fieldStates()`,
`.selectOptions()`, `.validate()`), load with `?v=<filemtime>`.
Editor behaviour (the reference firewall): "Inspection mode" toggle (Flow-based / Proxy-based) above a "Security Profiles"
section with one switch + select per type; DENY hides mode and section; hidden types are not rendered;
`available: false` renders the row disabled with `unavailable_reason`; `limited` shows `reason` under the
field; warnings from validate (e.g. web filter without deep inspection) show as a note, never block.
List page: a "Security Profiles" column with one badge per selected profile (type icon + name).

## 4. Engine module contract

Each engine module provides **both**:

1. A list endpoint (already used by the aggregator, invoked in process with the caller's request):
   - `GET /api/policy_ips/ips/list`, `GET /api/policy_ips/certificate/list` (variant `certificate`)
   - `GET /api/policy_proxy/webfilter/list`, `GET /api/policy_proxy/antivirus/list`,
     `GET /api/policy_proxy/ssl/list` (variant `deep`)
   - `GET /api/policy_dns/profiles/list` (exists)

   Accepted shapes: list, `{rows: [...]}`, `{items: [...]}`, map uuid => row. Row keys: `uuid` (or `id`),
   `name` (or `label`), `description` (or `comment`), optional `variant`, `modes` (`['proxy']` = only in
   proxy policies), `available` + `reason`, `enabled` (`"0"` = listed but not selectable).
2. Recommended: a provider class `OPNsense\<Module>\SecurityProfiles` implementing
   `OPNsense\PolicySecurity\SecurityProfilesProvider` (`profiles($type)`, `status()`), so validation
   and the compiler work without a controller (model validation, configd scripts). `status()` reports
   components (`ips`, `proxy`, `antivirus`, `webfilter`, `dns`) with `available`, `reason`, `install`,
   `running`, `memory` (bytes); it replaces the package check.

Lookup order per source in `Profiles::collect()`: provider class, engine library function (`library` in
`Profiles::sources()`, e.g. `OPNsense\PolicyIps\Engine::profileOptions()` rows `{value, label, description}`),
list endpoint. Endpoint paths are listed once in `Profiles::sources()`; menu URLs in
`PolicySecurity/Menu/Menu.xml`.

## 5. Compiler output per engine (`PolicyCompiler`, anchor `ospolicy`)

Only ACCEPT policies; DENY never carries profiles. All additions go to the rules of the policy itself, so
the first-match order of the policies stays the inspection order.

### IPS, flow-based web filter, certificate inspection, application control (`PolicyIps`)

- Every (IPS profile, certificate inspection profile) pair maps to one inspection instance with its own divert
  port (8101-8899; the core IDS keeps 8000). API of the IPS module (`OPNsense\PolicyIps\Engine`):
  - on policy save / apply: `Engine::syncInstances('policy', [['ips' => <ips_profile>, 'cert' => <ssl_profile
    if its variant is certificate>], ...])` (creates / removes instances, returns pair key => port), then
    `Engine::apply()`;
  - while compiling (read only): `Engine::divertPort($ips, $cert)` -> port for `divert-to`, or `null` when the
    traffic must pass uninspected (no instance, or a fail-open instance that is down);
  - divert state changes (instance stopped / started) run every executable in
    `/usr/local/etc/policy_ips/hooks.d`: the policy integration installs one that reloads the `ospolicy` anchor.
  The profile set of an instance is (IPS, certificate inspection, Application Control, web filter):
  `Engine::pairKey($ips, $cert, $app, $wf)` = `ips|cert` without the last two, `ips|cert|app` with Application
  Control only, `ips|cert|app|wf` (app may be empty) with a flow-based web filter; `Inspection::selection()`
  returns the set in that order, `syncInstances()` pairs take `app` / `webfilter`, `divertTarget()` /
  `portFor()` take them as optional last arguments. See "Flow-based web filter" below.
- Emit `divert-to <port>` on the policy's **admission** rule (`pass in quick on <srcif> ... tag pin_<if>
  keep state` -> `... divert-to <port> keep state`), the same form the IPS test hook loads
  (`pass in quick on <if> <af> proto { tcp udp icmp icmp6 } from <src> to ! (self) divert-to <port> keep state`).
  The state carries the divert, both directions are inspected. Traffic to `(self)` is never diverted.
- Admission rules are per incoming interface and do not know the outgoing interface: two policies with the
  same source / destination / services but different outgoing interfaces and different IPS profiles share
  the first one's admission rule. The compiler must emit a separate admission rule per (policy, divert
  port) and warn (policy list note) when an earlier policy shadows a later one with a different port.
- `divertPort()` already folds in the fail mode: emit `divert-to` only when it returns a port.

- **Re-injected packets** (lab finding 2026-11-29): the divert socket occasionally hands a packet back with
  the receiving interface of the *other* side of the flow (the first SYN of a client connection comes back as
  received on the outgoing interface; its retransmission is fine, about 1 in 100 connections, IPv4 and IPv6).
  The regular egress rule (`received-on <srcif>`) misses it and the implicit deny drops it. For every
  (srcif, dstif) pair of a diverted policy the compiler therefore emits an egress variant
  `pass out quick on <dstif> from <src> ... received-on <dstif>` (source `any` narrowed to
  `(<srcif>:network)`: a genuine packet with that source arriving on dstif is dropped by the admission
  anti-spoofing first), the SNAT classification rules of the pair are repeated with `received-on <dstif>`
  (same tag, so IPv4 is still translated), and DENY policies of such a pair get the same variant (an earlier
  DENY can not be bypassed by it). Policies without divert are compiled unchanged.

### Flow-based web filter (`PolicyIps`, `scripts/policy_ips/webfilter.py`)

A web filter profile (model of `PolicyProxy`) on a flow-based policy is enforced by the policy's inspection
instance. Profile fields used: block / monitor / warning / authenticate categories, URL filter, log all.

- **Host index** (`/var/db/policy_ips/webfilter/`, shared by all instances): the domains of the proxy module's
  category database (`/var/db/ospolicy_proxy/categories.db`, UT1, ~5.25 million) as sorted 64 bit FNV-1a
  hashes (`hosts-<version>.bin`, 8 bytes each) plus a 16 bit index into the distinct category masks per
  entry (`masks-<version>.bin`, 361 masks); `index.json` holds the category bit order and the masks. Build
  ~35 s, 180 MB peak, in the background (`webfilter.py index --apply`, re-applies the instances when done;
  until then only the URL rules are enforced). Rebuilt when the category database changes:
  `update_categories.py` (System > Updates "Web categories", the proxy module's own update) starts it after a
  new database when an instance has a web filter, and `configure.py` starts it when the index is stale.
  Files are versioned: running instances keep their files until they reload, the previous version is kept.
- **Why not datasets**: measured with the engine (8.0.8) on the lab box: a `dataset` (md5 or string) with the
  5.25 million domains costs 1.1 - 1.9 GB RSS per instance (one hash entry with its own lock per element) and
  8 - 35 s to load. The index costs ~52 MB per Lua state.
- **Rules** (sids 9600000-9699999, `metadata: ospolicy_wf <uuid>, ospolicy_how <how>`):
  `drop tls:client_hello_done ... (lua:webfilter_tls.lua)` (server name of the client hello),
  `drop http1:request_headers ... (lua:webfilter_http.lua)` (host + normalized URI of every request),
  `alert` on the same hooks for monitor (`flowint:ospwf_v,==,2`) and, with "log all URLs", for allowed
  (`==,3`), `drop quic` (noalert; browsers fall back to TLS, which is filtered), and `drop tls/http` pcre
  rules for regular expressions that have no Lua pattern equivalent (block / monitor by server name / host;
  such allow rules are ignored). The engine keeps one Lua state per rule and thread: two states (TLS, HTTP)
  each holding the index, loaded lazily on the first lookup in 64K-entry chunks.
- **Decision** (same as the proxy's `urlcheck.py block_verdict`): first matching URL rule (simple: domain +
  subdomains, optional path prefix; wildcard: fnmatch as Lua pattern; regex: translated when it only uses
  literals, `.`, classes, `\d \w \s`, `* + ?`, `^ $`), else the categories of the host and every parent
  domain (TLD excluded, as in the proxy): block > Warning / Authenticate (enforced as block: no page can be
  shown) > monitor. One category per site, as in the reference: the broad UT1 content buckets `adult` (a
  catch-all that also lists casinos, dating, lingerie, ...) and `mixed_adult` are dropped when the host / URL has
  any specific category, and only decide for sites that are in broad lists only (888casino.com: gambling + adult
  = Gambling). Security categories (malware, phishing, ...) are specific, so they always take part and the
  strictest action still wins. Proxy: `urlcheck.py Store.effective()` on the union of host, parent domains and
  URL prefixes (action, page, log); flow: `DECIDE` entries of masks without a specific category carry +65536 and
  are skipped when another entry of the host has one; Diagnostics lookup (`Lookup.php`) drops them the same way and
  says so ("Also listed as ..."). Quotas do not apply. HTTPS sees no path: URL rules with a path never match there.
  The scripts set flowints `ospwf_v` (1 block, 2 monitor, 3 allowed + logged), `ospwf_c` (category bit + 1),
  `ospwf_u` (URL rule + 1); eve logs them with the alert (`metadata.flowints`), Log & Report maps them to the
  category label, profile and policy (security row `webfilter`, the session's verdict / host name).
- **Verdict delivery**: HTTPS block = drop + TCP reset to the client, plain HTTP block = drop + HTTP 403 block
  page (URL, category, profile, client), both written by the reset responder (below).
- **Memory** (lab, all 60 categories, index of 5,246,371 domains): +120 MB per instance once both Lua states
  have loaded the index (an Application Control + web filter instance: 49 MB -> 169 MB); the selected
  categories do not change it. A live rule reload builds the new states next to the old ones (twice for a
  few seconds, ~4 s).
- Gaps: Encrypted Client Hello / connections without a server name are not categorized; HTTP/2 cleartext
  (h2c) is not inspected; no Warning / Authenticate pages, no quotas, no rating overrides; the server side of
  a blocked connection is not reset (its packets keep being dropped until the state expires).

### Flow-based AntiVirus and File Filter (`PolicyIps`, `scripts/policy_ips/filerules.py`)

AntiVirus and File Filter profiles (model of `PolicyProxy`: `antiviruses.antivirus`, `filefilters.filefilter`) on a
flow-based policy are the fifth and sixth member of the instance's profile set (`Engine::pairKey($ips, $cert, $app,
$wf, $av, $ff)` = `ips|cert|app|wf|av|ff` when one of them is set, other keys unchanged; instance fields `av`,
`filefilter`; `Inspection::selection()` pads the set). Proxy listeners get the File Filter as fifth key part
(`Listeners::key(wf, ssl, av, ips, ff)`, listener field `filefilter`).

- **Engine facts** (8.0.8, lab): file tracking (`filesha256`, `file.magic`, `file.data`, `filestore`) exists for HTTP 1/2,
  FTP data, SMTP, SMB and NFS; POP3 / IMAP rules are refused ("protocol pop3 doesn't support file matching"), MAPI
  (RPC) has none. The HTTP parser only tracks a body up to its `response-body-limit` (default 4 KB): bigger files
  were `TRUNCATED` and never hashed, AntiVirus instances raise `request/response-body-limit` and
  `stream.reassembly.depth` to the largest scanned file (`av_max_size`, default 10 MB). libmagic of a small ZIP is
  "data" (it needs the central directory): File Filter rules also match a content signature at the start of the
  file (`file.data; content:"PK|03 04|"; startswith;`, catalogue key `sig`) when the magic did not name it.
  A live rule reload of an instance completes only when its worker threads see a packet (an idle instance stays
  "reloading" until traffic arrives). `instances.py reload` therefore holds the control lock only while the engine
  builds the new detection engine (log "signatures processed", at most 300 s) and returns `waiting`; the switch is
  noticed later (`check_reloads()`: watchdog, apply, `status` field `reloading`), a change meanwhile is queued as
  `reload_pending` and reloaded by the watchdog after the switch (one reload per engine at a time). Lab: learned
  hash on an idle instance -> `reload` returned after 6 s, watchdog `{"waiting": [8101]}` in 6 s, no blocked
  watchdog runs; before, the reload held the lock for the full 600 s timeout.
  **Start at boot / watchdog:** `policy_ips_configure_do()` (rc.bootup) runs `export_config.php` + `instances.py
  apply` directly in the background (no longer `configctl policy_ips apply`: configd is restarted during the boot
  and a request sent at that moment was lost, lab 2026-11-29: no instance after a reboot, fail open for ~1 h). The
  watchdog (cron, every minute) starts every configured instance without a process unless it was stopped on
  purpose (`stopped`), a start is already queued (`start_pending`, 300 s) or its backoff runs (failed start, or a
  start within the last 10 minutes: 1, 2, 4 ... min, at most 1 h); before, it only restarted instances that had
  been up once in this boot (`state.json` is in `/var/run`, empty after a reboot). An instance without divert for
  more than 90 s is reported once: syslog error, `/var/log/policy_ips/health.json` (`down` / `up`) -> Log & Report
  security event (category `ips`, "Inspection instance N (...) is down (...): the traffic of its policies passes
  uninspected (fail open)" / "is blocked (fail closed)", attributed to the instance's policy), and the header
  notification System > Status (`System\Status\PolicyIpsStatus`, error, until it runs again or is dismissed).
- **AntiVirus** (sids 9500000-9549999, metadata `ospolicy_av <uuid>, ospolicy_how hash|exe|store`):
  `drop <http|ftp-data|smtp|smb> ... filesha256:<instance>/av_hashes.txt` per protocol of the profile. The hash is
  known when the file is complete; inline, the packet that completes it is inspected before it is forwarded and
  dropped, so the client never gets the whole file (lab: 4.8 MB exe, client received 4,837,947 of 4,838,208 bytes,
  then the reset). "Treat Windows executables in email attachments as viruses": `drop smtp ... file.magic` (PE).
  "Include mobile malware protection": APK / DEX hashes of the feed stay in the list. Hash list: the shared
  AntiVirus database (see "Shared AntiVirus database" below). The list digest is part of `policy.rules`, a changed
  list reloads the instance live. Memory: each `filesha256` rule loads its own table (2 MB hash table for a small
  list).
- **Virus scan option** (`flow_scan`, "Scan extracted files with the antivirus engine"): `filestore` of the selected
  protocols + eve `files` (`force-hash sha256`); the responder (thread `Scanner`) sends each stored file to the proxy
  module's clamd (INSTREAM, 127.0.0.1:3311; the proxy module starts clamd alone, without c-icap, when only flow
  profiles need it: `settings.json` `clamd`, `ProxyConfig::flowScanWanted()`), writes detections to
  `<log dir>/avscan.json` and removes the file (stale files after 10 min). Files of flows the responder already
  blocked are skipped. **Detection only**: the file has passed when the scan runs. The hash of a detected file is
  **learned** (responder thread `Learner`, `malware.py learn`): it joins the shared hash list, the instances are
  re-applied (live rule reload), so the next transfer of the same file is blocked in-line (lab, zipped EICAR not on
  the list: first download 200 + "Detected ... (not blocked: flow mode); hash added to the malware list, the next
  download is blocked", reload complete ~6-20 s later, second download blocked with the block page; IPv4 and
  IPv6).
- **Hold files until scanned** (`flow_hold`, `flow_hold_max` MB, default off / 5 MB, needs the scan option; plain
  HTTP only): an earlier note here said this was not feasible because a Lua rule can not wait for the scanner. It
  does not need to: engine 8.0.8 has packet-scoped drops (`drop:packet`, scopes `packet` / `flow`), so only the
  packet that completes the file is discarded; the stream already holds its data, the sender retransmits it.
  Rules (`filerules.py`, `ospolicy_how hold`, both `noalert`):
  `drop:packet http ... filesize:<max+1; file.magic; pcre:!"/<text, image, font types>/i"; flowint:ospav_h,+,1;`
  and `drop:packet tcp ... flowint:ospav_h,isset; lua:av_hold.lua;`. The Lua script (no I/O unless the flow has an
  undecided held file) reads `/var/run/policy_ips/i<port>.hold`, lines `<flow id> <files decided> clean|infected`,
  written by the responder's `Holder` thread (own FIFO queue, scans held files before the after-transfer scans,
  verdict cache by hash): clean -> the retransmission passes and the transfer completes; infected -> the flow stays
  dropped, the responder answers from the hold rule's drop event (block page "Virus blocked" when the dropped packet
  carries the response headers, otherwise a reset), learns the hash, logs `held: true` (Log & Report: "Blocked by
  AntiVirus ... (held until scanned)"). No verdict within 60 s (responder down, queue full): the Lua script passes
  the flow (fail open), a scanner error counts as clean. Files above the size, truncated files (beyond the
  reassembly depth) and excluded types are only scanned afterwards (detect only).
  Lab (Windows client, ftp.gnu.org over plain HTTP, httpbin.org; IPv4 and IPv6, every file intact = same SHA-256):

  | File | Without hold | Hold, first scan | Hold, known to the scanner |
  |---|---|---|---|
  | 594 KB tar.gz | 0.7 s | 2.8 s (scan 1.1 s) | 1.0 - 1.1 s |
  | 1 MB tar.gz | 0.8 - 0.9 s | 3.1 s (scan 1.9 s) | 1.1 - 1.3 s |
  | 4.8 MB zip (many exe inside) | 1.8 s | 6.9 - 10.9 s (scan 3.7 - 4.8 s) | 2.4 - 2.9 s |
  | zipped EICAR not on any list | passes (detected afterwards) | blocked on the first download, block page in 0.2 s | - |
  | 25 s scan (delay injected) | - | completes at 40.4 s, intact | - |

  The extra delay is the retransmission timer of the sender: after the verdict the next retransmission (0.2, 0.4,
  0.8, ... s, doubling) carries the last segment, so a slow scan costs up to twice its time; senders retry for
  minutes (Linux ~15 retries), a 25 s scan was harmless. Web page parts (HTML, text, scripts, JSON, images, fonts)
  are excluded, otherwise every page element would wait at least one retransmission. Not held: FTP (the file is
  only complete when the data connection closes, after the data has passed), SMTP / SMB (untested), HTTPS (not
  decrypted in flow mode), proxy-based policies (the proxy scans before delivering anyway). A 38 MB download (above
  the depth) was not held and passed intact.
- **File Filter** (sids 9550000-9599999, metadata `ospolicy_ff <uuid>, ospolicy_rule <n>, ospolicy_rulename <name>,
  ospolicy_type <id>`): per rule, protocol, direction (incoming = `to_client`, outgoing = `to_server`; SMTP files
  only travel to the server) and file type one signature on `file.magic` (catalogue
  `scripts/policy_proxy/filetypes.json`: libmagic substrings, `magic_not`, content `sig`; scripts also by name),
  monitor = alert, block = drop. First match wins: a (protocol, direction, type) an earlier rule covers is left
  out of later rules; "password protected only": ZIP (encryption flag of the first entry), Office ("CDFV2
  Encrypted"), PDF (`/Encrypt`), other types never match such a rule.
- **Verdict delivery** (responder, `respond.json` `page_av` / `page_ff`): a dropped HTTP response gets the block page
  ("Virus blocked" / "File blocked") when the dropped packet also carries the response headers (its payload is
  longer than the body bytes the alert reports + 32), otherwise a reset; other protocols and uploads are reset.
- HTTPS is never decrypted in flow mode: AntiVirus and File Filter only see plain protocols (the editor shows a
  warning, the matrix says so). Proxy-based policies with deep inspection cover HTTPS.

### Proxy-based policies: FTP, SMTP, SMB (file signatures in the policy's inspection instance)

The proxy only carries HTTP / HTTPS (ports 80 / 443 are redirected to the listener); the rest of a proxy-based
policy's traffic is admitted with `divert-to` the policy's inspection instance when it has one. When the policy's
AntiVirus profile inspects FTP, SMTP or CIFS, or its File Filter profile has a rule for one of them
(`Inspection::nonWebFiles()`), `Inspection::selection()` adds the AntiVirus / File Filter profiles to the policy's
IPS profile set with a seventh member `nonweb` (`[ips, '', app, '', av, ff, 'nonweb']`, instance field
`files_scope`, `Engine::pairKey(..., $scope)` appends `|nonweb`). The instance exists even without an IPS profile
(then the compiler does not divert the proxy's own connections to it: `files_only`, `proxyInspectionRules()`).
`filerules.py` leaves out every HTTP signature for scope `nonweb` (AntiVirus `ftp-data` / `smtp` / `smb` hash
drops, File Filter `ftp-data` / `smtp` / `smb` rules): the proxy's outgoing connections and the inspection hop's
replay of decrypted HTTPS pass the same instance, so web files are decided once, by the proxy (ICAP file filter +
clamd). Log & Report attributes the instance's events to the proxy-based policy (`security.py ips_context()`,
scope `nonweb`). Encrypted variants (FTPS, SMTPS, SMB 3 encryption) and POP3 / IMAP are not inspected.

Lab (Windows client, proxy-based policy "Windows" with AntiVirus "default" (HTTP, FTP, SMTP, CIFS) + File Filter
"Test" (block exe, dll, elf, ...) + IPS): FTP download of a Windows installer (ftp.gnu.org) reset at the first data
packet, 0 bytes received, event "OSPOLICY FF Test ... exe block" (IPv4 and IPv6); FTP download of a harmless file
whose hash was added temporarily blocked by "OSPOLICY AV default known malware (FTP)" (IPv4 and IPv6); HTTP / HTTPS
downloads produce only the proxy's event (instance alert count unchanged, one proxy file filter event).
**FTP hash limitation** (both modes): for `ftp-data` the engine closes the file (and computes its SHA-256) only when
the data connection ends; the data segments have already been forwarded, the drop hits the following ACK / FIN. Lab:
README (288 bytes) with a listed hash: client received 288 / 288 bytes, curl exit 0, event "blocked" + responder
reset. So an FTP AntiVirus hash match is effectively detect + reset, not prevention; File Filter (type from the
first bytes) does block FTP in time. SMB: not testable in the lab (no SMB server outside the firewall; SMB is
not routed to the internet); the signatures load (`smb` file tracking, engine 8.0.8).

### Shared AntiVirus database (`scripts/policy_ips/malware.py`, System > Settings > AntiVirus Database)

One malware database for both AntiVirus modes:

| Part | Content | Used by |
|---|---|---|
| Virus signatures | ClamAV `main` / `daily` / `bytecode` in `/var/db/clamav` (freshclam, private config of the proxy module) | proxy-based AntiVirus (c-icap -> clamd), flow-based scan option (clamd INSTREAM) |
| Hash list: built-in | EICAR test files (eicar.com, eicar_com.zip, eicarcom2.zip) | both |
| Hash list: feed | MalwareBazaar "recent additions" export (48 h, the administrator's own Auth-Key; abuse.ch fair use, commercial use may need a subscription; **not** CC0, the legacy keyless exports answer 410 since 2026-10-21), rolling list `/var/db/policy_ips/malware/feed.tsv`, at most 250,000 | both |
| Hash list: learned | files the flow-based scan option detected, `/var/db/ospolicy/av_learned.tsv` (sha256, first seen, last seen, detection), dedup, at most 10,000, expire with the retention (days since the last detection) | both |

- Flow mode: `filesha256:<instance>/av_hashes.txt` (built-in + feed + learned; without "mobile malware protection"
  the feed's APK / DEX entries are left out).
- Proxy mode: the whole list is exported as a ClamAV custom hash database `/var/db/clamav/ospolicy.hsb`, one line
  `sha256:*:OSPOLICY.<Builtin|Feed|Learned>.<name>:73` (size unknown: `*` needs functionality level 73, the lab
  runs ClamAV 1.5.5); clamd reports `OSPOLICY....UNOFFICIAL`. After a feed update / change `malware.py` sends clamd
  `zRELOAD` (no restart: c-icap keeps its connections; `ConcurrentDatabaseReload no`, so scans wait for the ~5-20 s
  reload); a failed reload is retried on the next update (`clamd_reload_pending`). Learned hashes only rewrite the
  file without a reload (clamd found those files itself; its hourly SelfCheck or the next freshclam run loads
  it). `proxyctl.sh` writes the file before clamd starts. freshclam leaves the file alone.
  Lab: a harmless file (python LICENSE, sha256 3b2f81fe...) added temporarily -> HTTPS download through the
  proxy-based policy blocked with the virus page (`Threat=OSPOLICY.Learned.Lab.HarmlessTest.UNOFFICIAL`, IPv4 and
  IPv6), removed with `malware.py forget` -> passes again.
- `malware.py update | status | hsb [--no-reload|--force] | learn <sha>=<name> ... | forget <sha> ...` (one
  writer at a time, lock `/var/db/policy_ips/malware/.lock`). `learn` / `forget` re-apply the inspection
  instances (`export_config.php && instances.py apply`).
- Settings: System > Settings > AntiVirus Database (`/ui/policy_proxy/avdb`, `PolicyProxy\Api\AvdbController`,
  ACL "System: Settings: AntiVirus Database"): feed on / off, Auth-Key (password field, never sent back: only
  `key_set`; empty keeps the stored key, "Remove the stored key"), retention days, status of both parts, "Update
  now". Stored in `OPNsense/PolicyProxy/general` (`av_feed`, `av_feed_key`, `av_feed_days`, same nodes as before,
  so an existing key carries over); the AntiVirus profile page only shows a one-line status with a link
  (`set_av_settings` no longer accepts the feed keys).
- System > Updates: one item "AntiVirus database" (`PolicyUpdates\Providers\Antivirus`, id `av`, every 4 h):
  version `main N · daily N · bytecode N · hash list N`, extra rows built-in / feed / learned counts, retention,
  signature build date; update = freshclam (at most once an hour, mirror limit; skipped with a note otherwise) +
  `policy_ips malware_update` (feed, retention, `.hsb` + clamd reload, instance re-apply). Errors are redacted,
  the Auth-Key is never part of a message.
- Log & Report: a learned detection is the scan event with "; hash added to the malware list, the next download is
  blocked"; the next transfer is the usual hash block event ("known malware (SHA-256 list)").

### Proxy-based File Filter (`PolicyProxy`, `scripts/policy_proxy/filefilter.py`)

ICAP service on 127.0.0.1:1348 (runs as the proxy user, `proxyctl.sh`, `filefilter.json` from `ProxyConfig`),
REQMOD (uploads) and RESPMOD (downloads) per listener
(`icap://127.0.0.1:1348/<reqmod|respmod>/<listener http port>`, `bypass=off` while the global setting "fail closed"
is on, see below). It advertises `Preview: 4096`: the type is sniffed from the content (`filetypes.py`: PE (EXE /
DLL by the characteristics flag), ELF, Mach-O, OLE (MSI by its CLSID, encrypted Office), ZIP (Office / APK / JAR by
the entry names, encryption flag), PDF, RAR, 7z, gzip / bzip2 / xz, tar, CAB, ISO, `#!` scripts), the rules
(protocol `http`) decide: allow / monitor = `204` (the body never passes through the service), block = `200` with a
403 block page.
- **Uploads**: a multipart body is read completely (`100 Continue` after the preview); `MultipartScanner` finds every
  file part wherever it starts (delimiters across chunk borders) and judges each by its own name, content type and
  first 64 KB. The body stays with the proxy (`Allow: 204`) or is spooled here (memory up to 4 MB, then a
  temporary file) and echoed. A block before the end of the body answers at once and drops the ICAP connection
  (the upload is cut short, nothing reaches the server). Other bodies are judged by their first bytes.
- **Ranges** (chosen approach: fetch from the start, not "identify only ranges starting at 0", which a client
  evades with `bytes=0-0` + `bytes=1-`): on a listener whose profile has download rules, a request whose Range can
  not be identified (not starting at 0, shorter than 4 KB, several ranges, suffix range) for a URL not identified
  before is sent without `Range` / `If-Range` (REQMOD rewrite, `event: range` in the log): the server answers with
  the whole file (200), which is identified like any download; HTTP clients accept a 200 to a range request.
  URLs identified by content are remembered for 1 h (20,000 URLs): their later range requests (resume, media
  seeking) keep the Range and get the remembered type. A 206 from the middle of a file without that memory
  (service restarted between request and response) falls back to name / content type.
- **Content encodings**: gzip / deflate (zlib), brotli (python module `brotli` when installed, else the library of
  the package brotli via ctypes, `libbrotlidec.so.1`). On file filter listeners squid replaces an Accept-Encoding
  that offers anything else (zstd, sdch, dcb, dcz, compress, bzip2, lzma, xz, exi, `*`, and br without a decoder) by
  `gzip, deflate(, br)` (`request_header_access` / `request_header_replace`); a server that still answers with
  another encoding falls back to name / content type.
- **Fail closed** (global setting `general.fail_closed`, default on, File Filter page card "Inspection services",
  API `service/set_service_settings`): the file filter and antivirus `icap_service` lines get `bypass=off`, a service
  that is down blocks the transfer with squid's `ERR_ICAP_FAILURE`, replaced by the page "Content inspection
  unavailable" (`pages/ERR_ICAP_FAILURE`, also shown for a fail-closed inspection hop and the portal). Off: the
  file filter passes (`bypass=on`), the antivirus follows its own `av_failopen`.

Per
listener the services of a vectoring point run as one chain: RESPMOD inspection hop -> file filter -> antivirus,
REQMOD inspection hop -> file filter. Verdicts are json lines in `/var/log/ospolicy_proxy/filefilter.log` with the
client connection (`X-Ospx-Conn`).

### Reset responder (`scripts/policy_ips/responder.py`)

The engine's `reject` can not work in divert mode (lab, 8.0.8): its reset is written to a raw socket, leaves
through pf, matches the state of the diverted connection, is diverted back into the same instance and dropped
with the rest of the dropped flow (eve: `drop` event `to_client`, `len 40`, `rst: true`); FreeBSD IPv6 raw
sockets can not carry the spoofed header at all (`libnet_write_raw_ipv6(): Permission denied`). Therefore:

- `configure.py` writes every `reject` rule (IPS action Reset, Application Control Reset, web filter TLS
  block) as `drop` and lists its sid in `<instance>/respond.json` (`reset`, `page` (web filter HTTP block),
  `profile`).
- `responder.py` (daemon, started / stopped by `instances.py` with the instances, pid
  `/var/run/policy_ips/responder.pid`, counters `responder.json`) follows the instances' `eve.json` (kqueue)
  and for the first dropped packet of such a flow writes an Ethernet frame onto the client's interface
  with bpf (below pf: nothing is filtered or diverted): a TCP RST+ACK from the server with the client's next
  expected sequence number (ack of the dropped client packet; RFC 5961 exact match), or the HTTP 403 page +
  FIN (the request is never acknowledged). Interface and MAC addresses from `route get` + `arp` / `ndp`
  (gateway MAC for routed clients), cached 60 s. Lab: curl fails after 0.06-0.10 s ("Connection was reset")
  instead of a 15 s timeout, IPv4 and IPv6.

### Proxy-based policies (`PolicyProxy`)

- Each distinct combination (web filter, SSL inspection, AntiVirus) maps to one proxy listener (loopback
  intercept HTTP port + ssl-bump HTTPS port), managed by `OPNsense\PolicyProxy\Listeners`:
  on policy apply `Listeners::sync($mdl, 'policy', [[webfilter, ssl, antivirus], ...])` (or
  `Listeners::ensure(...)` per combination), then the proxy service reconfigure; the compiler reads the
  listener ports from `Listeners::rows($mdl)` (read only).
- NAT is evaluated before every filter rule and a redirected packet no longer carries its original
  destination, so the redirects must reproduce the policy order themselves. Rules (all mandatory):
  1. **Never redirect traffic to the firewall itself**: the proxy rdr rules are preceded by
     `no rdr on <srcif> proto tcp from any to (self) port { 80 443 }` (all interface addresses incl. IP alias /
     CARP VIPs; add `to <vips>` if VIPs are kept in a table that is not part of `(self)`), or each rdr is
     written `to ! (self)` when its destination is `any`. Do not write `to { <dst> !(self) }`: pf expands a
     list with a negated member into separate rules, the negated one matches everything else. Otherwise a policy with destination `any` sends the clients' connections to the web GUI (443)
     into the ssl-bump listener and locks the admins out.
  2. **Plain `rdr`, never `rdr pass`**, tagged per policy: `rdr pass` skips the filter, so an earlier DENY
     policy (or schedule / user condition) would be bypassed for 80/443.
  3. **Policy order in the nat chain**: walk the policies in order; for every enabled policy before a proxy
     policy that can match TCP 80/443 (DENY policies, flow-based ACCEPT policies, proxy policies with a
     different listener) emit a `no rdr` with that policy's match (source, destination, interface, address
     family; ports 80/443) before the later proxy rdr. Conditions a nat rule can not express (schedule,
     user, outgoing interface) are dropped from the `no rdr`, i.e. it covers a superset: the traffic is then
     not proxied and is decided by the filter rules (fail closed, see 4). The editor shows a note on the
     proxy policy when an earlier policy shadows part of it this way.
  4. Per proxy policy, in the policy's own position in the filter rules:
     ```
     no rdr on <srcif> <af> proto tcp from any to (self) port { 80 443 }                    # rule 1, once per interface
     no rdr on <srcif> <af> proto tcp from <earlier src> to <earlier dst> port { 80 443 }   # per earlier policy, see 3
     rdr on <srcif> <af> proto tcp from <src> to <dst> port 80  tag PSEC_<n> -> 127.0.0.1 port <http>
     rdr on <srcif> <af> proto tcp from <src> to <dst> port 443 tag PSEC_<n> -> 127.0.0.1 port <https>
     pass in quick on <srcif> <af> proto tcp from <src> to 127.0.0.1 port { <http> <https> } tagged PSEC_<n> keep state
     ```
     (`::1` for inet6). The policy's
     normal admission rule is emitted for its **non-web** services only (flow-based profiles, IPS divert as
     above: the proxy fallback); it must not pass TCP 80/443, so web traffic that was not redirected (rule 3
     superset, listener down and fail-closed) falls through to the later policies / the implicit deny
     instead of passing uninspected.
- **IPS on proxied traffic** (proxy policy with an IPS profile; the listener key includes the IPS profile,
  `Listeners::key(wf, ssl, av, ips)`, so one listener feeds exactly one inspection instance, the `(ips, '')`
  pair of the flow fallback):
  1. *Outgoing connections of the proxy* (TLS metadata: SNI, certificates, JA3/JA4; plain HTTP when the
     listener has no inspection hop): squid marks them per listener (`tcp_outgoing_tos`, DSCP local-use pool
     `xxxx11`, 16 marks, `Listeners::mark()`), the anchor diverts them by mark + proxy user and clears the mark:
     `pass out quick <af> proto tcp from (self) to ! (self) tos 0x0c user squid flags S/SA divert-to <port> keep
     state scrub (set-tos 0x00)` (both families, no interface: whichever route the proxy takes). The state
     carries the divert, both directions are inspected. Firewall originated traffic is never translated by
     policy rules (they match `received-on`), it leaves with the interface address, Central SNAT is untouched.
  2. *Decrypted content* (deep inspection only): squid never hands decrypted data to another socket (lab,
     Squid 7.7: a bumped request is pinned to squid's own server TLS connection, forcing a `cache_peer` gives
     `ERR_CANNOT_FORWARD`; an `originserver` peer gets a TLS handshake; client-first bumping tunnels through a
     proxy peer with CONNECT + TLS). The plain text hop is therefore an ICAP replay: REQMOD + RESPMOD of every
     decrypted (and, on these listeners, plain HTTP) transaction go to the inspection hop service
     (`scripts/policy_proxy/ipshop.py`, asyncio, runs as squid, ~30 MB), chained before the AntiVirus
     (`adaptation_service_chain ospx_ipsav_<n> ospx_ipsr_<n> ospx_av`). It replays the transaction as an
     ordinary HTTP exchange (origin-form request line, Host, response headers + body) on one TCP connection
     `127.0.0.3:<eph> -> 127.0.0.4:<http port + 10000>` over the internal loopback `ospx0` (cloned `lo`,
     renamed, created / destroyed by `proxyctl.sh`, never assigned, no checksum offload, IPv6 disabled; lo0 can
     not be used, pf skips it). The anchor diverts the hop port to the instance, **both directions on their way
     in and without state** (`pass in quick on ospx0 ... no state divert-to <port>`): with a state the replies
     are diverted on the way out, and packets diverted outbound on a loopback came back with a broken IP header
     checksum (0.2 MB/s). Verdict: bytes written on one side must arrive on the other within 4 s, otherwise the
     IPS dropped them: block page (`X-Ospx-Block: ips`) for the request and the first 64 KB of the response
     (held back), a truncated response later in the body. The response body is pipelined (the hop writes as
     squid delivers, what passed the IPS goes back to squid). `adaptation_meta` passes the master transaction
     id (request + response on one hop connection) and the client connection (`%>a %>p %>la %>lp`).
     HOME_NET of the instances (PolicyIps export) adds the firewall's own addresses and the hop client, and
     excludes the hop sink (`!127.0.0.4`), so the hop looks like client -> outside server to the signatures.
  3. Fail open / closed as for flow: instance down and fail open: the rules without `divert-to` (mark still
     cleared, hop passes uninspected); fail closed: `block return` for the mark (squid shows its connection
     error) and for the hop (block page "inspection unavailable"); hop service down: ICAP `bypass=on` (open) or
     `off` (closed, squid's ICAP error page).
  4. Engine: the IPS instances run `runmode: workers`. With `autofp` the divert capture re-injects a packet
     with the socket address of the last *received* one (verdict from another thread): outbound packets came
     back inbound with an unfinished IP checksum and were dropped, inbound ones on the wrong interface (the
     re-injection finding above). Lab: flow IPS 0.68 -> 9.8 MB/s, proxied HTTPS with the hop 9.3 MB/s (link
     ~10 MB/s), added latency ~3 ms (HTTPS) / ~11 ms (HTTP) per transaction.
- QUIC (UDP 443) is blocked for proxy policies with web filter or deep inspection, so browsers fall back to TCP.
- **Application Control on proxied traffic** (proxy policy with an Application Control profile, with or without an
  IPS profile): the App Control profile is the sixth part of the listener key (`Listeners::key(wf, ssl, av, ips, ff,
  app)`, listener field `app`, `Policy\Inspection::selection()`), so policies with the same web profiles but different
  App Control profiles get their own listeners; `rows()` gives every listener with IPS or
  App Control a DSCP mark and a hop port (also without deep inspection: plain HTTP always goes through the hop).
  The anchor diverts both to the policy's inspection instance (`ips||app`, the same instance as the non-web
  traffic). On the hop the generated App Control signatures (HTTP host, URI, headers, ET HTTP signatures) match the
  replayed request; the instance drops it, `ipshop.py` answers with "Application blocked" (application, category,
  App Control profile, policy, URL, client; `X-Ospx-Block: app`). The application on the page comes from the same
  catalogue + profile (`AppLabels`: host names, most specific wins, plus the catalogue's own HTTP signatures); a
  request it expects to be blocked waits 2 s instead of 4 s for the hop, the verdict stays the instance's. The
  non-default port check of allowed applications excludes the hop sink (`!127.0.0.4`), the reset responder ignores
  hop flows (`HOP_ADDRESSES`). With bump at step 2 squid connects to the server only after REQMOD, so a blocked
  web application never opens the proxy's connection; spliced (exempt) and certificate-inspection HTTPS is judged
  on the proxy's connection only (TLS server name), it ends with a connection error as in flow mode.
  Logging: one event per client connection, application and verdict (`policylogd.app_repeated()`: every request
  of a connection and the proxy's own connection match again; events of the proxy's connection that wait for the
  access log line are dropped when linked to a session that already has them, `app_duplicate_row()`); the hop log
  `block` lines are diagnostics only. (Before, the App Control profile was not part of the key: policies sharing a
  listener got the first one's profile, with an apply warning; existing listeners keep their key, a policy with an
  App Control profile moves to a new listener on the next apply.)
- **Safe search** (web filter profile `safe_search`, `youtube_restrict` off / moderate / strict; reference: "Search
  Engines"): search URLs of Google (`safe=active`), Bing (`adlt=strict`), DuckDuckGo (`kp=1`) and Yandex
  (`family=yes`) are rewritten by the url helper `urlcheck.py rewrite` (`url_rewrite_program`, only for listeners
  with the option and `dstdom_regex` of the engines, not CONNECT; transparent to the client); YouTube gets
  `YouTube-Restrict: Strict|Moderate` (a client-sent header is removed first). Works for plain HTTP and decrypted
  HTTPS; without decryption the DNS filter's safe search (CNAME answers) is the way. Flow-based web filter profiles
  do not enforce it.
- **Override** (web filter profile `override`, `override_auth` groups | password, `override_groups`,
  `override_password` (PBKDF2-SHA256, 200,000 rounds, set by WebfilterController, never sent back:
  `override_password_set`), `override_scope` ip | user, `override_target` category | domain, `override_duration`):
  a blocked category (not a URL filter entry) is answered by the block helper as `override:<cat>` (not blocked),
  the user helper (ttl 0) passes it with an override grant (`ovrpass:<cat>/<user>`, logged as monitor "Allowed by
  override") or shows `ERR_OSPOLICY_OVERRIDE` (user + password) / `ERR_OSPOLICY_OVERRIDE_PW` (password) with a
  one-time token bound to client, host and profile (`override:<cat>`, logged as block "override offered"). The form
  posts to `/__ospolicy__/override`, answered by the portal (ICAP, never forwarded): groups via `authcheck.php`
  (system login servers, member of an override group), password against the hash in `portal.json` (now 0600);
  success = grant kind `override` for the duration (scope user: other users' override grants on that client end),
  303 back; failures count for the login rate limit. The portal log (`override` / `ovrfail` with the user name) is
  the single record of the override itself (Log & Report actions "Overridden" / "Override failed", category
  `webfilter`). Without decryption (sni) a blocked category without a grant ends the connection.
- **Authenticate groups per category** (web filter profile `auth_category_groups` =
  `<category>=<group>|<group>,...`, reference: the user groups selected per Authenticate category; the reference
  offers groups only, no single users, and no Authenticate action for URL filter entries, so neither do we). Model
  1.0.1, migration `M1_0_1`: the former profile-wide `auth_groups` become the groups of every Authenticate category,
  `auth_groups` is emptied (kept in the model for the migration only). Validation: every Authenticate category needs
  a group, groups only for Authenticate categories. Editor: "Groups allowed to authenticate" table (one row per
  Authenticate category, a checkbox per local group). `profiles.json` / `portal.json` carry `{category: [groups]}`;
  the authentication page shows "Allowed groups" (note `ospx_grp_`). `portal.py`: a sign-in grants only the
  categories of the page whose groups include one of the user's groups; the other categories ask again on the next
  request (with their own groups); none allowed = failure (counts for the rate limit). Per-domain prompt: all
  categories of the page must be allowed. Grants stay per device (client address) and category, as before.
  Logging: the login form is no longer an access log event (`authlogin`, ignored); `portal.log` `authenticated` /
  `failed` (user, groups that unlocked or were required, categories, `denied`, listener) are the single record
  (Log & Report actions "Authenticated" / "Authentication failed", with user and group in the message).

### DNS filter (`PolicyDns`)

- No pf rule: DNS filtering is done by the resolver by client source address. On apply, the policy module
  calls `POST /api/policy_dns/profiles/sync` `{prefix: "policy:", assignments: [{key: "policy:<uuid>",
  profile: <dnsfilter_profile>, sources: <policy source as comma list of addresses / networks / alias names>,
  description: <policy name>}]}` for every enabled ACCEPT policy with a DNS filter profile, then
  `POST /api/policy_dns/profiles/apply`. Overlaps: the strictest profile wins (PolicyDns `state` reports them).
- Clients that use other resolvers bypass the filter: the integration adds an rdr of UDP/TCP 53 from the
  policy's source to the firewall's resolver for policies with a DNS filter profile, with the same rules as
  the proxy redirects: `no rdr ... to (self) port 53` first (queries to the firewall need no redirect), plain
  tagged `rdr` (no `pass`), `no rdr` for earlier policies in order, and a tagged pass rule in the policy's
  position: `rdr on <srcif> <af> proto { udp tcp } from <src> to any port 53 tag PDNS_<n> -> <resolver address>
  port 53`, `pass in quick on <srcif> <af> proto { udp tcp } from <src> to <resolver address> port 53 tagged
  PDNS_<n> keep state`.
  DNS filter profiles include the DoH bypass list.

## 6. Apply order

1. Engine modules first, each ready before traffic is sent to it:
   `PolicyIps` (instances started, `state.json` written), `PolicyProxy` (listeners up),
   `PolicyDns` sync + apply.
2. Then the policy anchor (`ospolicy`) with divert / rdr rules pointing at ports that are listening.
3. On removal of a profile from all policies: policy anchor first, then stop the engine instance.

## 7. Failure behaviour

| Situation | Behaviour |
|---|---|
| Engine module not installed | type greyed out (editor), save rejected (validation), compiler emits the policy without that profile and logs it |
| Package / binary missing | as above, `install` names the package |
| IPS instance down | per IPS profile setting: fail-open (rule emitted without divert) or fail-closed (divert stays, traffic drops); default fail-open; status shown on the overview |
| Proxy listener down | rdr would black-hole web traffic: compiler omits the rdr (fail-open) and logs, unless the profile is fail-closed |
| File Filter / AntiVirus ICAP service down | global setting "fail closed" (default on): `bypass=off`, the transfer gets the "Content inspection unavailable" page; off: file filter passes, AntiVirus per its own setting |
| DNS apply fails | previous resolver blocklists stay active; error reported by the apply |
| Memory short (4 GB box) | engines refuse to start an instance when free memory would drop below their reserve; the overview shows memory per component |
| Profile deleted while referenced | engine modules must refuse the delete (references from `Policy` fields); validation reports "profile not found" for stale references (also when the type has no profiles left) |
| Profile disabled / reported unusable | greyed out in the editor, save rejected with the profile's reason |
| Profile list unreadable (engine failure) | existence check skipped for that type and logged; engine availability is still enforced |

## 8. Logging (Log & Report)

Every engine verdict is a row of `security` in `/var/db/policylog/sessions.db` (scripts/policylog) with
category (ips, ssl, webfilter, av, filefilter, dnsfilter), action (block, monitor, allow), profile uuid / name, policy
uuid / name, host / url, sid, client and server address / port, time, and the id of the correlated session.
The session keeps the strongest verdict (`sec_action`, `sec_summary`, `sec_count`) so lists need no join.
Action model (as the reference firewall): allow passes without event (unless the profile's "log all"
switch: web filter `log_all` = log all URLs, DNS filter `log_all` = log all queries), monitor passes and
logs, block blocks and logs.

| Engine | Source | Profile / policy |
|---|---|---|
| IPS / certificate inspection | `/var/log/policy_ips/i<port>/eve.json` (alert: blocked = block, else monitor; generated sids 9810000+ = certificate inspection) | instance port -> (IPS, cert) pair -> policies using the pair |
| IPS on proxied traffic | eve.json as above; hop tuple -> client connection from `/var/log/ospolicy_proxy/ipshop.log` (json `hop` lines); proxy's outgoing tuple -> client connection from the access log (`%<la %<lp`), else by server address / port, SNI and time (connection to the server failed) | the alert is stored with the client / server tuple and linked to the client's proxy session (late, when the access log line arrives) |
| Web filter, SSL inspection, AntiVirus | proxy access log, logformat `ospx` (client ip/port, original destination, outgoing address, verdict annotations `ospx_wf` / `ospx_ssl` of the url helper, ICAP `X-Infection-Found`, TLS errors) | `@<listener port>` of the verdict -> listener -> (web filter, SSL, AV) -> proxy policies |
| Flow-based AntiVirus / File Filter | eve.json of the instance (sids 9500000-9599999, `security.file_alert()`), category `av` / `filefilter`; virus scan detections `/var/log/policy_ips/i<port>/avscan.json` (category `av`, action `monitor`, "Detected ... (not blocked: flow mode)") | instance port -> profile set -> policies |
| Web filter override / Authenticate sign-in | `/var/log/ospolicy_proxy/portal.log` (`event: override` / `ovrfail` / `authenticated` / `failed`, user name, groups), category `webfilter`, actions `override` / `ovrfail` / `authenticated` / `authfail` | listener port of the token -> proxy policies; requests passed by an override come from the access log (`ovrpass`) |
| Proxy-based File Filter | `/var/log/ospolicy_proxy/filefilter.log` (`event: file`), category `filefilter` | listener port -> combination -> proxy policies; linked to the client's proxy session (pending until its access log line) |
| DNS filter | Unbound query database (needs Unbound statistics), dnsbl policy id | `/var/db/ospolicy_dns/state.json` ids -> profile -> policies with that profile |

A listener / instance / profile shared by several policies is attributed to the first one (sequence order)
whose incoming interface holds the client. Proxied client connections are not in the filter log (they end
at the proxy): each becomes a forward session from the access log.

