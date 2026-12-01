# Application Control (module PolicyAppControl)

Application Control without a custom engine build: the stock IPS engine (Suricata 8, no nDPI) running in the
flow-based inspection instances of the IPS module (`PolicyIps`) identifies applications with generated
signatures. A later nDPI-based engine can replace the identification layer; the profile model, the GUI,
the policy integration and the logging stay.

## 1. Reference behaviour (studied on the lab reference firewall, 7.6.5)

Security Profiles > Application Control (list): columns Name (with an `APP` tag), Comments, Ref.;
factory profiles `default` ("Monitor all applications."), `block-high-risk`, `wifi-default`.

Profile editor ("Edit Application Sensor", full page slide-in):
- Name, Comments; a banner "N Cloud Applications require deep inspection. N policies are using this profile."
- **Categories**: an "All Categories" action menu (shows "Mixed") and a two-column grid, one action menu per
  category with the number of signatures (and of cloud signatures): Business, Cloud/IT, Collaboration,
  Email, Game, General Interest, Mobile, Network Service, P2P, Proxy, Remote Access, Social Media,
  Storage/Backup, Update, Video/Audio, VoIP, Web Client, plus "Unknown Applications".
  Category actions: Monitor, Allow, Block, Quarantine (Reset is offered for overrides).
- **Network Protocol Enforcement** toggle (CLI `control-default-network-services`): services must use
  their default protocol per port.
- **Application and Filter Overrides**: table Priority, Details, Type (Application / Filter), Action; a
  filter selects signatures by behavior, popularity, risk, vendor, technology, protocol.
- **Options**: "Block applications detected on non-default ports" (`enforce-default-app-port`, off),
  "Allow and Log DNS Traffic" (`options allow-dns`, on), "Replacement Messages for HTTP-based
  Applications" (`app-replacemsg`, on). QUIC handling lives in the SSL/SSH inspection profile there
  (inspect / bypass / block).
- Right pane: signature package version, "View Application Signatures", API preview, references.
- CLI extras: `other-application-action`, `unknown-application-action`, `deep-app-inspection`, per
  entry `log`, `session-ttl`, shapers, `quarantine`.

Application Signatures: three donut summaries (Category, Technology, Risk with Critical / High /
Elevated / Medium / Low), then a list Name, Category, Popularity (5 stars), Risk (5 cells), grouped,
with search. A signature has: id, category, popularity 1-5, risk 1-5, protocol, vendor, technology
(Browser-Based, Client-Server, Network-Protocol, Peer-to-Peer) and behavior (e.g. Excessive-Bandwidth,
Evasive, Tunneling, Cloud). Example: Facebook = Social.Media, popularity 5, risk 3, TCP/HTTP/SSL,
Browser-Based; BitTorrent = P2P, risk 4, Peer-to-Peer, Excessive-Bandwidth; Dropbox = Storage.Backup.

Logs: Forward Traffic carries "Application Name" and "Application Category" (also for allowed traffic of
a policy with a sensor); blocked / monitored applications create Application Control log entries; the
top views have an "Applications" dimension.

## 2. What is built

| Part | Where |
|---|---|
| Profiles (model `//OPNsense/PolicyAppControl`) | `models/OPNsense/PolicyAppControl/PolicyAppControl.xml` |
| Catalogue + signature generator | `scripts/policy_appcontrol/catalogue.json`, `appctl.py` |
| Profile list / editor | `/ui/policy_appcontrol/profiles` (`profiles.volt`, `www/js/policy_appcontrol.js`) |
| Application Signatures | `/ui/policy_appcontrol/signatures` |
| API | `/api/policy_appcontrol/profiles/*`, `catalogue/get`, `service/{reconfigure,status,update,get_settings,set_settings}` |
| Engine integration | `PolicyIps` instance field `app`, `Engine::pairKey/syncInstances/portFor/divertTarget($ips, $cert, $mdl, $app)`, `export_config.php`, `configure.py` |
| Policy integration | `Policy\Inspection::selection()` adds the profile as third member of the IPS set |
| Updates | System > Updates item "Application signatures" (`PolicyUpdates\Providers\AppControl`) |
| Logging | `scripts/policylog` (`security.py` `app_alert()`, `policylogd.py`), Forward Traffic "Application Name" column, Top "Applications" |

Profile fields: `categories` ("category:action,..."), `overrides` ("app:action,..."), `filters` (JSON list of
`{risk, popularity, technology, behavior, vendor, action}`), `allow_dns` (on), `quic` (`allow` = Inspect,
`block`), `default_ports` (off), `log_allowed` (on). Actions: `allow`, `monitor`, `block`, `reset`.
Precedence per application: application override, first matching filter override, category action, allow.

### Engine and policies

- A flow-based ACCEPT policy with an Application Control profile diverts to the inspection instance of its
  (IPS, certificate inspection, Application Control) set, also without an IPS profile. Instances without
  an Application Control profile keep the two-part key `ips|cert`; with one the key is `ips|cert|app`.
- Proxy-based policies: the profile joins the IPS set of the policy, which inspects the non-web traffic, the
  proxy's own connections and every HTTP transaction of the listener on the inspection hop (decrypted HTTPS with
  deep inspection, plain HTTP always), also without an IPS profile. Matrix: allowed; a blocked web application
  gets the "Application blocked" page (application, category, profile, policy) from the hop service; HTTPS that is
  not decrypted (exempt, certificate inspection) is judged by its server name and ends with a connection error.
  One security event per connection, application and verdict. See security-profiles-integration.md
  "Application Control on proxied traffic".
- Generated signatures use sids 9700000-9799999 (certificate inspection: 9810000-9899999) and carry
  `metadata: ospolicy_app <id>, ospolicy_act <action>, ospolicy_how <how>`.

Identification per application (all with the application's action: allow = alert only with
"log allowed applications", monitor = alert, block = drop, reset = reject for TCP / drop for UDP; the IPS
module writes `reject` as `drop` and its reset responder sends the TCP reset to the client, the engine's own
reject is lost in divert mode, see security-profiles-integration.md "Reset responder"):

| how | signature |
|---|---|
| `sni` / `quic` / `http` | `tls.sni`, `quic.sni`, `http.host` with `dotprefix` + `endswith` (domain and subdomains), exact (`=name`) or subdomains only (`*.name`); a more specific name of another application with a different action is excluded (`pcre:!`) |
| `proto` | engine-detected protocol in the header (`ssh`, `rdp`, `rfb`, `smb`, `bittorrent-dht`, `ike`, `doh2`, ...), alert once per flow (flowbits) |
| `sig` | catalogue signatures (keyword white list) and ET Open rules by sid, copied from the downloaded rule files with our action, sid, message and metadata (thresholds removed for drop / reject; flowbit setters added silently) |
| `addr` | destination prefixes of Internet Service Database services (`/var/db/ospolicy/isdb`) |
| `port` | with "Block applications detected on non-default ports": the identification signature again with destination `![default ports]` and drop, for allowed and monitored applications |
| `quic_block` | QUIC set to Block: `drop quic` (browsers fall back to TLS) |
| `dns` | only with "Allow and log DNS traffic" off: `dns.query` drop for blocked / reset applications |

### Catalogue format (`catalogue.json`)

```json
{
  "version": "2026.11.29.1",
  "sources": ["..."],
  "categories": [{"id": "social_media", "name": "Social Media", "description": "..."}],
  "technologies": {"browser": "Browser-Based", "client": "Client-Server", "network": "Network-Protocol", "p2p": "Peer-to-Peer"},
  "behaviors": {"bandwidth": "Excessive-Bandwidth", "evasive": "Evasive", "tunneling": "Tunneling", "cloud": "Cloud", "filetransfer": "File-Transfer"},
  "apps": [{
    "id": "dropbox", "name": "Dropbox", "category": "storage", "vendor": "Dropbox", "risk": 3, "popularity": 5,
    "technology": ["browser", "client"], "behavior": ["filetransfer"],
    "ports": ["tcp/80", "tcp/443", "udp/443", "udp/17500"],
    "domains": ["dropbox.com", "=db.tt", "*.dropboxusercontent.com"],
    "protocols": ["..."], "et": [2012648], "isdb": ["Dropbox-Web"],
    "rules": [{"proto": "udp", "options": "dsize:148; content:\"|01 00 00 00|\"; depth:4;"}],
    "ja3": [], "ja4": [], "description": "..."
  }]
}
```

- `id` `[a-z0-9][a-z0-9_.-]{0,47}`, unique; a name may belong to one application only (the builder checks it).
- `domains`: `example.com` = name and subdomains, `=host.example.com` exact, `*.example.com` subdomains only.
- `ports`: `tcp|udp/<port>[-<port>]`, the default ports (non-default port check).
- `protocols`: engine app-layer protocol names (`appctl.KNOWN_PROTOCOLS`).
- `rules[].options`: only white-listed keywords (`appctl.SAFE_KEYWORDS`: content modifiers, flow, dsize,
  pcre, byte_test, sticky buffers); a downloaded catalogue can never use lua, datasets, filestore etc.
- Updates: with a catalogue URL (`general.catalogue_url`, https only) System > Updates downloads it, keeps it
  only when it validates and its `version` is newer than the shipped one, then regenerates the instances.
  Without a URL the update checks which referenced ET Open sids the downloaded rule sets provide.

### Sources and licences

- Server names: curated by hand for this plugin from the vendors' published network / firewall
  requirements and well-known service names (facts); shipped under the plugin's BSD-2-Clause licence.
- nDPI's host lists were **not** copied: nDPI is LGPL-3.0 and its lists live in its C sources; bundling them
  in this BSD plugin would put that part under the LGPL. A later nDPI-based engine would use nDPI as a
  library (dynamic linking, LGPL compatible) instead of copying its data.
- ET Open (Proofpoint, BSD / GPL-2.0 rules): only referenced by sid; the rules are downloaded by the
  firewall itself (IPS module) and copied into the local instance configuration at run time.
- Internet Service Database: service names only; the vendor address lists are downloaded by the firewall.

### Limits (gaps for the nDPI-based engine)

- Identification is name / protocol / signature based: traffic without a visible server name (Encrypted
  Client Hello, bare IP connections, apps with their own encryption over UDP, Tor relays) is not identified,
  except where address lists or protocol signatures exist.
- Sub-application functions (e.g. Facebook chat vs. post, file upload vs. download) need payload inspection
  of decrypted traffic: not available.
- Shared CDNs: an application is identified by its own names only; content served from shared CDN names is
  neither blocked nor attributed.
- No Quarantine action, no "Unknown Applications" action, no per-entry shaping, no replacement page.
- The catalogue (296 applications) is far smaller than a commercial signature database; IP based entries
  are regenerated on apply, not on every ISDB update.
