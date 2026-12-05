# Boundgate rebrand inventory

Status: **implemented 2026-12-01** (see section 0 for what was done, what is pending and the user tasks). Research
written 2026-12-01 against `Boundgate/core` (branch `boundgate`, upstream
26.7.10), the working tree `OpnSense/core` (branch `custom-ui`, 36 modified stock files plus our new files) and
the lab firewall (read only). Companion to `boundgate-fork-and-ci.md` (P3.21 rebrand, sections 2.3, 2.6, 2.7, 6),
which holds the package, repository and version decisions; this document lists every place the upstream
identity appears and what to do with it.

Classes used in the tables:

* **RENAME**: user visible or product identity, changes to the Boundgate value given.
* **REDIRECT**: an endpoint or link to upstream infrastructure, points to `boundgate.org`, `pkg.boundgate.org`,
  `docs.boundgate.org` or `github.com/boundgate` (or is switched off).
* **KEEP**: technical identifier or factual attribution. Renaming it would break upstream merges, upstream
  plugins, configuration import/export or the licence terms.
* **REMOVE**: decided removal (upstream themes, stock pages as their replacements land; sections 18 and 19).

Paths are relative to the core tree (`src/...`) unless stated. "Churn" is the number of upstream commits that
touched the file between 2025-12-01 and 2026-12-01 (`git log --since`), a proxy for merge-conflict risk.

---

## 0. Implementation status (2026-12-01)

Decisions D1-D13 are final (section 15). The config root `<opnsense>`, the PHP namespace `OPNsense\` and
`/usr/local/opnsense` stay. Deployed to the lab and checked in Firefox (screenshots `vm/shots/rebrand-gui`,
`rebrand-gui2`, `rebrand-dismiss`).

### 0.1 Done

| Area | What | Files |
|---|---|---|
| Identity (V1-V9) | `boundgate/package/product.mk` (read before the Makefile: `make -f boundgate/package/product.mk -f Makefile ...`), `CORE_REPOSITORY` / `CORE_UPSTREAM_VERSION` and the keys `product_repository`, `product_upstream_version`; `boundgate/package/render.sh` renders any `.in` template with these values (checked with bmake: `boundgate-2026.12.011530`, series 26.7, upstream 26.7.10, repository Boundgate, conflicts incl. `os-theme-*`) | `Mk/defaults.mk`, `src/opnsense/version/core.in`, `boundgate/package/*` |
| Copyright holder (D2) | "Boundgate contributors": product file, footer, licence page first line, 757 file headers of our code (were "the OPNsense fork contributors" / "os-policy contributors"), `LICENSE` regenerated | |
| Artwork (G5) | final wordmark (mark plus "Boundgate" in Source Sans Pro Semibold converted to outlines), mark (a boundary with a gateway in its lower edge) and favicon (white mark on a #C03E14 tile), identical to boundgate.org and docs.boundgate.org; reference files and their uses in `boundgate/tools/artwork/` (README); boot logo proportions match the mark; stock captive portal without upstream favicon (upstream images excluded from the package) | `themes/slate/build/images/{default-logo.svg,icon-logo.svg,favicon.png}`, `logo-boundgate.lua.in`, `htdocs_default/index.html`, `exclude.list` |
| Slate theme (H1-H3, I13) | About dialog: product, version, based on OPNsense x, hostname, user, credits paragraph, links Licence / Documentation / Source code; user menu and hostname fallback without the upstream name; Help menu "Report a problem"; dashboard widgets show "Boundgate x (based on OPNsense y)" | `theme.js`, `main.css`, `_slate.scss`, `default.volt`, `PolicyStatus*.js`, `status.py` |
| Firmware (F6-F8, F11, F12, F17, H4, H5) | `PRODUCT_REPOSITORY` from the product file in the firmware scripts and the boot selftest (**fixes the "core package is from an untrusted source" warning** for a core installed from the Boundgate repository; tested on the lab both ways); type switch `-t` only for the upstream core; health check accepts dependencies from the product repository; announcements from `boundgate.org/announcements.xml`; connectivity check without the forum; upgrade notice; our firmware view shows the product package, hides `os-theme-*` plugins, product texts instead of "os-policy" | `scripts/firmware/*.sh`, `99-selftest`, `upgrade.html.in`, `firmware_view.js`, `PolicyUpdates/index.volt` |
| Reporting (section 17) | `crash_reporter.php` replaced by the review page: redacted, editable report, title, "I reviewed" checkbox, Open GitHub issue (prefilled `template=bug_report.yml`, `title`, `version`, `logs`; URL capped at 6 000 characters with a truncation marker, D4), Copy, Download (`<product>-report-<time>.txt`, with redacted dmesg), Dismiss; no upload, no contact e-mail; security notice with the advisory link. Collector and redaction `scripts/policy_report/issue_report.py` (IPv4/IPv6 tokens, MAC, host and domain names and FQDNs from the configuration, e-mail, user names, secrets, PEM, base64, serial numbers; kernel panic summary from textdumps / crashinfo, included and editable, D4), unit tests `boundgate/tests/issue_report_test.py`. Lab: the report built from the waiting `PHP_errors.log` showed 4 IPv4, 2 IPv6, 6 MAC addresses and 8 serial numbers redacted; the issue URL was built (2 899 characters) and not opened | `src/www/crash_reporter.php`, `issue_report.py` |
| Pending lab crash report | it recorded `Syntax error, unexpected token COLON` in `views/OPNsense/Policy/policy.volt` line 412 (10:23-10:24). The current file (changed 15:29) compiles with the Volt compiler on the lab and `/ui/policy/policy` renders without new errors, so the fault was already fixed in the working tree; the report was dismissed through the new page (not submitted), a copy is in `/root/backups/rebrand-20261201/` | |
| Repository texts (I7-I9, I14) | `boundgate/core` `.github/`: `ISSUE_TEMPLATE/config.yml` (blank issues off, security advisory and documentation links), `bug_report.yml` (field ids as the reporter), `feature_request.yml`, `SECURITY.md`, `CONTRIBUTING.md`, `pull_request_template.md`, `.github/.gitattributes` (`merge=ours`); upstream Markdown templates removed; upstream root `SECURITY.md` / `CONTRIBUTING.md` untouched (GitHub uses the `.github` copies first). Commit f895fcbf6 (signed, Boundgate), private vulnerability reporting enabled | `Boundgate/core/.github/*` |
| Network identity (N1-N5, N8, N9, H6) | self-signed GUI certificate `/CN=<fqdn>/O=<product>` (tested in /tmp; the lab certificate was not regenerated); `server.tag` empty for GUI and portal (lab GUI sends no `Server` header); `nsComment` "Locally Generated ..."; CA/certificate country optional without default; TLS inspection CA without country, O = product; TOTP issuer = product (stock pages) / host name (our users page), no image from upstream docs; URL-alias User-Agent and our downloaders `Boundgate/<version> (<component>)` via `site-python/product_helper.py` | `webgui.inc`, `lighttpd-zone.conf`, `opnsense.cnf`, `Ca.xml`, `Cert.xml`, `InspectionCa.php`, `UserController.php`, `system_usermanager_passwordmg.php`, `UsersController.php`, `uri.py`, 6 scripts |
| Factory defaults (C3, N6, N7, H18) | `config.xml.sample`: hostname `boundgate`, theme `slate`, NTP `0-3.pool.ntp.org` (D5); our System > Settings default NTP set the same. Existing configurations are unchanged (lab: hostname `OPNsense`, upstream NTP pool; our settings page now shows the lab's servers as "custom") | `config.xml.sample`, `SystemSettingsController.php` |
| Console, boot (C1, C2, C4, C5) | motd (product, version, platform, links), banner automatic; `brand-boundgate.lua`, `logo-boundgate.lua.in`, `20-brand` | |
| GUI strings and links (G1, G10-G13, H5, H7-H12) | title fallback; three stock strings; migration page links removed (D9); our help links: firewall policy and central SNAT to docs.boundgate.org, DNS, DNS servers, addresses and API links removed (no page yet); update providers (upstream repository home and our licence page; bogons attributed to Team Cymru); config history and generated-file headers; ISDB vendor | |
| Themes (section 18) | fallbacks `slate` (T2), install step `scripts/policy/theme_default.php` in `+POST_INSTALL` (T3), package-time exclusion `boundgate/package/build.sh` + `exclude.list` with a slate-only check (T1, not run: needs the FreeBSD build machine), selector removed from our System > Settings (T4), `CORE_CONFLICTS` + plugin list filter (T5) | |
| Captive portal (P1) | stock default template: neutral heading, no upstream logo, no vendor footer | `htdocs_default/index.html` |
| Credits (section 11) | licence page: trademark and independence sentence after "Boundgate is based on OPNsense®, copyright © Deciso B.V."; About dialog credits | `license.volt` |
| CI (step 12) | `boundgate/ci/brand-check.sh` + `.allow`: no crash / forum / docs / issue-tracker links to upstream services in `src/`; `boundgate/STOCK_CHANGES.md` lists every upstream file the rebrand edits (35) | |

### 0.2 Upstream data feeds (D6, terms checked 2026-12-01)

| Feed | Source | Published terms | Use |
|---|---|---|---|
| ASN alias data `rulesets.opnsense.org/alias/asn.gz` | compiled by the OPNsense project from the APNIC BGP routing table (`thyme.apnic.net`, data-raw-table) | none published (rulesets site, docs, thyme.apnic.net checked); no key, no stated rate limit | kept with attribution (ISDB catalogue names the APNIC source and the compiler, terms link `thyme.apnic.net`); the upstream server is not obliged to serve forks: fetch from APNIC directly, or ask `project@opnsense.org`, before launch |
| App-detect Suricata rules `rulesets.opnsense.org/suricata/` | `github.com/opnsense/rules` | BSD 2-Clause, © 2017 OPNsense (keep the notice) | kept; the rules can also be built from the repository |
| Bogons set `bogons.txz` (pkg.opnsense.org sets) | Team Cymru full bogons | Team Cymru: free, no registration; no licence text; set signed by upstream | kept, attributed to Team Cymru in System > Updates (link `team-cymru.com/bogon-networks`) |
| Trademark | `opnsense.org/legal-guidelines/` (the old `about/legal-notices/` link is 404) | name may be used for "OPNsense based products"; derived names or the logo need permission; no implied representation | "based on OPNsense®" only, no upstream logo |

### 0.3 Not done / pending

* Stock System > Firmware page (`firmware.volt`, being replaced): its "third party software" notice still compares
  with the literal `OPNsense`; our firmware view accepts the platform name.
* Own core repository plumbing that needs `pkg.boundgate.org`: `repos/Boundgate.php`, `repositories/boundgate.xml`,
  hiding the subscription and business options of the stock mirror list (F13, F14, G14), our changelog feed
  (F10: the release notes still show upstream's changelog). Phase 2 of the fork design.
* Lab: boot loader brand and logo not installed (`src/root` is not deployed; needs a reboot); captive portal zone
  configuration not regenerated (portal `Server` header changes on the next portal reconfigure); the lab keeps the
  upstream core package, so `product_id` stays `opnsense` and the D1 syslog program name `boundgate` is only seen
  with the packaged core.
* CI: both rules of step 12 are implemented (`brand-check.sh`, `brand-text-check.py`, also man pages, service
  templates, `*.in` templates and data files since 2026-12-05); third-party firewall / VPN vendor names in
  user-visible text are checked by `brand-text-check.py --vendors` (`vendor-text.allow`: factual exceptions such as
  the Cisco Unity IKEv1 setting, the Cisco Talos feed credit, service and device catalogues).
* Stock page removal (section 19), docs pages for DNS, addresses and the API.

### 0.4 User tasks

* Artwork: decided 2026-12-01, the boundgate.org wordmark, mark and favicon are final; reference files in `boundgate/tools/artwork/`.
* Apply for an **IANA Private Enterprise Number** (D8, free) for DUID-EN; until then the upstream number stays.
* Apply for an NTP Pool **vendor zone** `boundgate.pool.ntp.org` (D5 follow-up).
* The project has no e-mail addresses: `CORE_MAINTAINER` is the GitHub no-reply address of the boundgate account; all contact runs through GitHub issues and private vulnerability reporting. Confirm the response targets in
  `.github/SECURITY.md` (3 / 10 / 30 days).
* Publish `https://boundgate.org/announcements.xml` (RSS 2.0) for the dashboard announcements.
* Optional: enable Discussions on `boundgate/core` (then add a "Question" link to `config.yml`); create the labels
  `bug`, `feature`, `triage` used by the issue forms.
* Before launch: ask `project@opnsense.org` about using `rulesets.opnsense.org`, or switch the ASN data to APNIC.

---

## 1. How upstream supports a different product identity

Upstream already separates the product identity from the code in one place, so most of the rebrand needs no
source change:

1. `Mk/version.mk` defines the identity as overridable make variables (`?=`): `CORE_NAME` (package name and
   product id), `CORE_PRODUCT` (display name), `CORE_WWW`, `CORE_MAINTAINER`, `CORE_ORIGIN`, `CORE_NICKNAME`,
   `CORE_MESSAGE`, `CORE_COPYRIGHT_HOLDER` / `_WWW` / `_YEARS`, `CORE_PACKAGESITE`, `CORE_TYPE`.
2. `Mk/defaults.mk` (`REPLACEMENTS`) substitutes `%%CORE_*%%` into the `.in` templates at build time:
   `src/opnsense/version/core.in`, `motd.in`, `logo-hourglass.lua.in`, `upgrade.html.in`,
   `OPNsense.conf.shadow.in`, `OPNsense-aux.conf.shadow.in`, `syslog-ng.conf.in`, `python3.link.in`.
3. The result is `/usr/local/opnsense/version/core` (JSON). There is no `product.conf` and no
   `$g['product_name']` in this code base (those belong to the older lineage); the equivalents are:

| Consumer | Access | Used for |
|---|---|---|
| PHP legacy | `product::getInstance()->name()`, `->id()`, `->website()`, `->version()`, `->copyright_*()` (`src/etc/inc/config.inc`, magic `__call` on `product_*` keys) | footer, login and error page titles, web GUI certificate O=, live-mode greeting, crash reporter User-Agent, **syslog ident** (`openlog(product id)`) |
| MVC / Volt | every key of the JSON is a view variable (`ControllerBase.php`, `product_name`, `product_website`, `product_copyright_owner`, ...) | footer (`layouts/default.volt`), licence page, firmware page |
| Shell | `opnsense-version -N` (name), `-n` (package / product id), `-v`, `-w` (website), `-e` (email) | console banner (`banner.php`), firmware scripts, selftest, encrypted backup header (`Backup/Base.php`: `Version: <name> <version>`) |
| Our code | `CORE_PRODUCT` from the JSON (`policy_dashboard/status.py`, widgets, slate About box once filled) | dashboard, About |

4. `views/OPNsense/Core/license.volt` already handles derivatives: when `product_name != 'OPNsense'` it prints
   "`<product>` is based on OPNsense®, copyright © Deciso B.V." and drops the ® after our name.
5. Logos and favicon are per theme (`themes/<theme>/build/images/default-logo.svg`, `icon-logo.svg`,
   `favicon.png`), looked up by `get_themed_filename()` / `default.volt`. A theme is therefore the brand carrier.

Consequence: setting the `CORE_*` variables on the build command line (or in `boundgate/package/product.mk`, as
the fork design says) renames the footer, page titles, console banner, firmware page, certificate O=, crash
reporter agent and backup header with **zero upstream file edits**. The remaining items below are hard-coded
literals, links and artwork.

---

## 2. Build-time product variables (no source change)

| # | Variable | Upstream value | Class | Boundgate value | Effect / note |
|---|---|---|---|---|---|
| V1 | `CORE_NAME` | `opnsense` | RENAME | `boundgate` | package name, `product_id`, `opnsense-version -n`; also the **syslog ident** of legacy PHP code (system log program `opnsense` becomes `boundgate`; no log filter in core or our code matches on it, checked) |
| V2 | `CORE_PRODUCT` | `OPNsense` | RENAME | `Boundgate` | display name everywhere in section 1 |
| V3 | `CORE_WWW` | `https://opnsense.org/` | REDIRECT | `https://boundgate.org/` | footer link, pkg `www` |
| V4 | `CORE_MAINTAINER` | `project@opnsense.org` | REDIRECT | a boundgate.org project address | pkg manifest, `opnsense-version -e` |
| V5 | `CORE_ORIGIN` | `opnsense/opnsense` | RENAME | `boundgate/boundgate` | pkg origin |
| V6 | `CORE_COMMENT` | `${CORE_PRODUCT} ${CORE_TYPE} release` | RENAME (follows V2) | "Boundgate release" (set `CORE_TYPE` text or override comment) | pkg comment |
| V7 | `CORE_NICKNAME`, `CORE_MESSAGE` | "Xenial Xenops", release message | RENAME | empty or our own per release | boot logo, firmware page, pkg message |
| V8 | `CORE_COPYRIGHT_HOLDER` / `_WWW` / `_YEARS` | Deciso B.V. / deciso.com / 2014-2026 | RENAME | see decision D2 (for example "Boundgate contributors" / boundgate.org / 2026) | footer and first line of the licence page; Deciso's notice stays on the licence page through the derivative branch of `license.volt` (section 9) |
| V9 | `CORE_VERSION`, `CORE_SERIES`, `CORE_REVISION` | git describe (`26.7.10`), `26.7` | RENAME | calendar version `2026.12.011530`, `CORE_SERIES=26.7` explicitly, revision empty | see fork design 2.3; add an upstream-version key (needs `core.in` + `defaults.mk`, 2 small edits) |
| V10 | `CORE_PACKAGESITE` | `https://pkg.opnsense.org` | KEEP | unchanged | it fills upstream's `OPNsense.conf`, which stays for base, kernel and upstream packages |
| V11 | `CORE_ABI`, `CORE_NEXT`, `CORE_TYPE` | `26.7`, `27.1`, `community` | KEEP | unchanged | internal series logic and repository paths |
| V12 | `CORE_USER` / `CORE_UID` | `wwwonly` / 789 | KEEP | unchanged | system account, no brand |

---

## 3. Web GUI

| # | Location | Current value | Class | Proposal | Churn |
|---|---|---|---|---|---|
| G1 | `mvc/app/views/layouts/default.volt:16` | title fallback `headTitle\|default("OPNsense")` | RENAME | `default(product_name)` (file is already modified by us) | 14 |
| G2 | `default.volt:313`, `src/www/foot.inc:8` | footer `{{product_name}} (c) years owner` | RENAME | automatic via V2/V8 | 14 / 1 |
| G3 | `src/www/authgui.inc` login and error pages | `<title>... \| product name` | RENAME | automatic via V2 | (modified by us) |
| G4 | themes `opnsense`, `opnsense-dark`, `opnsense-auto` (with the upstream logo and favicon) | bundled upstream themes | REMOVE (decided) | Boundgate ships only `slate`; see section 18 | 14 (theme dirs) |
| G5 | theme `slate` (`build/images/*`) | **identical copies of the upstream logo, mark and favicon** (checksums match `opnsense-dark`) | RENAME | Boundgate logo, mark and favicon; this is the default theme, highest priority | ours |
| G6 | theme selector (stock System > Settings > General, our System > Settings) | lists every directory under `themes/` | REMOVE (decided) | no selector; section 18 | - |
| G7 | `src/www/guiconfig.inc:98`, `default.volt:17`, 4 views `ui_theme\|default('opnsense')` | fallback theme `opnsense` | RENAME | fallback `slate` (required once the upstream themes are gone, section 18 T2) | low |
| G8 | `views/OPNsense/Core/license.volt` | licence page | KEEP + small RENAME | keep all notices; derivative sentence is automatic; lines "OPNsense is based on FreeBSD / is a fork of ..." stay (factual); add the credits text of section 9 | 0 |
| G9 | `models/OPNsense/Core/Menu/Menu.xml:134-137` Help menu | Documentation `docs.opnsense.org`, User Forum `forum.opnsense.org`, Commercial Support `opnsense.org/support-overview/...` | REDIRECT | Documentation `https://docs.boundgate.org/`, Community `https://github.com/boundgate/core/discussions` (or forum when one exists), remove Commercial Support (D11). Our tree already deletes the whole Help section from the menu (`PolicyUi/Menu/Menu.xml`, `<Help visibility="delete"/>`); the upstream XML entries remain and need no edit while that override stays | 9 |
| G10 | `src/www/system_advanced_admin.php:1094` | "deployment type of this OPNsense instance" | RENAME | "of this firewall" | 13 |
| G11 | `src/www/interfaces.php:1532` | DHCP timing preset label "OPNsense Default" | RENAME | "Default" (the value key `OPNsense` in the JS map stays) | 32 |
| G12 | `src/www/system_authservers.php:886-938` (3 strings) | "... already existing in OPNsense" | RENAME | "on this firewall" | low |
| G13 | `views/OPNsense/Firewall/firewall_migration.volt:169-219` | 4 links to `docs.opnsense.org/manual/snapshots.html`, `backups.html` | REDIRECT | docs.boundgate.org pages, else keep with text "upstream documentation" | 6 |
| G14 | `views/OPNsense/Core/firmware.volt` + `Api/FirmwareController.php` | subscription field, business-edition messages, mirror list, changelog view, `['OPNsense','SunnyValley']` repository check | RENAME/REDIRECT | see section 6 (firmware); hide subscription and business texts | 9 / 2 |
| G15 | `src/www/crash_reporter.php` | page and upload to `crash.opnsense.org` | REDIRECT | prefilled GitHub issue, no upload; section 17 | 1 |
| G16 | `foot.inc`, `default.volt`, `opnsense_ui.js`, theme CSS `#OPNsenseStdWaitDialog` | DOM id | KEEP | internal id, never displayed | - |
| G17 | `src/www/authgui.inc:57` textdomain `OPNsense` | gettext domain of `opnsense-lang` | KEEP | renaming breaks every upstream translation | - |
| G18 | translation catalogues (`opnsense-lang`, `.po` msgids containing "OPNsense") | upstream strings | KEEP | our new strings are English and brand-neutral | - |

---

## 4. Console, boot, installer

| # | Location | Current value | Class | Proposal | Churn |
|---|---|---|---|---|---|
| C1 | `service/templates/OPNsense/Auth/motd.in` (rendered to `/var/run/motd`, seen on the lab) | "Hello, this is OPNsense 26.7", website, handbook, forum, code, Reddit links, ASCII logo | RENAME/REDIRECT | "Boundgate 2026.12.011530 (platform 26.7)", links to boundgate.org, docs.boundgate.org, github.com/boundgate, no upstream logo | 0 |
| C2 | `scripts/shell/banner.php` (console menu header) | `*** host.domain: OPNsense 26.7.10 (amd64) ***` via `opnsense-version` | RENAME | automatic via V2/V9 | - |
| C3 | `src/etc/config.xml.sample` (factory defaults, also used by "reset to defaults") | `<hostname>OPNsense</hostname>`, `<theme>opnsense</theme>`, NTP `0-3.opnsense.pool.ntp.org` | RENAME/REDIRECT | hostname `boundgate` (D3), theme `slate`, NTP see N6. Domain `internal` is neutral: KEEP | 14 |
| C4 | `src/root/boot/lua/logo-hourglass.lua.in` | upstream hourglass logo + `CORE_SERIES` + nickname | RENAME | Boundgate boot logo (new file `logo-boundgate.lua.in`, upstream file left untouched) | 2 (changes every series) |
| C5 | `src/root/boot/lua/brand-opnsense.lua` + `src/etc/rc.loader.d/20-brand` (`loader_brand="opnsense"`, `loader_logo="hourglass"`) | ASCII "OPNsense" loader brand | RENAME | new `brand-boundgate.lua`; change the two values in `20-brand` (one 3-line file) | 0 |
| C6 | `src/etc/rc.subr.d/livemode:85` | "Welcome! OPNsense is running in live mode" | RENAME | automatic via V2 (`product->name()`) | 2 |
| C7 | `src/sbin/opnsense-shell`, `opnsense-version`, `opnsense-importer`, `opnsense-installer`, `opnsense-log`, `opnsense-crypt`, `opnsense-beep` | command names | KEEP | used by scripts, upstream packages and documentation; not presented as the product | - |
| C8 | `src/man/man8/opnsense-*.8` (7 pages) | `.Nd OPNsense ... utility`, "first appeared in OPNsense x" | DONE (2026-12-05) | `.Nd` names Boundgate, `opnsense-version.8` FILES "Boundgate packages"; command names, paths, copyright, AUTHORS and the HISTORY release numbers kept; `brand-text-check.py` scans `src/man` | low |
| C9 | package `opnsense-installer` (`/usr/libexec/bsdinstall/opnsense*`, separate upstream repository) | `bsddialog --backtitle "OPNsense Installer"` (about 15 places) | RENAME at image build | `boundgate/ci/image/remaster.sh` replaces exactly the string `"OPNsense Installer"` with `"Boundgate Setup"` in the installer scripts and the partition editor binaries (`partedit`, `scriptedpart`, NUL-padded) of our images (no installer fork; product name and version on the screens come from `opnsense-version`); the installed package keeps upstream's text, only the live media show the installer (fork design 2.6) | 0 |
| C10 | image names and volume labels (`OPNsense-26.7-dvd-amd64.iso`, `OPNsense_Install`, `OPNsense_Nano`) | upstream images | RENAME | own images `Boundgate-<version>-{dvd,vga,serial,nano}-amd64.{iso,img}.bz2` and `-vm-amd64.qcow2`, labels `Boundgate_Install` / `BOUNDGATE_INSTALL` / `Boundgate_Nano` (fork design 2.6) | 0 |
| C11 | kernel ident (`uname -v`: `stable/26.7-n284337-...`), also LLDP and SNMP sysDescr default | upstream kernel build string | KEEP | base and kernel stay upstream sets | n/a |

---

## 5. Network-visible identity

| # | Location | Current value | Class | Proposal | Churn |
|---|---|---|---|---|---|
| N1 | `src/etc/inc/plugins.inc.d/webgui.inc:190` self-signed web GUI certificate | `/CN=<fqdn>/C=NL/ST=Zuid-Holland/L=Middelharnis/O="<product> self-signed web certificate"` | RENAME | O= follows V2 automatically; remove the hard-coded C/ST/L (the upstream vendor's address) | 4 |
| N2 | `webgui.inc:303` lighttpd `server.tag` (HTTP `Server:` header of the GUI) | `OPNsense` | RENAME | `Boundgate`, or an empty tag (D10) | 4 |
| N3 | `service/templates/OPNsense/Captiveportal/lighttpd-zone.conf:151` | `server.tag = "OPNsense"` (seen by guests) | RENAME | as N2 | 4 |
| N4 | `src/etc/ssl/opnsense.cnf` (7 `nsComment` lines) | "OPNsense Generated Server Certificate" etc., embedded in every certificate created on the box | RENAME | "Boundgate generated ..." ; file name and `###OPNsense:...###` placeholders KEEP (code replaces them) | low |
| N5 | `models/OPNsense/Trust/Ca.xml:75`, `Cert.xml:97` | country default `NL` | RENAME | empty default (forces a choice) | 3 |
| N6 | NTP servers (C3) | `0-3.opnsense.pool.ntp.org` (upstream's vendor zone) | REDIRECT | own vendor zone `boundgate.pool.ntp.org` (apply at the NTP Pool project), until then `0-3.pool.ntp.org` (D5) | 14 |
| N7 | default hostname (C3) | `OPNsense`; the lab still uses it: LLDP SysName `OPNsense`, DHCP client hostname, SNMP sysName, syslog host, certificate CN `OPNsense.internal` | RENAME | `boundgate` (D3) | - |
| N8 | TOTP enrolment `Auth/Api/UserController.php:145,203`, `src/www/system_usermanager_passwordmg.php:80-81` | `issuer=OPNsense&image=https://docs.opnsense.org/_static/favicon.png` (the authenticator app fetches the image from upstream) | RENAME/REDIRECT | `issuer=<product name>` (from the product class), image `https://boundgate.org/favicon.png` or none | 4 / 5 |
| N9 | `scripts/filter/lib/alias/uri.py:65` (URL table aliases) | `User-Agent: OPNsense` | RENAME | `Boundgate/<version>` from the product file | 0 |
| N10 | `scripts/interfaces/gen_duid.php:91` DUID-EN generator | upstream IANA Private Enterprise Number 53869 (0xD26D) | KEEP or RENAME (D8) | own PEN (free, IANA) if we want own identity; harmless to keep, only used when the user generates a DUID-EN | 4 |
| N11 | LLDP system description | kernel `uname` string (C11), no product name | KEEP | SysName follows the hostname (our `LldpSync` writes `configure system hostname`) | - |
| N12 | SNMP sysDescr / sysObjectID | net-snmp defaults (uname, enterprise 8072) unless set in System > SNMP; our `PolicySnmp/Snmpd.php` writes only configured values | KEEP | optional: default sysDescr "Boundgate <version>" in our SNMP page | ours |
| N13 | DHCP vendor class identifier | none sent by default (`dhcp-class-identifier` only if configured) | KEEP | nothing to do | - |
| N14 | updater HTTP User-Agent | pkg sends `pkg/2.8.4`, `fetch(1)` its libfetch default; `opnsense-update` adds no product string | KEEP | nothing to do | - |
| N15 | HA sync XML-RPC prefix `opnsense` (`src/etc/inc/xmlrpc.inc:33`) | method namespace | KEEP | protocol identifier between peers | - |
| N16 | Kea `user-context.opnsense` (`KeaDhcpv4.php`, `KeaDhcpv6.php`, `kea_prefix_renew.py`) | JSON key in generated Kea config | KEEP | internal | - |
| N17 | email notifications (Monit, our `mailtest.py`) | no product name (Monit default format, "Test email from <hostname>") | KEEP | nothing to do | - |

---

## 6. Firmware, packages, repositories

| # | Location | Current value | Class | Proposal | Churn |
|---|---|---|---|---|---|
| F1 | core package name | `opnsense` (lab: `opnsense 26.7.10`) | RENAME | `boundgate` (V1) replacing `opnsense` through file conflicts (fork design 2.6) | - |
| F2 | dependencies `opnsense-update`, `opnsense-installer`, `opnsense-lang`, `pam_opnsense` | upstream packages | KEEP | consumed from the upstream repository | - |
| F3 | `os-*` plugin names (lab: `os-acme-client`, `os-haproxy`, `os-lldpd`, `os-net-snmp`, `os-qemu-guest-agent`) | upstream plugins | KEEP | installed unchanged from upstream; `os-policy` disappears into `boundgate` | - |
| F4 | `src/etc/pkg/repos/OPNsense.conf.shadow.in`, `OPNsense-aux.conf.shadow.in`, `fingerprints/OPNsense/{trusted,revoked}` (lab: trusted `pkg.opnsense.org.20260608`) | upstream repository | KEEP | stays for base, kernel and upstream packages | - |
| F5 | own repository | none | RENAME (new) | `Boundgate.conf` (priority 20), `fingerprints/Boundgate/trusted/pkg.boundgate.org.20261201`, shipped by `boundgate-repo` (sample already in `Boundgate/pkg/repos/`) | new files |
| F6 | `scripts/firmware/config.sh:38` `PRODUCT="OPNsense"`, `check.sh:65` `product_repo="OPNsense"`, `query.sh:31` `REPO="OPNsense"` | repository of the core package | RENAME | read a new product key (`product_repository`, value `Boundgate`) instead of the literal | 5 / 1 / 0 |
| F7 | `scripts/firmware/update.sh` (`opnsense-update -pt "opnsense${SUFFIX}"`; message "report this error log to OPNsense") | type switch, error text | RENAME | `-r Boundgate` sequence (fork design 2.6); "report this error log to the Boundgate project" | 4 |
| F8 | `src/etc/rc.syshook.d/early/99-selftest:41` | "core package is from an untrusted source" unless `%R` = `OPNsense` | RENAME | compare with `product_repository`; **boot-time false warning otherwise**. Line 37 (`pkg` from `OPNsense`) KEEP | 1 |
| F9 | `src/etc/rc.syshook.d/upgrade/10-sanity.sh` | `PRODUCT="OPNsense"` (checks the `pkg` package) | KEEP | `pkg` keeps coming from upstream | 1 |
| F10 | `scripts/firmware/changelog.sh`, `latest.php`, `firmware.volt` | changelog `$(opnsense-update -X)/sets/changelog.txz` from pkg.opnsense.org; version parsing for `26.7.10p1` | REDIRECT | our `changelog.txz` / feed on `pkg.boundgate.org`, version handling as in fork design 2.3 | 0 / 2 / 9 |
| F11 | `scripts/firmware/feed.sh` (Dashboard announcements) | RSS from `forum.opnsense.org` | REDIRECT | release feed on `boundgate.org` (or GitHub releases Atom feed) | 1 |
| F12 | `scripts/firmware/hostnames.sh:30` (connectivity check) | mirror, `-X` URL and `https://forum.opnsense.org` | REDIRECT | add `https://pkg.boundgate.org`, drop the forum host | 2 |
| F13 | `models/OPNsense/Core/repositories/opnsense.xml` | upstream mirror list incl. commercial (subscription) mirrors | KEEP (community mirrors) / RENAME (hide subscription mirrors, business and devel families) | add `boundgate.xml`; mirrors keep selecting the upstream base/kernel/packages source | 1 |
| F14 | `scripts/firmware/repos/OPNsense.php` | writes `OPNsense.conf` / `-aux` / `FreeBSD.conf` | KEEP | add `repos/Boundgate.php` (new file, firmware hook runs every script in that directory) | 6 |
| F15 | `scripts/firmware/register.php`, `license.sh`, `product.php` (business licence file `core.license`) | business edition plumbing | KEEP (dormant) | never triggers without a subscription; hidden in the GUI (G14) | - |
| F16 | `scripts/firmware/bogons.sh` | `bogons.txz` from upstream sets, verified with upstream key; header "generated by OPNsense" | KEEP (source) / RENAME (header) | keep upstream data (signed, maintained); header text "generated by Boundgate" optional | low |
| F17 | `src/opnsense/data/firmware/upgrade.html.in` | "OPNsense 26.7 has reached its end of life ... in the forums" | RENAME/REDIRECT | product name and our release-notes link | 0 |
| F18 | version file `/usr/local/opnsense/version/core` (lab: `product_name OPNsense`, `product_id opnsense`, `product_website https://opnsense.org/`) | generated | RENAME | automatic via section 2 | - |
| F19 | `opnsense-update`, `opnsense-bootstrap`, `opnsense-code`, `opnsense-patch` (package `opnsense-update`, `PRODUCT="OPNsense"`, `SITE=https://github.com`, account `opnsense`) | upstream tools | KEEP | not forked (fork design 2.7); `opnsense-patch`/`opnsense-code` keep working for upstream repositories | - |
| F20 | upstream repository name `OPNsense` (pkg `%R`, "Updating OPNsense repository catalogue", Firmware > Packages, repository list) | separate "OPNsense" repository on every firewall | RENAME (done 2026-12-05) | pkg uses the platform repository as `Boundgate-Platform` (`product_platform_repository`): `scripts/policy/platform_repository.sh` writes `Boundgate-Platform.conf` (and `-aux`) as a copy of `OPNsense.conf` (same URL, fingerprints, priority, state) after every firmware configuration (`firmware/repos/Platform.sh`), at boot (`rc.syshook.d/early/50-platform-repository`) and on package install, switches the upstream names off for pkg in `zz-platform-repository.conf` and re-annotates installed packages (`pkg annotate -M repository`, idempotent; deferred until pkg has ended when run from the package script; reversed on deinstall). `OPNsense.conf`, its `.shadow` sample and the fingerprints stay: `opnsense-update` rewrites that file for mirror / flavour / type and addresses it by name (`-t`, package sets of major upgrades: `pkg -r OPNsense` still uses a switched-off repository), `opnsense-verify` verifies the base / kernel / changelog sets against it. Remaining upstream name: the boot line "Writing firmware settings: OPNsense Platform" (script names of `firmware/repos/`) | - |

---

## 7. Third-party endpoints and upstream services

| # | Endpoint | Where | Calls home? | Class | Proposal |
|---|---|---|---|---|---|
| E1 | `https://crash.opnsense.org/` | `src/www/crash_reporter.php:70` | yes, uploads PHP errors and kernel dumps with our code in them | REDIRECT | no upload at all: the reporter builds a prefilled issue on `github.com/boundgate/core` in the administrator's browser (section 17) |
| E2 | `pkg.opnsense.org` and mirrors | repository, sets (base, kernel, bogons, changelog) | yes, by design | KEEP | upstream packages and sets; changelog REDIRECT (F10) |
| E3 | commercial update mirrors and subscription check | `repositories/opnsense.xml`, `FirmwareController.php:270-300`, `M1_0_0.php`, `AliasController.php:487`, `filter_geoip.conf:4` | only with a subscription key | KEEP code, hide in GUI | no Boundgate user has an upstream subscription |
| E4 | `forum.opnsense.org` | `feed.sh`, `hostnames.sh`, `motd.in`, `upgrade.html.in`, `Menu.xml` | yes (feed, connectivity check) | REDIRECT | F11, F12, C1, F17, G9 |
| E5 | `docs.opnsense.org` | `Menu.xml`, `firewall_migration.volt` (4), TOTP image (3), `ConfigdProxyOverrideStatus.php` (comment), our views (6, H7) | links, plus TOTP image fetch | REDIRECT | docs.boundgate.org where we have a page; upstream links that stay say "upstream documentation" (D9) |
| E6 | `rulesets.opnsense.org/alias/asn.gz` | `scripts/filter/lib/alias/bgpasn.py:38`, our `PolicyIsdb/catalog.json`, `PolicyUpdates/Providers/Asn.php` | yes, data download | KEEP (D6) | maintained upstream data service; attribution in System > Updates; check its terms before launch, mirror only if they require it |
| E7 | `rulesets.opnsense.org/suricata/` (OPNsense-App-detect rules) | `scripts/suricata/metadata/rules/opnsense.xml` | when enabled | KEEP (D6) | as E6; label shows the upstream name factually |
| E8 | `opnsense.pool.ntp.org` | `config.xml.sample` | yes | REDIRECT | N6 |
| E9 | `github.com/opnsense/...` | code comments (about 10), `BaseModel.php` doc link, `read_log.py` / `sources.py` filterlog reference | no | KEEP | developer references to upstream source |
| E10 | `opnsense.org/about/legal-notices/` | our `PolicyUpdates/Providers/Bogons.php:73`, `Firmware.php:72` | link | KEEP for upstream data (bogons, base), REDIRECT `Firmware.php` home/licence to boundgate.org | - |
| E11 | Reddit `r/opnsense` | `motd.in` | link | REDIRECT (remove) | C1 |
| E12 | `deciso.com` | captive portal footer `htdocs_default/index.html:178`, `CORE_COPYRIGHT_WWW` | link | RENAME (portal footer removed), copyright V8 | P1 |
| E13 | telemetry, market, licence activation | none found in core (business licence file only with a subscription, F15) | - | - | nothing to do |

---

## 8. Captive portal, error pages, exports

| # | Location | Current value | Class | Proposal |
|---|---|---|---|---|
| P1 | `scripts/captiveportal/htdocs_default/` (`index.html` meta description and `<img alt="OPNsense">`, `images/OPNsense-logo*.svg`, `deciso-brand*.svg`, `favicon*`) | upstream default portal template | RENAME | neutral or Boundgate default template; our own portal (`scripts/policy_portal/htdocs`) is already unbranded. Churn 0 |
| P2 | `scripts/captiveportal/fetch_template.py`, `lib/__init__.py` class `OPNsenseConfig` | Python class name | KEEP | internal |
| P3 | `authgui.inc` error form, CSRF / DNS-rebind errors | title "Error \| <product>" | RENAME | automatic via V2 |
| P4 | backup download `config-<host>-<timestamp>.xml` (`diag_backup.php:216`, `BackupController.php:190`) | no product name | KEEP | the default hostname (N7) is the only brand that can appear |
| P5 | encrypted backup header `Version: OPNsense 26.7.10` (`Backup/Base.php:79`) | product name | RENAME | automatic via V2; import of upstream encrypted backups is unaffected (header is informational) |
| P6 | config.xml root `<opnsense>` (`Core/Config.php:451`, `diag_backup.php:225`, our `policy_report/ipinfo.py:457`) | root element | KEEP | configuration import/export both ways with upstream, HA sync, every upstream plugin; switching back (fork design 2.6) depends on it |
| P7 | other exports (`<scope>.log`, `<provider>.csv`, `ifconfig.json`, `template_<id>.zip`, packet captures) | no product name | KEEP | nothing to do |
| P8 | crontab / CA bundle / generated file headers (`system.inc:919,1143`, `bogons.sh:59`, `src/etc/*/README`, `rc.ipfw`) | "OPNsense auto-generated file" | KEEP | seen only in files on disk; optional later |

---

## 9. Internal identifiers that stay

| # | Identifier | Why it stays |
|---|---|---|
| K1 | PHP namespace `OPNsense\...` (thousands of files, also all our classes under `OPNsense\Policy*`) | every upstream merge and every upstream plugin; MVC routing derives module paths from it |
| K2 | `/usr/local/opnsense/...` paths, `/conf/config.xml`, `/var/cache/opnsense-update`, `/usr/local/etc/sudoers.d/20-opnsense`, `/usr/local/etc/ssl/opnsense.cnf`, `*.opnsense.d` include dirs | hard-coded in upstream code, plugins and packages |
| K3 | model paths `//OPNsense/...`, `config['OPNsense']`, `pluginctl -g OPNsense`, configd templates `templates/OPNsense/*`, Volt view paths `views/OPNsense/*` | configuration schema and template lookup |
| K4 | configd action names, rc scripts (`/usr/local/etc/rc.d/*`, `rc.syshook.d`), syslog-ng sources and log paths (`/var/log/<scope>/`) | no brand in them, or internal |
| K5 | API paths `/api/<module>/...` | API compatibility with upstream clients and tooling |
| K6 | command names (C7), `opnsense-version` output format (except values) | scripts, plugins, documentation |
| K7 | DOM ids, CSS ids, JS globals (`OPNsenseStdWaitDialog`, `opnsense_ui.js`) | upstream views and themes |
| K8 | gettext domain `OPNsense`, `opnsense-lang` | translations |
| K9 | HA XML-RPC prefix, Kea user-context key | protocol / generated configuration |
| K10 | upstream plugin texts (installed plugins on the lab: `os-acme-client` 63 lines, `os-haproxy` 207, `os-net-snmp` 4, `os-lldpd` 2, `os-qemu-guest-agent` 3 lines naming the upstream project in help texts and option labels, for example "OPNsense Web Service") | not ours to change without forking each plugin; our pages wrap these plugins and replace their stock pages |

---

## 10. Our own code (OpnSense/core new files, os-policy)

These are not upstream merge cost; they are changed directly.

| # | Location | Current value | Class | Proposal |
|---|---|---|---|---|
| H1 | `themes/slate/build/js/theme.js:465,1393,1445` | About "Product: OPNsense", hostname fallback `'OPNsense'`, user-menu product line `'OPNsense'` | RENAME | read `product_name` (already fetched by `systemInfo`); hostname fallback empty |
| H2 | `www/js/widgets/PolicyStatusUpdates.js:89`, `scripts/policy_dashboard/status.py:223` | fallback `'OPNsense'` | RENAME | fallback `'Boundgate'` or empty |
| H3 | `www/js/widgets/PolicyStatusSysinfo.js:123` | "`<product> <version> + os-policy <plugin version>`" | RENAME | "Boundgate 2026.12.011530 (based on OPNsense 26.7.10)" |
| H4 | `www/js/ospolicy/firmware_view.js:229,784,800,827`, `status.py:183-189` | package `os-policy` / `os-policy-devel`, repository `'OPNsense'` as the trusted one | RENAME | `boundgate` package; trusted repositories `OPNsense` and `Boundgate` |
| H5 | `views/OPNsense/PolicyUpdates/index.volt:289-294` | strings "os-policy", "may replace OPNsense files" | RENAME | "Boundgate"; manual-install warnings disappear with packaging |
| H6 | User-Agent strings: `policy_geocity/geocity.py:71` `OPNsense-policy-geocity/1.0`, `policy_isdb/isdb.py:82` `OPNsense-os-policy-isdb/1.0`, `policy_appcontrol/appctl.py:606` `os-policy-appcontrol` | third parties see the upstream name | RENAME | `Boundgate/<version> (geocity)`, `(isdb)`, `(appcontrol)` from one helper |
| H7 | docs links: `admins.js:645` (API how-to), `central_snat.volt:534`, `address.volt:865`, `policy_edit.volt:1040`, `dns_servers.volt:643`, `dns.volt:601` | `docs.opnsense.org/...` | REDIRECT | docs.boundgate.org pages (our pages describe our features) |
| H8 | `PolicyUpdates/Providers/Firmware.php:69-72` | home fallback `https://opnsense.org/`, licence `opnsense.org/about/legal-notices/` | REDIRECT | `CORE_WWW` (boundgate.org) and the licence page `/ui/core/license` |
| H9 | config history descriptions: `Policy/ManagementListen.php:409`, `scripts/policy/admin_services.php:69` | "os-policy: ..." (visible in System > Configuration > History) | RENAME | "Boundgate: ..." or the page name only |
| H10 | `PolicyIsdb/catalog.json:3,672` | `"vendor": "os-policy"`, description | RENAME | "Boundgate" |
| H11 | generated-file headers: `LldpSync.php:105`, `DnsServer.php:620`, `Snmpd.php:274`, `dns_upstream.py:356,399,586` | "written/generated by os-policy" | RENAME | "generated by Boundgate (<page>)" |
| H12 | `policy_security.css:30,38` | comments "OPNsense orange" | RENAME (comment) | colour name only |
| H13 | `policy_cli/console.py:4` | "Copyright (c) 2026 os-policy contributors" | RENAME | the holder chosen in D2 |
| H14 | `os-policy/Makefile` (`PLUGIN_MAINTAINER=maintainer@example.org`), `pkg-descr`, `INSTALL.md`, `build.sh` | plugin packaging | RENAME / retire | replaced by the `boundgate` package (fork design 2.1) |
| H15 | about 70 code comments mentioning `os-policy` or `boundgate/docs-internal/...` | internal | KEEP until the docs move, then RENAME paths in one sweep | - |
| H16 | `policy_assets/fingerprints.json:298`, `policy_appcontrol/catalogue.json:84` | device and application signatures that recognise upstream firewalls and update traffic | KEEP | functional data about third-party devices, not branding |
| H17 | `PolicyCert/Acme.php:159,692` `http_service = 'opnsense'` | option value of the upstream ACME plugin | KEEP | plugin's configuration value |
| H18 | `SystemSettingsController.php:197` default theme `'opnsense'` | fallback | RENAME | `'slate'` |

---

## 11. Licence and attribution (must stay)

BSD-2-Clause requires the copyright notice and licence in source redistributions and in the documentation or
other materials of binary redistributions. The OPNsense name may be used factually ("based on OPNsense"), the
logo not at all, and nothing may suggest that Boundgate is the upstream project (fork design section 7).

Where attribution stays:

| Place | Content | Action |
|---|---|---|
| source file headers (about 1 270 files in `src/` carry a copyright line) | per-file notices of Deciso, Franco Fichtner, Ad Schellevis and many others, plus older notices | KEEP unchanged; new files carry our own header |
| `LICENSE` (repository root, generated by `Scripts/license`, 48 copyright lines) | aggregate notice | KEEP; regenerate with our holder added |
| `/usr/local/share/licenses/<pkg>-<version>/` (pkg `licenses: [ "BSD2CLAUSE" ]`) | licence of every package, shown in System > Firmware > Packages | KEEP; `boundgate` ships `BSD2CLAUSE` + `LICENSE` the same way |
| `contrib/` (IXR, base32, iana, ieee, mobile-broadband-provider-info, parallel-lint, spdx-sbom) | third-party licences | KEEP |
| GUI licence page `/ui/core/license` (`license.volt`) | product line, BSD text, derivative sentence, FreeBSD and the pfSense / m0n0wall lineage, third-party packages, thanks | KEEP all; product line becomes ours automatically |
| upstream plugin licence files, FreeBSD base licences | as shipped | KEEP |
| public docs and website | "based on OPNsense" with a link | add (credits page, see below) |

Proposed credits text (About dialog of the slate theme shows the first paragraph; the licence page and
docs.boundgate.org/about carry all of it):

> Boundgate is an open source firewall and routing platform. It is based on OPNsense®, copyright © 2014-2026
> Deciso B.V. and contributors, and on FreeBSD, copyright © The FreeBSD Project. OPNsense is a registered
> trademark of Deciso B.V.; Boundgate is an independent project and is not affiliated with or endorsed by
> Deciso B.V. or the OPNsense project.
>
> OPNsense is a fork of pfSense® (copyright © 2004-2014 Electric Sheep Fencing, LLC), which is a fork of
> m0n0wall® (copyright © 2002-2013 Manuel Kasper). Boundgate includes many freely available software packages;
> each is listed with its licence under System > Firmware > Packages. Boundgate is distributed under the
> BSD 2-Clause licence; the copyright notices of all authors are retained in the source code and on this page.
> We thank the OPNsense, FreeBSD and open source communities for their work.

About dialog fields: Product `Boundgate`, Version `2026.12.011530`, Based on `OPNsense 26.7.10` (platform 26.7),
Hostname, User, links: Licence (`/ui/core/license`), Documentation, Source (`github.com/boundgate`).

---

## 12. Counts

| Class | Rows | Of which automatic through build variables |
|---|---|---|
| RENAME | 60 | 11 (G2, G3, C2, C6, N1 O=, P3, P5, F18, V1, V2, V6) |
| REDIRECT | 26 | 2 (V3, V4) |
| KEEP | 51 | - |
| REMOVE (decided) | 5 | - |
| Total | 142 rows (sections 2-10, 17 and 18; rows with two classes counted under the first action) | |

Stock page groups (section 19): 30 groups have a Boundgate replacement (8 of them partial), 22 have none yet.

Lines in upstream source that name the upstream project outside namespaces, paths and copyright lines: 118
(filtered grep), of which about 40 are user visible. `docs.opnsense.org` appears 10 times in upstream `src/`,
6 times in our files.

---

## 13. Merge cost

| Group | Upstream files edited | Lines | Churn (commits per year, sum) | Conflict risk |
|---|---|---|---|---|
| Build variables (section 2) | 0 (`product.mk` is ours) | 0 | - | none |
| New files (logos, `brand-boundgate.lua`, `logo-boundgate.lua.in`, `repos/Boundgate.php`, `repositories/boundgate.xml`, portal template, `Boundgate.conf`) | 0 | - | - | none |
| Version key for the upstream base (`core.in`, `defaults.mk`) | 2 | 3 | 7 | low (append to a list) |
| GUI strings and links (G1, G9-G14, N5) | 9 | ~25 | ~90 | medium: `interfaces.php`, `default.volt`, `system_advanced_admin.php`, `Menu.xml` change often, but our lines are single, stable lines |
| Console, boot, defaults (C1, C3, C5) | 3 | ~15 | 14 | low (`config.xml.sample` lines are stable; `motd.in` never changes) |
| Network identity (N1-N4, N8, N9) | 7 | ~15 | ~20 | low |
| Firmware (F6-F8, F10-F12, F17, G14) | 10 | ~60 | ~30 | medium-high at series upgrades (27.1): firmware scripts are reworked by upstream around each major release |
| Crash reporter replaced by the issue page (section 17) | 1 (whole file ours) | ~300 | 1 | low (keep ours) |
| Repository texts (`.github/*`, `SECURITY.md`, `CONTRIBUTING.md`, `README.md`) | 7 | replaced | few | none with `merge=ours` |
| Theme fallbacks (section 18 T2) | 6 | 6 | ~20 | low; the three upstream theme directories are excluded at package time (no git deletion, 14 commits a year would otherwise conflict) |
| Captive portal default template (P1) | 1 + images | ~5 | 0 | none |
| **Total** | **about 47 upstream files (7 of them repository texts), about 140 edited lines plus the replaced reporter** | | | |

Estimate: a stable point release (26.7.x) touches 0-2 of these files with a conflict perhaps once in several
releases, resolved in minutes. A series upgrade (27.1, 27.7) should be planned with 3-6 conflicts, mostly in
the firmware scripts and `firmware.volt`. Compared with the 36 stock files already modified for the policy work,
the rebrand roughly doubles the number of touched upstream files but adds far fewer changed lines; the record in
`boundgate/STOCK_CHANGES.md` and a CI check (below) keep it visible.

Ways to keep the count low:

* read identity from the product file instead of adding literals (`product_name`, a new `product_repository`),
  so that one variable change covers several files and upstream may accept the generalisation (offer
  "use product name instead of literal OPNsense" patches upstream: TOTP issuer, `server.tag`, `uri.py`
  User-Agent, selftest repository; this removes them from our merge surface);
* new files instead of edits where upstream loads by name (boot brand and logo via `20-brand`, firmware repo
  hooks, repository XML, theme images, portal template);
* leave stock pages that our pages replace (feedback: stock pages are going away) at upstream state unless the
  string is reachable from our navigation or the network.

---

## 14. Recommended approach

1. **Identity through variables first.** Set the `CORE_*` values of section 2 in `boundgate/package/product.mk`
   and add `product_repository` and `product_upstream_version` to `core.in`. This alone renames the footer,
   titles, console banner, firmware product, certificate organisation, backup header and live-mode greeting.
2. **Replace literals with the product variables** in the few upstream files that hard-code the name
   (TOTP issuer, `server.tag`, URL alias User-Agent, selftest repository, firmware `PRODUCT`/`REPO`), and offer
   these generalisations upstream as pull requests.
3. **Artwork as new files**: slate logo, mark and favicon (currently upstream copies), boot brand and logo,
   default captive portal template. The upstream themes and theme plugins are removed (section 18).
4. **Redirect endpoints**: every report path to `github.com/boundgate/core` (section 17), changelog and announcements feed from
   pkg.boundgate.org / boundgate.org, Help and motd links to docs.boundgate.org and github.com/boundgate, NTP
   vendor zone.
5. **Keep** every technical identifier of section 9 and all attribution of section 11; extend the CI content
   check (`boundgate/ci/content-check.sh`) with a second pattern: `OPNsense` in user-visible files
   (`*.volt`, `*.js`, templates, `Menu.xml`, gettext strings) outside an allow-list of attribution places
   (licence page, credits, upstream-data labels).

---

## 15. Decisions (final 2026-12-01: D1 yes, D2 "Boundgate contributors", D3 `boundgate`, D4 ~6 000 characters with the
kernel panic summary included and editable, D5 generic pool for now, D6 keep with attribution (0.2), D7 remove, D8 user
applies for a PEN, D9 remove links where no docs page exists, D10 empty, D11 remove, D12 CN and O only, D13 now: own images, see fork design 2.6)

| # | Decision | Options | Recommendation |
|---|---|---|---|
| D1 | Package / product id `boundgate` changes the syslog program name of PHP messages from `opnsense` to `boundgate` | accept / decouple the ident from `CORE_NAME` (one-line edit in `config.inc`) | accept: it is the product's own log identity and nothing filters on it |
| D2 | Copyright holder of Boundgate code (footer, licence page first line, new file headers) | "Boundgate contributors" / a legal person | "Boundgate contributors" until an entity exists |
| D3 | Factory default hostname | `boundgate` / neutral `firewall` / keep `OPNsense` | `boundgate` (shows in LLDP, DHCP, SNMP, certificate CN) |
| D4 | Crash reporter | **decided**: every report comes to `github.com/boundgate/core` (section 17) | remaining choice: size limit of the prefilled body (proposed 6 000 encoded characters) and whether kernel dump summaries are included by default |
| D5 | NTP default | apply for `boundgate.pool.ntp.org` / generic `pool.ntp.org` | apply for the vendor zone; generic pool meanwhile |
| D6 | Upstream data services (`rulesets.opnsense.org` ASN and app-detect rules, bogons set) | keep using with attribution / mirror / replace | keep, after checking their terms; attribute in System > Updates |
| D7 | Upstream themes and theme plugins | **decided: REMOVE** (section 18) | - |
| D8 | DUID-EN enterprise number | own IANA PEN / keep upstream's | apply for an own PEN (free), low priority |
| D9 | Help links to upstream documentation where we have no page | keep with "upstream documentation" text / remove | keep, labelled; replace as docs.boundgate.org grows |
| D10 | HTTP `Server:` header of GUI and portal | `Boundgate` / empty | empty (less fingerprinting) |
| D11 | Help menu "Commercial Support" | remove / point to boundgate.org/support | remove until support exists |
| D12 | Self-signed certificate subject | drop C/ST/L / let the user set them | drop them; O= product name |
| D13 | Own installer images and installer branding | now / later (install upstream, then switch) | now: own images with every release, installer title "Boundgate Setup" set at image build, no switch from OPNsense (fork design 2.6) |

---

## 16. Ordered work list

1. `boundgate/package/product.mk` with the values of section 2; `core.in` + `defaults.mk`: `product_repository`,
   `product_upstream_version` (V1-V9). Verify `/usr/local/opnsense/version/core`, footer, banner, firmware page.
2. Slate artwork: logo, mark, favicon (G5); slate About box and menus read the product (H1-H3).
3. Firmware: `config.sh`, `check.sh`, `query.sh`, `update.sh`, `99-selftest` read `product_repository`
   (F6-F8); `repos/Boundgate.php`, `repositories/boundgate.xml`, hide subscription and business options
   (F13, G14); our firmware view and dashboard package names (H4).
4. Changelog and announcements: `changelog.txz` / feed on pkg.boundgate.org, `latest.php` and `firmware.volt`
   version handling, `feed.sh`, `hostnames.sh`, `upgrade.html.in` (F10-F12, F17).
5. Issue and crash reporting to `github.com/boundgate/core` (section 17, its own work list).
6. Network identity: certificate subject, `server.tag` (GUI and portal), `nsComment`, CA/Cert country default,
   TOTP issuer and image, URL alias User-Agent, our User-Agents (N1-N5, N8, N9, H6).
7. Factory defaults: hostname, theme `slate`, NTP (C3, N6, N7, H18).
8. Console and boot: `motd.in`, `brand-boundgate.lua`, `logo-boundgate.lua.in`, `20-brand` (C1, C4, C5).
9. GUI strings and links: Help menu, the three stock strings, migration page links, our docs links,
   update-provider links, config-history descriptions, generated-file headers, ISDB vendor (G9-G13, H5, H7-H11).
10. Captive portal default template (P1); upstream themes and theme plugins removed (section 18, its own work list).
11. Credits: licence page addition, About dialog, docs.boundgate.org/about, regenerated `LICENSE` (section 11).
12. CI: extend the content check with the user-visible `OPNsense` rule and its allow-list; record every
    edited upstream file in `boundgate/STOCK_CHANGES.md`.
13. GUI sweep with screenshots (slate, login, error page, portal, console, boot menu, motd) showing no upstream
    branding except attribution.
14. Stock pages removed group by group as replacements land (section 19).
15. Own installer images (C9, C10): done with the image build (fork design 2.6). Later: own PEN (N10), NTP vendor zone switch (N6), upstream pull requests
    for the generalised product-name changes.

---

## 17. Issue, bug and crash reporting (all reports come to Boundgate)

User requirement: with the amount of changed code, every bug, issue and crash report goes to
`github.com/boundgate/core`, never to the upstream project. We triage, reproduce on stock OPNsense where it
matters, and forward genuine upstream defects ourselves (label `upstream`), so users never report to upstream
directly.

### 17.1 Inventory of reporting paths

| # | Location | Current behaviour | Class | Proposal |
|---|---|---|---|---|
| I1 | `src/www/crash_reporter.php` (System > Firmware > Reporter, `Core/Menu/Menu.xml:42`, ACL `crash_reporter.php*`) | multipart POST to `https://crash.opnsense.org/` with User-Agent `<product>/<version>`, only when the deployment type is not "development". It sends: `crashreport_header.txt` (kernel `uname -v`, arch, product name, version and commit hash, installed `os-*` plugins, time, OpenSSL / Python / PHP versions, the browser's User-Agent, optional contact e-mail, which is also saved as `system/contact_email` in config, and the description), the last 1 MB of `/var/lib/php/tmp/PHP_errors.log`, `/var/run/dmesg.boot` (hardware, MAC addresses), and every file in `/var/crash` up to 450 kB (kernel textdumps and crash info; larger files are deleted), all gzipped. Files are deleted after the upload | REDIRECT | no upload: build a prefilled GitHub issue in the administrator's browser (17.2). **The lab has one waiting now:** a 2 996-byte `PHP_errors.log` that cites `views/OPNsense/Policy/policy.volt`, so pressing "Submit" today would send an error from our code to upstream |
| I2 | `src/opnsense/www/index.php:87` | every uncaught MVC exception redirects to `/crash_reporter.php` | KEEP | the redirect stays, the page behind it becomes ours, so faults in our pages land in our reporter |
| I3 | `library/OPNsense/System/Status/CrashReporterStatus.php` | status bell: "An issue was detected and can be reviewed using the firmware crash reporter." (error level for PHP errors outside development deployments) | KEEP | neutral text; the link target follows I1 |
| I4 | `crash_reporter.php:284` "Report an issue" button (`Submit=new`) | forces a report with description and e-mail only, uploaded to upstream | REDIRECT | "Report a problem": the same page without crash data, opens the bug-report form of 17.3 |
| I5 | `scripts/firmware/update.sh:61` (shown in the firmware log in the GUI and on the console) | "Partial update failure detected: report this error log to OPNsense." | REDIRECT | "... report this log at https://github.com/boundgate/core/issues" |
| I6 | console `motd.in` (Forums, Reddit), Help menu (User Forum, Commercial Support), `upgrade.html.in` ("in the forums") | upstream community channels | REDIRECT | GitHub issues and Discussions of `boundgate/core` (C1, G9, F17) |
| I7 | `.github/ISSUE_TEMPLATE/bug_report.md`, `feature_request.md`, `question.md` in `boundgate/core` | "help us improve OPNsense", links to `github.com/opnsense/core` CONTRIBUTING and issues, `docs.opnsense.org` (opnsense-revert), `forum.opnsense.org` | RENAME (replace) | our issue forms (17.3) |
| I8 | `SECURITY.md` | `docs.opnsense.org/security.html`, upstream community/business release schedule | RENAME (replace) | our policy with GitHub private vulnerability reporting (17.3) |
| I9 | `CONTRIBUTING.md`, `.github/pull_request_template.md` | upstream process and links | RENAME (replace) | our contribution guide and PR template |
| I10 | `README.md` | upstream project description | RENAME (replace) | Boundgate README with "based on OPNsense" attribution |
| I11 | package `www` fields (lab: `os-haproxy`, `os-lldpd`, `opnsense` = `https://opnsense.org/`, `opnsense-update` = `https://github.com/opnsense/update`) | not shown by our firmware view | KEEP | upstream plugin metadata; our docs say "report problems with bundled plugins to Boundgate first" |
| I12 | documentation | no reporting page | REDIRECT (new) | `docs.boundgate.org/support/report/`: what to include, how the reporter redacts, security reports, upstream forwarding |
| I13 | slate Help dropdown (`theme.js`: Keyboard shortcuts, About) | no reporting entry | RENAME (new) | add "Report a problem" (opens the reporter) |
| I14 | GitHub repository settings of `boundgate/core` | none yet | RENAME (new) | issues on, Discussions on (questions), private vulnerability reporting on; organisation-wide defaults in a `boundgate/.github` repository so `pkg` and `docs` show the same forms |

### 17.2 Reporter design (evaluated)

GitHub accepts no anonymous submissions, and the fork design has no server of its own (packages on GitHub
Pages). The reporter therefore prepares the report on the firewall and lets the administrator's own browser
open a prefilled issue. The firewall makes no outbound request, which also works for firewalls without
internet access as long as the administrator's browser has it.

* **Target**: `https://github.com/boundgate/core/issues/new?template=bug_report.yml&title=...&version=...&area=...&logs=...`.
  GitHub issue forms take the value of a field from a query parameter named after the field `id`, so
  version, area and the log block arrive in the right fields; the administrator signs in to GitHub
  (their account identifies the reporter, so the contact e-mail field and `system/contact_email` are dropped).
* **Size**: long URLs are rejected by GitHub and some proxies. The page shows the encoded length live and
  limits the prefilled body to about 6 000 encoded characters (D4). Beyond that it truncates with a marker
  ("truncated, full report attached") and offers **Download report** (`boundgate-report-<host>-<time>.txt`, the
  host name redacted) for drag-and-drop into the issue, and **Copy report** (clipboard) for pasting.
* **Content**, in this order: header (Boundgate version, upstream base, arch, kernel, installed plugins,
  PHP / Python / OpenSSL versions, page path that failed, time), then the PHP errors deduplicated by message
  and location with their stack traces (newest first), then a kernel panic summary (panic string and
  backtrace from the textdump, never a full core), then dmesg only in the downloaded file.
* **Redaction**, on the firewall before anything is shown, with a count per category ("14 addresses,
  2 hostnames, 1 secret redacted"): IPv4 and IPv6 addresses (consistent tokens `IPV4-1`, `IPV6-2`, so the
  report stays readable), MAC addresses, the system host name and domain and all FQDNs from the configuration,
  e-mail addresses, user names from the configuration, `password=` / `secret` / `psk` / `token` / `apikey`
  style values, PEM blocks (keys and certificates), long base64 strings, and hardware serial numbers in dmesg.
* **Review**: the result is an editable text area; the "Open GitHub issue" button stays disabled until the
  administrator ticks "I reviewed this report and removed anything confidential". The browser builds the URL
  from the edited text (`window.open`), so what is sent is exactly what was shown.
* **Crash files**: opening the issue does not delete them (the administrator may not finish the issue);
  "Dismiss" deletes them, as today. The development-deployment block on sending is dropped (nothing is sent).
* **Security**: the page states "Do not report vulnerabilities here" with a link to the private advisory form.
* **Rejected**: an own collector (`crash.boundgate.org`) needs a server and handling of personal data;
  automatic issue creation needs a GitHub token on every firewall.
* **Code placement**: `crash_reporter.php` keeps its URL (I2, Menu, ACL) and is replaced by our page (one
  upstream file, churn 1 per year; resolve conflicts by keeping ours). Collection and redaction live in a new
  script (`scripts/policy_report/issue_report.py`) with unit tests for every redaction pattern.

### 17.3 Repository templates for `boundgate/core`

* `.github/ISSUE_TEMPLATE/config.yml`: `blank_issues_enabled: false`; contact links: "Security vulnerability"
  (`https://github.com/boundgate/core/security/advisories/new`), "Question" (Discussions), "Documentation"
  (`https://docs.boundgate.org/`).
* `bug_report.yml` (issue form), field ids matching the reporter: `version` (required, input, for example
  "Boundgate 2026.12.011530, based on OPNsense 26.7.10"), `install` (dropdown: fresh install, switched from
  OPNsense), `platform` (dropdown: bare metal, hypervisor / KVM, VMware, Hyper-V, cloud, other), `hardware`
  (input: CPU, NICs, memory), `area` (dropdown: Dashboard, Network, Policy & Objects, Security Profiles, VPN,
  User & Authentication, System, Log & Report, Firmware & Updates, other), `description`, `steps`, `expected`,
  `actual`, `logs` (text area, rendered as text), `stock` (dropdown: also on stock OPNsense, only on
  Boundgate, not tested), checkbox "I removed confidential data".
* `feature_request.yml`: problem, proposed behaviour, alternatives, area.
* `SECURITY.md`: supported versions (the latest calendar release of the current platform series; the previous
  series for a stated period after a series upgrade), reporting only through GitHub private vulnerability
  reporting, response targets, coordination with upstream for issues in upstream code, no public issues.
* `CONTRIBUTING.md`, `pull_request_template.md`, `README.md`: our texts (I9, I10).
* Merges: upstream edits these files a few times a year. A `.gitattributes` entry `merge=ours` for
  `.github/ISSUE_TEMPLATE/*`, `.github/pull_request_template.md`, `SECURITY.md`, `CONTRIBUTING.md`, `README.md`
  (with `git config merge.ours.driver true` in the upstream-sync workflow) keeps ours without conflicts.

### 17.4 Work list

1. Repository settings and templates: enable private vulnerability reporting and Discussions; add
   `config.yml`, `bug_report.yml`, `feature_request.yml`, `SECURITY.md`, `CONTRIBUTING.md`, PR template,
   README; `.gitattributes` merge rule and the sync-workflow driver; `boundgate/.github` defaults.
2. `issue_report.py`: collection, deduplication, redaction, size handling; unit tests per pattern.
3. Replace `crash_reporter.php` with the review page (redacted text area, counts, review checkbox, Open GitHub
   issue, Copy, Download, Dismiss); drop the upload code and the contact e-mail.
4. "Report a problem" without crash data (I4) and in the slate Help dropdown (I13).
5. Texts: `update.sh` message (I5), motd, Help menu override, `upgrade.html.in` (I6).
6. Docs page `support/report` (I12) and the security policy page.
7. Lab check: dismiss nothing; produce a report from the waiting `PHP_errors.log`, verify the redaction and the
   prefilled form in a browser (no submission), confirm no request from the firewall to `crash.opnsense.org`
   (pf log or `tcpdump` on the WAN).
8. CI: the content check rejects `crash.opnsense.org` and `github.com/opnsense/*/issues` in shipped files.

---

## 18. Themes (decided: REMOVE all but `slate`)

Decision: Boundgate ships only its own theme. No theme selector, no bundled `opnsense`, `opnsense-dark`,
`opnsense-auto`, and no `os-theme-*` plugins offered or installable.

### 18.1 Where themes live and who uses them

| Place | Detail |
|---|---|
| theme files | `src/opnsense/www/themes/<name>/{assets,build/{css,fonts,images,js},LICENSE}`, served as `/ui/themes/<name>/build/...`. `opnsense-auto` holds only `js` plus symlinks (`css.link`, `fonts.link`, `images.link`) into `opnsense`, and picks `opnsense` or `opnsense-dark` by `prefers-color-scheme` |
| `slate` | self-contained (own `main.css`, `dashboard.css`, `bootstrap-dialog.css`, `opnsense-bootgrid.css`, `tokenize2.css`, fonts, images, `theme.js`), no reference to `themes/opnsense`; its SCSS derives from the upstream theme (keep the upstream notices in it) |
| selection | stock System > Settings > General (`src/www/system_general.php:396-410`, lists every directory in `themes/`); our System > Settings (`Policy/Api/SystemSettingsController.php:197`, default `'opnsense'`) |
| configuration | one global root element `<theme>` (`config.xml.sample`: `opnsense`; lab: `slate`); there is no per-user theme in core |
| resolution, MVC | `ControllerBase.php:437-446` sets `ui_theme` only if the directory exists; `layouts/default.volt:17` `ui_theme\|default('opnsense')`; same default in `Diagnostics/fw_stats.volt`, `networkinsight.volt`, `traffic.volt`, `Unbound/overview.volt`; `www/index.php` `view_fetch_themed_filename()` |
| resolution, legacy and login | `src/www/guiconfig.inc:98` `get_themed_filename()` (fallback `opnsense`, then `/ui/`), used by `head.inc` (CSS, favicon), `fbegin.inc` (logo), `authgui.inc` login and error pages |
| shared assets | files a theme lacks fall back to `/ui/css/` (`nv.d3.css`, `bootstrap-select.css` exist there), so `slate` alone is complete |
| plugins | upstream repository offers `os-theme-advanced`, `-cicada`, `-flexcolor`, `-rebellion`, `-tukan` (and `-devel`), which install into `themes/` and appear in the selector; no upstream plugin view requires a particular theme |
| captive portal | own templates, independent of GUI themes |

### 18.2 What changes when only `slate` exists

| # | Item | Class | Change |
|---|---|---|---|
| T1 | `themes/opnsense`, `opnsense-dark`, `opnsense-auto` | REMOVE | drop them at **package time** (plist / staging filter in `boundgate/package`), not with `git rm`: upstream changed these directories in 14 commits last year, and every one would be a modify/delete conflict. Upstream theme changes still need porting to `slate` (new GUI elements); the sync report lists them |
| T2 | fallbacks `'opnsense'` | RENAME | `slate` in `guiconfig.inc:98`, `default.volt:17`, the 4 views and our settings controller (6 upstream lines). Without this, a configuration without `<theme>`, or one naming a removed theme, renders the login page unstyled (`/ui/css/main.css` does not exist) |
| T3 | configuration value | RENAME | install / upgrade step of `boundgate` sets `<theme>slate</theme>` when it is empty or names a directory that does not exist; imported upstream configurations and restored backups that name `opnsense` or a theme plugin fall back through T2 until the next save |
| T4 | theme selector | REMOVE | removed from our System > Settings; the stock page goes with the stock settings pages (section 19), until then it lists only `slate` |
| T5 | `os-theme-*` plugins | REMOVE | add them to `CORE_CONFLICTS` in `product.mk` (the variable is `?=`: repeat the upstream list `firewall wireguard wireguard-go` and add `theme-advanced theme-cicada theme-flexcolor theme-rebellion theme-tukan`; the Makefile adds `os-` and `-devel`); hide them in our firmware plugin list; `boundgate-switch` removes installed theme plugins before the switch |
| T6 | cached assets | KEEP | `cache_safe()` versions every URL by file time; stale `/ui/themes/opnsense/...` URLs in browser caches just 404; the files leave the disk because the `opnsense` package that owned them is replaced |
| T7 | DOM / CSS ids from the upstream theme (`#OPNsenseStdWaitDialog`) | KEEP | internal (K7) |
| T8 | HA sync, captive portal | KEEP | the theme is not part of the HA sync sections; portal templates are separate |

Work list: (1) T2 fallbacks and T3 install step; (2) package-time exclusion of the three themes (T1) with a
build check that `slate` is the only directory in `themes/`; (3) remove the selector (T4); (4) `CORE_CONFLICTS`
and the plugin-list filter (T5); (5) lab test: config with `<theme>opnsense</theme>` and with no `<theme>`
renders login, dashboard and a legacy page correctly; restore of an upstream backup; (6) sync report entry
"upstream theme changes to port".

---

## 19. Stock pages (decided: REMOVE as replacements land)

Decision: the stock pages go away; each group is removed when its Boundgate page covers it. Removal means:
taken out of the menu and ACL lists, its URLs redirected to our page (bookmarks, upstream plugin links and
notifications keep working), and its page files (legacy `src/www/*.php` and MVC page views) excluded at
package time. The **API controllers, models and configd actions stay**: our pages and upstream plugins use
them, and deleting upstream files would turn every upstream edit into a merge conflict. The current mapping
is maintained in `PolicyUi/Menu/Menu.php` (`REPLACED`, `KEEP`, `RETIRED_PATHS`); every page not ours is listed
under "To Sort", replaced ones marked "(replaced)".

### 19.1 Replaced (Boundgate page exists)

| Stock group (menu path) | Boundgate page | Coverage |
|---|---|---|
| Lobby > Dashboard | Dashboard > Status (the stock dashboard forwards) | full |
| Lobby > Password, Logout; Power > Reboot, Power Off | user menu of the top bar | full (already deleted from the menu) |
| Help (Documentation, Forum, Support) | removed (deleted from the menu; section 17 for reporting) | full |
| Firewall > Rules | Policy & Objects > Firewall Policy, Local-In Policy | full |
| Firewall > NAT > Source NAT / Outbound | Policy & Objects > Central SNAT | full |
| Firewall > NAT > Destination NAT, Firewall > Aliases | DNAT & Virtual IPs, Addresses | full |
| Firewall > Shaper | Policy & Objects > Traffic Shaping, Traffic Shaping Monitor | full |
| Firewall > Log Files > Live View | Log & Report > Forward / Local Traffic | full |
| Firewall > Diagnostics > States, Sessions, Statistics; Interfaces > Diagnostics > Packet Capture, Ping, Traceroute, DNS Lookup; System > Routes > Status | Network > Diagnostics, Routing Monitor | full |
| Interfaces > Assignments, Overview, per-interface pages, Devices > Bridge, LAGG, Loopback, VLAN | Network > Interfaces, Devices | full |
| Services > Unbound DNS, Dnsmasq, Kea DHCP, Router Advertisements | Network > DNS, DNS Servers, Interfaces (DHCP), Dashboard > DHCP Monitor | full |
| Services > HAProxy (plugin) | Virtual Servers, Health Check, Load Balance Monitor | full |
| Services > Net-SNMP (plugin), LLDP (plugin) | System > SNMP; Network > Interfaces (LLDP) | full |
| System > Access > Users, Groups, Privileges, Servers | Administrators, Admin Profiles, User Definition, User Groups, LDAP / RADIUS Servers | full (stock pages kept reachable for OpenVPN per-user certificates until retired) |
| System > Trust (+ ACME plugin) | System > Certificates | full |
| System > Routes > Configuration | Network > Static Routes, Policy Routes | full |
| System > Settings > General, Administration | System > Settings | full |
| System > Firmware (Status, Settings, Changelog, Updates, Plugins, Packages, Log) | System > Firmware & Updates | full; Reporter becomes the section 17 page |
| VPN > IPsec | VPN > IPsec Tunnels, IPsec Monitor | full (not yet in `REPLACED`) |
| VPN > OpenVPN | VPN > OpenVPN, OpenVPN Monitor | partial: confirm client-specific overrides and client export |
| VPN > WireGuard | VPN > WireGuard, WireGuard Monitor | full (not yet in `REPLACED`) |
| Services > Intrusion Detection | Security Profiles > Intrusion Prevention | full (not yet in `REPLACED`) |
| Services > Captive Portal | User & Authentication > Guest Management, Authentication Settings (our portal) | partial: vouchers and session list to confirm |
| Interfaces > Virtual IPs | DNAT & Virtual IPs | partial: CARP virtual IPs |
| System > Gateways | Network > SD-WAN (members, health checks) | partial: single gateways and gateway groups |
| System > Settings > Logging | Log & Report > Settings | partial: remote syslog targets |
| System > Log Files, Firewall > Log Files (General, Overview, Plain) | Log & Report > Events | partial |
| Reporting (Traffic, DNS, Health, Insight, NetFlow) | Log & Report > Top Views, Dashboard > Security | partial: RRD health graphs, NetFlow export |
| Interfaces > Wireless | WiFi Controller (SSIDs, AP Profiles, Managed APs) | partial: local wireless devices |
| Lobby > License | credits and licence text (section 11) | must exist before removal: the licence page is required attribution |

### 19.2 Not replaced yet (stock page stays until a Boundgate page covers it)

System > Configuration (Backups, Defaults, History, Wizard; the slate user menu links to the stock backup and
history pages) - System > Snapshots (boot environments) - System > High Availability (in `KEEP`) - System >
Settings > Miscellaneous, Tunables, Cron - System > Diagnostics > Services, Activity, Statistics (Process
Monitor in the user menu links to the stock page) - System > Access > Tester - Firewall > Categories, Groups -
Firewall > Settings > Schedules, Normalization, Advanced - Firewall > NAT > One-to-One, NPTv6 - Firewall >
Diagnostics > Aliases - Interfaces > Devices > GIF, GRE, PPP, TAP, VXLAN - Interfaces > Settings - Interfaces >
Neighbors - Interfaces > Hostwatch - Interfaces > Diagnostics > ARP Table, NDP Table, Netstat, Test Port -
Services > DHCP Relay - Services > Monit - Services > NTP - Services > OpenDNS - pages of other upstream plugins
a user installs (they stay, under "To Sort").

### 19.3 Work list

1. Add the groups our pages already replace but `Menu.php` does not mark (IPsec, WireGuard, Intrusion
   Detection, Settings, Firmware) to `REPLACED`, and complete the partial ones listed above.
2. A redirect map (stock URL to Boundgate page) applied by the MVC router and for legacy `.php` pages, used
   once a group is removed; notifications and upstream plugin links that point to stock pages follow it.
3. Package-time exclusion list of removed page files (like the themes in 18.2), with a build check that every
   excluded page has a redirect and no Boundgate page links to it.
4. Remove group by group in the order the replacements become complete; each removal is a release-note entry.
5. Licence page: keep `/ui/core/license` (or its credits replacement) permanently.
