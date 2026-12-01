# Boundgate: fork, packaging, CI and release design

Status: design, not implemented. Written 2026-12-01 against the local state of `core/` (upstream tag
`26.7.10`, branch `custom-ui`) and `os-policy/`. Nothing here has been run against GitHub or the lab.

This document describes how the current work (an OPNsense 26.7 core checkout with local changes plus the
`os-policy` plugin directory and its extra packages) becomes the public product **Boundgate**: repositories,
domains, packages, the package repository, builds and tests on GitHub-hosted runners, the release flow that
follows OPNsense stable releases, the rebrand, the risks and a phased plan.

Decisions taken before this document (inputs, not open questions):

| Topic | Decision |
|---|---|
| Name | Boundgate. GitHub organisation `boundgate`. Domains boundgate.org (primary), boundgate.io / .net / .dev |
| Visibility | Public repositories |
| Package hosting | GitHub Pages while it fits; object storage only when limits are hit |
| CI | GitHub-hosted runners only (no self-hosted machine is available) |
| Upstream | Track OPNsense stable releases: merge, build, test, publish automatically when tests pass |
| Publishing gate | Manual approval first (GitHub Environment with required reviewers), switchable to automatic |
| Untestable features | Windows-only features are listed as manual checks in every release report |
| Content rules | No other vendor's names in shipped files; professional tone; keep upstream BSD-2 copyright notices |
| Brand | The OPNsense name and logo are not used for the product |

Sources are numbered `[n]` and listed at the end.

---

## 1. Repositories, domains and documentation

### 1.1 What the source looks like today

* `core/` is a clone of `opnsense/core`, branch `custom-ui`, sitting exactly on tag `26.7.10` with **all
  work uncommitted**: 36 modified stock files (`git status --porcelain --untracked-files=no`, 477 lines added,
  37 removed) and 1,058 new files below `src/`. Upstream `stable/26.7` is already 13 commits past the tag.
* The modified stock files (the "~30 stock files" of the earlier notes) are, by area:
  * auth and ACL: `src/etc/inc/auth.inc`, `src/www/authgui.inc`, `Auth/{Group,Priv,User}Controller.php`,
    `Base/{ApiControllerBase,ControllerBase,ControllerRoot}.php`, `Core/ACL.php`,
    `library/OPNsense/Auth/{LDAP,Radius}.php`, `Auth/Services/{IPsec,System,WebGui}.php`,
    `scripts/syslog/lockout_handler`
  * configuration and models: `src/etc/inc/config.inc`, `FieldTypes/NetworkField.php`, `IPsec/Swanctl.php`,
    `OpenVPN/OpenVPN.php`, `Routing/Gateways.php`
  * trust: `Trust/{Ca,Cert,Crl,Settings}Controller.php`
  * captive portal: `CaptivePortal/Api/{Access,Settings}Controller.php`, `scripts/captiveportal/disconnect.py`,
    `scripts/captiveportal/lib/arp.py`, `scripts/filter/lib/alias/arpcache.py`
  * VPN hooks: `plugins.inc.d/ipsec.inc`, `plugins.inc.d/openvpn/ovpn-linkup`, `scripts/openvpn/{ovpn_event.py,
    ovpn_service_control.php,user_pass_verify.php}`, `scripts/wireguard/wg-service-control.php`
  * layout: `views/layouts/default.volt` (administrator profile script block)
* `os-policy/sync.sh` copies the new files (manifest of globs) into `os-policy/src/` and refuses to package
  any git-tracked file, so the 36 stock changes are **not** in the `os-policy` package. They only reach the lab
  through `vm/deploy.sh`. `os-policy/pending/policy_volt.patch` is a further unapplied change.
* `boundgate/ports/` builds packages that the OPNsense 26.7 set does not have:
  * `winrm/`: `py313-xmltodict`, `-pyspnego`, `-requests_ntlm`, `-pywinrm` (pinned wheels) and
    `py313-pykerberos` (compiled from the pinned sdist against `krb5`, so ABI, Python flavour and krb5 version
    of the build host must match the target)
  * `maxminddb/`: `py313-maxminddb` (pure-Python build of the pinned sdist, noarch)
  * `openvpn-auth-oauth2/`: repackaged pinned upstream FreeBSD release (`FreeBSD:15:amd64`, depends on `openvpn`)
  * `worldmap/`: a data generator (Natural Earth to `worldmap_data.js`), run by hand, output committed
  All builders run on a FreeBSD host with `pkg(8)` (today: the lab firewall via `--remote`), verify sha256
  pins and use port names and origins, so official packages replace them later.
* Tests: `boundgate/tests/*` (PHP/Python/JS unit tests run on a firewall, plus `windows-checks.ps1`) and the lab
  tooling in `vm/` (`api.sh`, `shot.sh` with `winshot/shot.py`, `lint.sh`, `deploy.sh`).

### 1.2 Hosts and domains

| Host | Serves | Source repository |
|---|---|---|
| `boundgate.org`, `www.boundgate.org` | project website (landing page, download, links) | `boundgate/boundgate.github.io` |
| `docs.boundgate.org` | user documentation, versioned per platform series | `boundgate/docs` |
| `pkg.boundgate.org` | the signed pkg(8) repository | `boundgate/pkg` |
| `boundgate.io`, `.net`, `.dev` | 301 redirect to `https://boundgate.org` | none (registrar or DNS provider rule) |

Why `.org` is primary: it is the usual home of an open-source project, and the long-term status of `.io`
is uncertain since the 2024 UK-Mauritius agreement on the Chagos Islands (the territory `.io` is assigned
to; the hand-over treaty was signed in May 2025): IANA rules may require `.io` to be phased out over at least
five years, depending on whether `IO` leaves ISO 3166-1 [21]. The other names are kept so nobody else can take them, and redirect.

GitHub Pages serves **one custom domain per Pages site** and one site per repository [12], which is why
each host gets its own repository. The redirect domains cannot be a second custom domain of the same site;
they are redirected with the registrar's URL forwarding or a DNS-provider redirect rule (for example a
Cloudflare redirect rule `https://boundgate.io/* -> https://boundgate.org/$1`, 301), or, if neither is
available, with a tiny extra Pages repository per domain that only contains a redirecting `index.html`
(meta refresh; no path preservation, so it is the last choice).

DNS records (boundgate.org zone) [12][13]:

| Name | Type | Value |
|---|---|---|
| `@` | A | 185.199.108.153, 185.199.109.153, 185.199.110.153, 185.199.111.153 |
| `@` | AAAA | 2606:50c0:8000::153, 2606:50c0:8001::153, 2606:50c0:8002::153, 2606:50c0:8003::153 |
| `www` | CNAME | `boundgate.github.io.` |
| `docs` | CNAME | `boundgate.github.io.` |
| `pkg` | CNAME | `boundgate.github.io.` |
| `_github-pages-challenge-boundgate` | TXT | value from the organisation's *Verified domains* page |
| `@` | CAA | `0 issue "letsencrypt.org"` (Pages certificates come from Let's Encrypt) |

Verify `boundgate.org` at organisation level before adding the custom domains; verification "stops other
GitHub users from taking over your custom domain" and covers the immediate subdomains (`docs`, `pkg`,
`www`) [13]. No wildcard DNS records. With Actions-based deployments the custom domain is set in the
repository's Pages settings (a `CNAME` file is ignored) [12]. Switch on *Enforce HTTPS* on every site (can
take up to 24 hours to become available after the domain is added) [12].

**`pkg.boundgate.org` must never change.** Every firewall stores the URL in its repository configuration,
and a firewall that cannot reach it gets no more updates. Rules:

* The hostname is the contract, not the hoster: moving to object storage or a CDN later only changes the
  `pkg` DNS record (CNAME to the new origin, which then needs a certificate for `pkg.boundgate.org`).
* The path layout is fixed from day one (section 2.2) and mirrors upstream's: the series directory in the
  URL is filled in by the package of that series (as upstream does with `%%CORE_ABI%%`), so a series upgrade
  changes the path through the package, never the hostname.
* The configuration file is written by our own package (`boundgate-repo`, part of every image, section 2.6), so a forced change could still be
  rolled out with one release, but only to firewalls that can still update: treat it as never.

### 1.3 Source repositories: one or two?

| | A: one source repository | B: core fork + separate build/plugin repository |
|---|---|---|
| Contents | `boundgate/core`: upstream history + our changes + `boundgate/` (packaging, extra packages, CI harness, tests) + `.github/workflows` | `boundgate/core` (upstream + our code only) and `boundgate/build` (packaging, extra packages, CI, tests) |
| A feature that touches code, tests and packaging | one pull request, one CI run | two pull requests that must land together |
| Upstream merge | unaffected: upstream never writes to `boundgate/`; `.github/` only has issue templates upstream today | cleanest possible fork tree |
| Release identity | one commit = one release (tag on that commit) | a pair of commits (core tag + build tag) must be recorded together |
| CI trigger | push / PR in one place | cross-repository dispatch, token needed |
| Upstream contributions (sending fixes to `opnsense/core`) | branch from the upstream tag, cherry-pick; the `boundgate/` directory never travels | same |

**Recommendation: A, one source repository `boundgate/core`.** The plugin's code already lives in the core
tree (`sync.sh` copies it out), the stock changes cannot ship without the core, and the tests need both. A
second repository would only split what is versioned together. The cost is a top-level `boundgate/`
directory and `.github/workflows/` in the fork, which upstream merges do not touch. Add one guard: CI fails
if a workflow file appears that is not on our allow-list, so an upstream merge can never start running an
upstream workflow with our secrets.

The repository is created as an ordinary repository with the upstream history pushed into it, not with
GitHub's *Fork* button: the fork relationship is not needed for merging (a plain `upstream` remote is),
would make pull requests default to `opnsense/core`, and ties the repository to upstream's fork network.

Proposed layout of `boundgate/core`:

```
.github/workflows/        ci.yml, upstream-watch.yml, release.yml, docs-check.yml (section 5)
boundgate/
  package/                product variables (product.mk), +POST_INSTALL / +PRE_DEINSTALL additions
  bootstrap/              the boundgate-repo package: repo config writer, fingerprints, firmware hook
  ports/                  extra packages: winrm/, maxminddb/, openvpn-auth-oauth2/ (today boundgate/ports/*)
  tools/                  worldmap generator, string and branding checks, release notes generator
  ci/                     QEMU harness, config.xml templates, client containers, Playwright suite
  tests/                  today's boundgate/tests plus new API and traffic tests
src/ ...                  upstream tree with our files (as today in core/)
```

Branches and tags:

| Ref | Meaning |
|---|---|
| `upstream/stable/26.7`, upstream tags `26.7.x` | read-only mirror of opnsense/core (fetched by CI) |
| `main` | development branch of the current series (today: 26.7) |
| `release/26.7` | what was last released for 26.7; only fast-forwarded by the release workflow |
| `sync/26.7.11`, `sync/26.7.10p1` | branches opened by the upstream watcher (section 5) |
| tags `v2026.12.011530` | one per published release (calendar version, section 2.3), created by the release workflow |

### 1.4 Upstream sync model

* **Unit of sync:** what upstream *publishes*, not every commit on `stable/26.7` (already 13 commits past
  `26.7.10` locally, most of them not released yet). Two kinds of upstream publication exist [4][10]:
  * **releases**: a tag on `stable/<series>` (`26.7.10`), built into the `opnsense` package `26.7.10`;
  * **hotfixes**: no tag; a recipe in `opnsense/tools` (`config/26.7/recipe/26.7.10.conf`) lists the
    cherry-picked commits (`COREMOD=`) and a suffix (`CORESUF= p1`), and the published package is
    `opnsense-26.7.10p1` (the version currently in the upstream repository).
  The watcher reads the `opnsense` package version from the upstream catalogue (`packagesite`), the tags of
  `opnsense/core`, and the recipe file of that version in `opnsense/tools`. A new tag is **merged**; a new
  hotfix is reproduced by **cherry-picking the recipe's commits** (exactly what upstream does). When the next
  tag is merged later, the cherry-picked changes are already identical on both sides and merge cleanly.
* **Merge, not rebase.** Our branch has public history (tags, releases, other people's clones); rebasing
  it onto each upstream release would rewrite every release. `git merge <upstream commit>` keeps both
  histories, conflicts are resolved once and recorded in the merge commit, and `git log upstream..main`
  stays an exact list of our changes. Use `git rerere` in CI (cache `.git/rr-cache` between runs) so a
  conflict resolved once is reused.
* **Keep the conflict surface small:**
  * new code goes in new files (already the rule: 1,058 new vs 36 changed files);
  * product variables are passed on the `make` command line or set in `boundgate/package/product.mk`,
    never by editing `Mk/version.mk` (`CORE_NAME`, `CORE_PRODUCT` etc. are `?=` there; extra dependencies go
    through the existing `CORE_ADDITIONS` hook, section 2.1);
  * changes to stock files are hooks (one call into our code) rather than inline logic where possible;
  * each changed stock file is listed in `boundgate/STOCK_CHANGES.md` with the reason, so a conflict can be
    resolved by someone who did not write the change.
* **Conflicts:** the watcher job attempts the merge in a `sync/<version>` branch. On a conflict it pushes
  nothing to `main`, opens (or updates) an issue labelled `upstream-conflict` with the upstream version,
  the conflicting paths, `git diff --name-only --diff-filter=U` and the upstream commits that touched them,
  and stops. A human resolves on the `sync/` branch and opens the pull request; CI then continues as for a
  clean merge.
* **Series changes** (26.7 to 27.1, every January and July; `27.1.b` is already tagged upstream) are not
  automatic: a new FreeBSD base, PHP or Python flavour can change package names (`py313-*`) and the ABI. A
  new series starts as a manual project: branch `main-27.1` from the upstream tag, merge our `main`, rebuild
  the extra packages for the new flavour, full test run, then publish a new series directory
  (section 2.2). The watcher only follows `stable/<series>` of series we have released.

### 1.5 Documentation site

Tool choice:

| | MkDocs + Material (or its successor) | Sphinx + MyST on Read the Docs |
|---|---|---|
| Source format | Markdown, like `boundgate/docs-internal/*.md` today | Markdown via MyST; reStructuredText features available |
| Hosting | built in Actions, deployed to Pages (`docs.boundgate.org`) | Read the Docs builds and hosts; custom domain supported |
| Versions per series | `mike` keeps one directory per version on the `gh-pages` branch with a version switcher | built in (one version per branch or tag) |
| Search, navigation, dark mode | built in | theme dependent |
| Ads / third parties | none | Community plan shows ads unless opted out or paid |
| Same toolchain as the rest | yes (Actions + Pages, like `pkg`) | another service and account |

**Recommendation: MkDocs with the Material theme on Pages, versioned per platform with `mike`** (`2026.12`
for platform 26.7, later one for 27.1, alias `latest`; see 2.3), `versions.json` drives the theme's version selector) [16][17]. The existing
Markdown is reused almost as is, all three sites use one hosting model, and there are no ads.

Caveat: Material for MkDocs is in maintenance mode (feature development ended; critical and security fixes
until 5 May 2027); its successor Zensical reads `mkdocs.yml` natively but may break plugins, and `mike`
does not mention Zensical support yet [16][17]. For a static documentation site a frozen theme is
acceptable; pin the versions, keep the content plain Markdown with few plugins, and re-evaluate Zensical
(and its versioning) before the 27.7 series. Fallbacks: Read the Docs (free for open source with ads,
custom domain with automatic TLS, built-in versioning, hosts MkDocs and Sphinx) [18], or Sphinx + MyST
(Markdown with Sphinx directives; mature, heavier) [18].

Versioning: docs are versioned per **platform series** (upstream 26.7, 27.1), labelled with the calendar
version of the first Boundgate release on that platform (`2026.12`, ...; section 2.3), not per build;
build-level changes go into the release notes. The release workflow (section 5) updates the docs of the
platform it releases, so
the published docs always match the published packages.

What becomes user documentation: `boundgate/docs-internal` mixes design notes with lab details (addresses,
account names, the lab's Windows host, references to another vendor's products). **None of it is
published as is.** User docs are written fresh, per feature, from the design docs:

| Existing file | Becomes |
|---|---|
| `nat-modes.md`, `sdwan-design.md`, `traffic-shaping.md`, `wireguard-design.md`, `openvpn-design.md`, `ipsec-design.md`, `captive-portal-design.md`, `geoip-filter-design.md`, `scan-protection-design.md`, `application-control.md`, `security-profiles-integration.md`, `events-log-design.md`, `administrators.md`, `users-auth.md`, `logged-on-user-detection.md` | a user guide page each (concepts, settings, examples with documentation addresses from RFC 5737 / RFC 3849), written from the design doc; the design doc stays internal |
| `ospolicy-ui.md` | developer guide (UI framework) in the source repository, not on the docs site |
| `lab-ad.md`, `lab-linux-auth.md`, `lab-multi-directory.md` | internal only; a cleaned "Test with a directory server" how-to later |
| `users-auth-research.md`, `upstream-request-winrm.md`, this document | internal (source repository `boundgate/docs-internal/` or `boundgate/` in core) |

A CI check on the docs repository rejects pages containing private addresses of the lab, the lab's host
names, other vendors' product names and `OPNsense` outside an allow-list of attribution sentences.

### 1.6 How a release ties the repositories together

```
boundgate/core   tag v2026.12.011530  ──build──▶  packages (Actions artifacts)
                                   │
                                   ├──▶ boundgate/pkg     GitHub Release "2026.12.011530" with the .pkg files,
                                   │                      Pages redeployed: pkg.boundgate.org/<ABI>/26.7/latest
                                   ├──▶ boundgate/docs    series 26.7 rebuilt (mike), release notes page added
                                   └──▶ boundgate/core    GitHub Release v2026.12.011530: notes + test report
```

The release workflow in `boundgate/core` drives all three with a fine-grained token (or a GitHub App)
limited to `contents: write` on `pkg` and `docs`; `pkg` and `docs` each have their own Pages deploy
workflow triggered by `repository_dispatch`.

---

## 2. Packages and the package repository

### 2.1 Package set

| Package | Content | Built from |
|---|---|---|
| `boundgate` | the core: upstream core + all our code (today's `os-policy/src` plus the 36 stock changes) | `boundgate/core`, `make package` with product variables |
| `boundgate-repo` | `/usr/local/etc/pkg/repos/Boundgate.conf` writer, `/usr/local/etc/pkg/fingerprints/Boundgate/{trusted,revoked}/`, firmware hooks | `boundgate/bootstrap` |
| `py313-xmltodict`, `py313-pyspnego`, `py313-requests_ntlm`, `py313-pywinrm`, `py313-pykerberos`, `py313-maxminddb`, `openvpn-auth-oauth2` | extra dependencies (until upstream ships them) | `boundgate/ports/*` (today's `boundgate/ports/*`) |

**One product package instead of core + `os-policy`.** Once the core is forked, a separate `os-policy`
package no longer helps: it cannot run on stock OPNsense (it needs the stock changes), and `make package`
in the core puts every file of `src/` into the core package, so the plugin's files would be owned twice.
Folding it in means:

* the plugin's dependencies (`squid c-icap c-icap-modules clamav dnscrypt-proxy2 ttyd os-acme-client os-lldpd
  os-haproxy os-net-snmp`, the WinRM chain, `py313-maxminddb`, `openvpn-auth-oauth2`) are added through
  `CORE_ADDITIONS` (an existing hook in `Mk/version.mk` that is appended to `CORE_DEPENDS`), plus
  `boundgate-repo`;
* the plugin's `+POST_INSTALL.post` (migrations, filter reload, configd restart, first-install takeover)
  and `+PRE_DEINSTALL.pre` become one hook line each in the core's `+POST_INSTALL` / `+PRE_DEINSTALL`,
  calling scripts in `src/opnsense/scripts/policy/`;
* `sync.sh` and its manifest are retired; its two content checks (no editor droppings, no vendor names)
  move to CI over the whole tree;
* new files must be listed in the core's `plist` (`make plist-fix`; `make lint-plist` fails otherwise).

The upstream plugins the product depends on (`os-haproxy` etc.) keep coming from the upstream repository.

### 2.2 Overlay repository and priority

The firewall keeps using the upstream repository for everything else (FreeBSD base and kernel sets,
PHP, Python, Suricata, plugins). Our repository contains **only our packages** and is added next to it:

```
/usr/local/etc/pkg/repos/OPNsense.conf     upstream, written by the firmware code, priority 11 (unchanged)
/usr/local/etc/pkg/repos/Boundgate.conf    ours, written by boundgate-repo:

Boundgate: {
  url: "https://pkg.boundgate.org/${ABI}/26.7/latest",
  signature_type: "fingerprints",
  fingerprints: "/usr/local/etc/pkg/fingerprints/Boundgate",
  priority: 20,
  enabled: yes
}
```

Path layout on `pkg.boundgate.org`, mirroring upstream's (`<site>/${ABI}/<series>/latest`, see
`src/etc/pkg/repos/OPNsense.conf.shadow.in`):

```
/FreeBSD:15:amd64/26.7/latest/       meta.conf, packagesite.pkg, data.pkg, All/*.pkg (pkg repo output)
/FreeBSD:15:amd64/27.1/latest/       next series, later
/keys/                               public keys and fingerprints, for reference
/index.html                          short explanation and link to the docs
```

`${ABI}` is expanded by pkg (`FreeBSD:15:amd64`), so the path contains colons, like upstream's. Colons are
valid in URL paths and in Pages artifacts, but this must be verified once on Pages in phase 0; the fallback
is a fixed path such as `/freebsd15-amd64/26.7/latest` written by `boundgate-repo` (no `${ABI}`).

Priority and repository pinning in pkg [1]:

* "Higher values are preferred"; with `CONSERVATIVE_UPGRADE` (default on) the candidate of the
  higher-priority repository wins **even if a lower-priority repository has a newer version**. Upstream's
  repository has priority 11, so ours needs more (20).
* An installed package is upgraded from the repository it was installed from (its `repository`
  annotation), never from another one. Moving a package between repositories needs
  `pkg install -r <repo> <name>` / `pkg upgrade -r <repo> <name>` once.

Consequences: since our core has its own name (`boundgate`), priority only matters for the extra packages
that could one day also appear upstream (`py313-pywinrm` etc.); ours win while we publish them. Once we
drop one from our repository, firewalls keep the installed copy (pinned to our repository) until a
release runs `pkg install -r OPNsense <name>` for it, so dropping a package is an explicit release step.
The lab's hand-installed extra packages (`pkg add`, no repository annotation) need the same one-time
`pkg install -r Boundgate` when the lab switches to the published packages.

### 2.3 Versions

**Decision: calendar versions `YEAR.MONTH.BUILD`**, where `BUILD` is the UTC day, hour and minute at which
the release workflow creates the version (`DDHHMM`), always zero-padded to exactly 6 digits:

| Release | Package version | Git tag | Release name |
|---|---|---|---|
| 1 Dec 2026, 15:30 UTC | `boundgate-2026.12.011530` | `v2026.12.011530` | Boundgate 2026.12.011530 |
| 1 Dec 2026, 18:05 UTC | `boundgate-2026.12.011805` | `v2026.12.011805` | Boundgate 2026.12.011805 |
| 15 Dec 2026, 09:00 UTC | `boundgate-2026.12.150900` | `v2026.12.150900` | Boundgate 2026.12.150900 |
| 1 Jan 2027, 00:10 UTC | `boundgate-2027.01.010010` | `v2027.01.010010` | Boundgate 2027.01.010010 |

* The time is the UTC time at which the release workflow computes the version (step 1 of 5.2), not the
  publication time. One release run at a time (concurrency group), so two releases never get the same
  minute; if a tag for that minute exists anyway the workflow waits for the next minute and computes the
  version again (at most 3 tries, then the run fails with a clear message), never a suffix.
  CI builds of pushes use the same form (their build time) and are never published.
* The upstream base is **not** part of the version. It is shown separately: "Boundgate 2026.12.011530, based
  on OPNsense 26.7.10p1" (firmware page, About, release notes; factual attribution, see 7).
* `_N` (pkg port revision) stays free for packaging-only rebuilds of the same source, the way ports use it
  (for example the extra packages: `py313-pykerberos-1.2.4_1` after a krb5 change). A core rebuild that
  changes what firewalls get (new code, new upstream base, moved snapshot pin of 2.8) is always a new
  `BUILD`, never `_N`.
* The hyphen is only used in human text, never in a package version: pkg splits name and version at the
  last `-`, so `2026.12.01-1` is not a valid version.

Ordering (pkg's comparison function, libpkg `pkg_version_cmp()`) [2]; the package build checks it with
`pkg version -t` in the FreeBSD build VM on every run (`boundgate/ci/build-packages.sh`):

* every dot component is compared as a base-10 number (`strtol(..., 10)`), so leading zeros are ignored
  (`011530` is 11530, `08`/`09` are not octal);
* the sequence `2026.12.010000 < 2026.12.010959 < 2026.12.011000 < 2026.12.011530 < 2026.12.012359 <
  2026.12.020000 < 2026.12.092359 < 2026.12.100000 < 2026.12.312359 < 2027.01.010000 < 2027.01.010000_1 <
  2027.02.280001 < 2028.02.290000` sorts strictly increasing (minute, hour, day, month and year rollover);
* consequence of the numeric comparison: the width must be fixed. `2026.12.11530` compares **equal** to
  `2026.12.011530` (both read as 11530), so a padded and an unpadded spelling of one build are the same
  version to pkg; the workflow builds the string with `date -u +%Y.%m.%d%H%M` and CI rejects any other form;
* every calendar version sorts above every upstream-style version (`2026.12.011530 > 26.7.11`, `> 27.1`), so
  any pre-release builds made in the old `26.7.10_N` style would be upgraded cleanly by the first
  calendar build.

Why the name difference makes cross-name comparison irrelevant: pkg only compares versions of packages
with the **same name**. `boundgate-2026.12.011530` replaces `opnsense-26.7.10p1` when the images are built (section 2.6):
the two packages own the same files; the image build removes the upstream core before installing ours. Neither
version is compared with the other. Upstream plugins do not depend on the core package by name or by
series (their manifests list only their own `PLUGIN_DEPENDS`; ABI-independent plugins carry
`FreeBSD:*:*`) [23], so they install and upgrade unchanged next to `boundgate`.

Where the version is parsed (the fork must adapt these, because they assume upstream's `26.7.10p1` form):

| Place | Upstream assumption | Fork change |
|---|---|---|
| `Makefile` (`CORE_SERIES` from `CORE_VERSION`) | series = first two components (`26.7`) | set `CORE_SERIES=26.7` explicitly (it is `?=`); `CORE_VERSION=2026.12.011530`, `CORE_REVISION` empty |
| `Mk/defaults.mk` `CORE_ABI` (`opnsense-version -a`) | `26.7`, used in repository paths, firmware series checks, `CORE_NEXT` (major upgrade target 27.1) | unchanged: the ABI/series stays the **upstream series**, an internal value |
| `version/core` (`opnsense-version`) | `product_version` = package version | `product_version` = calendar version; add `product_upstream_version` (`26.7.10p1`) and keep `product_series` / `product_abi` = `26.7`; `opnsense-version` gets an option to print the upstream version |
| `scripts/firmware/latest.php` | strips `\.0` and `p`/`_` suffixes, compares against upstream's changelog `index.json` by series | the `\.0` rule would cut `2026.12.011530` to `2026.12`: compare our own changelog feed (published on `pkg.boundgate.org`) with pkg's ordering instead |
| `views/OPNsense/Core/firmware.volt` | `product_version.replace(/[p_-].*/, '').replace(/\.0/, '')` to find the changelog entry | same bug (`2026.121001`): use the version as is with our changelog; show "based on OPNsense …" from `product_upstream_version` |
| `Api/FirmwareController.php` (development detection `^\d+\.\d+\.[a-z]`, series messages) | upstream development versions | keep (never matches ours); messages that name the series use the upstream series as "platform 26.7" |
| `scripts/firmware/{install,sync.subr}.sh`, `health.sh` | `pkg version -t` between installed and repository core | work unchanged (same name, pkg ordering) |
| HA sync (`xmlrpc/legacy.inc`, `ha_xmlrpc_exec.php`) | compares `opnsense-version -v core` of both nodes as strings | works unchanged (both nodes run Boundgate) |
| `views/OPNsense/IPsec/tunnels.volt` | takes the second component of the version as a month | with calendar versions it really is the month; check the intent when adapting |
| `data/firmware/upgrade.html.in`, `motd`, boot logo | print `CORE_SERIES` / version with the product name | "Boundgate 2026.12.011530 (platform 26.7)" |

Major upgrades (26.7 to 27.1) keep upstream's mechanism internally (`CORE_NEXT`, `opnsense-update -u`,
series directories in repository URLs); the user sees "platform upgrade to 27.1 available" next to the
calendar version. Base/kernel set versions (`opnsense-version -v base`) stay upstream numbers.

Documentation versions follow the **platform series**, labelled with the first Boundgate release on that
platform: version `2026.12` (platform 26.7, alias `latest`), later `2027.02` for platform 27.1 (whatever the
first 27.1-based release is). A table "Boundgate release / based on / platform" in the release notes
section maps every build to its upstream base.

### 2.4 ABI and series alignment

* Our repository is per ABI and series, exactly like upstream: a 26.7 firewall (FreeBSD 15, `FreeBSD:15:amd64`)
  reads `/FreeBSD:15:amd64/26.7/latest`. amd64 only at first (the lab and the extra packages are amd64);
  aarch64 later if there is demand (needs an arm64 build VM).
* Python packages are built for the flavour of the series (`py313` in 26.7). `py313-pykerberos` and
  `openvpn-auth-oauth2` carry the host ABI; the pure-Python ones are noarch (`FreeBSD:15:*`).
* `py313-pykerberos` links against `krb5` from the upstream repository; if upstream bumps krb5's library
  version, ours must be rebuilt. The build job builds against the current upstream package set every time,
  and the test job installs into a fully updated firewall, so a mismatch fails the run.
* The core manifest records dependency versions from the build host (`pkg query` in `make manifest`), so the
  build VM must be updated to the upstream package set of the release being built.

### 2.5 Signing

* `pkg repo <repo-path> signing_command: <cmd>` hands the hex sha256 of the catalogue to `<cmd>` on stdin;
  the command prints `SIGNATURE`, the signature, `CERT`, the public key, `END` (for RSA:
  `openssl dgst -sign key.pem -sha256 -binary`). This is the mode that goes with clients using
  `signature_type: "fingerprints"`, as upstream does (built-in key signing, `pkg repo <dir> rsa:<key>`, goes
  with `pubkey`) [3]. The catalogue then carries `packagesite.yaml.sig` and `.pub`; clients accept it if
  the sha256 of the public key PEM (`sha256 -q repo.pub`) is in `trusted/` and not in `revoked/` [1][3].
  Upstream ships that layout in `src/etc/pkg/fingerprints/OPNsense/{trusted,revoked}/pkg.opnsense.org.<date>`
  (content `function: "sha256"` / `fingerprint: "<hex>"`); ours is
  `fingerprints/Boundgate/trusted/pkg.boundgate.org.<yyyymmdd>`.
* Key: RSA 4096, created offline by a maintainer, private key kept in a password manager and as the GitHub
  secret `PKG_SIGNING_KEY` of the **`release` environment** only: environment secrets reach only jobs that
  reference the environment, and only after a required reviewer approved [14].
* The signing command runs on the Linux runner (`openssl`), the key lives in a `tmpfs` file (`/dev/shm`) for
  the duration of the step. If `pkg repo` runs inside the FreeBSD VM, the VM calls the signing command on the
  runner over ssh (the pattern of the pkg-repo(8) example, `signing_command: ssh signing-server sign.sh`
  [3]), so the key never enters the VM. Phase 0 checks whether pkg can be built on the Ubuntu runner
  directly (pkg is portable), which would remove the VM from the publish job.
* Yearly rotation like upstream: a new key's fingerprint is shipped in `boundgate-repo` one release before it
  is used; the old one moves to `revoked/` after the switch. A compromised key: publish a `boundgate-repo`
  that revokes it, signed with the new key the firewalls already trust (which is why the next key is always
  pre-shipped).
* Packages themselves are not signed individually; the signed catalogue holds their sha256. The bootstrap
  package (below) is the only one installed without the catalogue, so its sha256 is published on the website,
  the docs and the GitHub release.

### 2.6 Installing Boundgate: own installer and disk images

Boundgate is installed from its own images; there is no switch from an installed OPNsense. Every release
(release.yml) publishes, next to the package archive:

| File | For |
|---|---|
| `Boundgate-<version>-dvd-amd64.iso.bz2` | installer and live system, ISO (UEFI and BIOS boot), VGA console |
| `Boundgate-<version>-vga-amd64.img.bz2` | installer and live system for a USB stick, VGA console |
| `Boundgate-<version>-serial-amd64.img.bz2` | installer and live system for a USB stick, serial console 115200 |
| `Boundgate-<version>-nano-amd64.img.bz2` | preinstalled 3 GB system, grows to the medium on first boot, serial + VGA |
| `Boundgate-<version>-vm-amd64.qcow2` | preinstalled 20 GB VM disk (GPT, UEFI and BIOS, 1 GB swap) |
| `Boundgate-<version>-packages-amd64.tar` | the release's packages and their SHA256SUMS (boundgate/pkg unpacks it) |
| `SHA256SUMS`, `SHA256SUMS.sig` | checksums of all files; SSH signature (namespace `file`) by the release key |

**How they are made** (`boundgate/ci/image/`): FreeBSD base, kernel and ports are not built. The official
upstream images of the series (`OPNsense-26.7-{serial,vga,nano}-amd64.img.bz2`) are downloaded and checked
(`upstream.sh`: the release key `OPNsense-26.7.pub` must match a pinned sha256, the checksum file its
signature, every image its checksum) and remastered in a FreeBSD 15.1 VM (`build-images.sh` starts it from the
official cloud image on any Linux host with KVM; `remaster.sh` runs in it). For each image type the upstream
root file system is copied and, in a chroot:

1. every upstream package is brought to the newest version of the series from the signed upstream
   repository, and the base and kernel sets with `opnsense-update -bk` (signed sets), so a fresh install is
   as current as an updated firewall;
2. the upstream core package is removed without its scripts and the release's packages (`boundgate`,
   `boundgate-repo`, the extra packages) are installed from a local repository named `Boundgate`; pkg records
   that name, so later updates come from pkg.boundgate.org through the configuration `boundgate-repo`
   installs (upstream + Boundgate `latest`, both signed catalogues); `ttyd` only if the upstream repository
   has it;
3. the factory configuration is the `boundgate` package's `config.xml` (host name `boundgate`, policy-based
   NAT), with the console settings upstream's image build adds per type (opnsense/tools
   `config/26.7/extras.conf`); `/boot/loader.conf` is generated again (`loader_brand` / `loader_logo`
   `boundgate` from `rc.loader.d/20-brand`);
4. installer title: the upstream `opnsense-installer` scripts (`/usr/libexec/bsdinstall/opnsense*`) and the
   partition editor binaries of the upstream base set (`partedit`, `scriptedpart`) title every dialog
   "OPNsense Installer"; the image build replaces exactly that string with "Boundgate Setup" (in the binaries
   NUL-padded to the same length). That is the only change to the installer; product name and version on
   its screens come from `opnsense-version`;
5. volume labels `Boundgate_Install` (USB), `BOUNDGATE_INSTALL` (ISO), `Boundgate_Nano`; new entropy files;
   a new `/etc/installed_filesystem.mtree` (the installer verifies the copied system against it).

The images are then assembled the way upstream's image build does it (`makefs`, `mkimg`, EFI FAT image with
`loader.efi`); the ISO is built from the vga tree (upstream's dvd and vga trees differ only in fstab and file
list). `.img` and `.iso` files are bzip2-compressed, the VM disk is a compressed qcow2 (all below GitHub's
2 GiB asset limit).

**Tests** (`test-images.sh`, artifact `image-test-<scenario>` with console transcripts, installer screens and
VGA screenshots): nano (boot with the factory configuration, the CI test configuration, the integration
checks and the image checks); serial (the installer run unattended over the serial console onto a virtio
disk, then the same checks on the installed system); dvd (BIOS boot, loader menu screenshot, switched to the
serial console at the loader prompt, unattended install, the installed system's VGA console and the factory
web login on 192.0.2.1; UEFI boot of the ISO); vga (USB boot to the live login); vm (UEFI boot, factory web
login). Image checks: `opnsense-version` = `Boundgate <version>`, core package from repository `Boundgate`,
repositories = upstream + Boundgate `latest` and `pkg update` verifies both, loader brand, base and kernel
of the newest upstream release, no "OPNsense" on the console or the installer screens except the licence
credit (VGA text by OCR).

**Verifying a download** (release notes and the website's download page):

```sh
ssh-keygen -Y verify -f allowed_signers -I boundgate-release -n file -s SHA256SUMS.sig < SHA256SUMS
sha256sum -c --ignore-missing SHA256SUMS
```

`allowed_signers` is `boundgate/ci/release/allowed_signers` (principal `boundgate-release`, the release
signing key registered on the Boundgate account); `assets.sh` signs with `RELEASE_SIGNING_KEY`.

**Images for an existing release:** release.yml with the input `images_for: vYYYY.MM.DDHHMM` builds and
tests the images from that release's packages and replaces its files with this layout (notes rewritten,
change list kept).

### 2.7 Firmware page integration

The fork's firmware code assumes the core package is `opnsense*` from repository `OPNsense`:
`scripts/firmware/check.sh` (`product_repo="OPNsense"`, `product_target=opnsense${product_suffix}`) and
`update.sh` (`opnsense-update ... -pt "opnsense${SUFFIX}"`). Changes in the fork:

* derive the core package name from the installed product (`opnsense-version -n`, i.e. `CORE_NAME`) instead
  of the literal `opnsense`, and the repository from a product setting (`Boundgate`);
* add `models/OPNsense/Core/repositories/boundgate.xml` and remove upstream's subscription mirrors and the
  `business` / `devel` families from the selectable options (they would offer an OPNsense core);
* the **mirror** setting keeps selecting the upstream mirror for base, kernel and upstream packages; our
  repository URL is fixed and written by `boundgate-repo`'s firmware hook
  (`scripts/firmware/repos/Boundgate.php`: the firmware configuration runs every executable script in that
  directory, see its README), so a mirror change never drops our repository;
* the changelog feed (`changelog.sh`, fetched from `opnsense-update -X`/sets) must point to our release notes,
  otherwise the GUI shows upstream's changelog for our version numbers; this needs a `changelog.txz` set
  published on `pkg.boundgate.org` (phase 2).

* the type switch in `update.sh` (`opnsense-update -pt "opnsense${SUFFIX}"`) is not offered for the product
  core, since `opnsense-update -t` only installs from the `OPNsense` repository [4].

`opnsense-update` itself (a separate upstream package from `opnsense/update`) is not forked. It reads the
core name from `opnsense-version -n` (not hardcoded), only manages `OPNsense.conf`, `OPNsense-aux.conf` and
`FreeBSD.conf`, backs up and restores every `*.conf` in the repos directory, and its `-p` runs
`pkg update && pkg upgrade` across **all** enabled repositories, so our repository takes part in normal
updates without a hook [4]. The base and kernel set version it installs with `-bk` is compiled into the
`opnsense-update` package itself (its port version, e.g. 26.7.10) [4]: base and kernel follow whichever
`opnsense-update` package the upstream repository delivers.

### 2.8 An upstream release before ours is published

Between upstream publishing `26.7.11` and us publishing a Boundgate build based on it (hours if the merge is clean, days on a
conflict), a firewall running `boundgate-26.7.10_x`:

* gets **no** upstream core: it does not have the `opnsense` package, and `boundgate` exists only in our
  repository;
* **does** get upstream's other packages, and with the new `opnsense-update` package also the new base and
  kernel sets (2.7), if the administrator runs an update. Within a series this is usually harmless, but an
  upstream core change can depend on a new package version (or the reverse), and the combination was not
  tested by anyone.

Upstream keeps a frozen snapshot of the package set of every release of the series:
`https://pkg.opnsense.org/FreeBSD:15:amd64/26.7/MINT/<version>/latest` (`26.7` and `26.7.1` to `26.7.10`
today, each a complete pkg repository, plus `aux`) [4]. `opnsense-update -sn 26.7/MINT/26.7.10/latest`
rewrites the upstream repository path to it (a value with a slash replaces the whole path after `${ABI}`),
and the firmware model already accepts flavour values with a slash [4]. That allows **pinning**.

Recommendation (to be confirmed by the phase 0 test on a VM):

1. **Pinned mode (default):** each Boundgate release records the upstream snapshot it was built and tested
   against (`26.7/MINT/26.7.10/latest`), and `boundgate`'s install script sets the firewall's upstream
   flavour to it. A firewall then only ever combines our core with the exact upstream package set the CI
   tested, including base and kernel (the pinned `opnsense-update` package decides those). The next
   Boundgate release moves the pin. Upstream hotfix packages that land in `latest` between releases
   reach pinned firewalls with our next release.
2. **Follow mode (opt-in, firmware setting "Follow upstream package updates"):** the upstream repository
   stays on `latest`; for administrators who prefer upstream's package fixes immediately. The firmware page
   then shows a **hold notice** when upstream's `opnsense` version in the catalogue is ahead of the upstream base of
   our installed `boundgate` (`product_upstream_version`, 2.3) ("a Boundgate release for upstream 26.7.11 is in preparation"), and the
   default update action asks for confirmation.
3. Speed: the automated pipeline aims at "published within 24 hours of upstream" for clean merges, so the
   pin rarely lags.
4. Security: if an upstream release or hotfix is marked security-relevant in its notes, the release report
   flags it and the approval should not wait; if our pipeline is blocked (conflict), a Boundgate release can
   move only the pin (same core, new snapshot) after the test run.

Risk: the MINT layout is visible on the mirrors but not documented as an interface; if upstream changes it,
the release workflow notices (the snapshot URL is checked before publishing) and falls back to follow mode.

---

## 3. Building on GitHub-hosted runners

### 3.1 Runner and VM

* Standard `ubuntu-24.04` runners for public repositories: 4 vCPU, 16 GB RAM, 14 GB SSD, free and unlimited
  minutes, 6 h per job, 20 concurrent jobs on the Free plan [5]. Docker is preinstalled, QEMU is not
  (`apt-get install qemu-system-x86`, about 1 minute) [5].
* `/dev/kvm` is usable on the standard Linux runners since April 2024 after a udev rule
  (`KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"`, then `udevadm trigger`) [7]. GitHub
  documents it for Android emulators only, so it is "works in practice", not a formal guarantee: every VM
  job starts with a KVM check and fails clearly when it is missing. The arm64 runners are not known to offer
  KVM (aarch64 builds would be emulated and slow).
* FreeBSD runs as a QEMU/KVM guest. Ready actions: `vmactions/freebsd-vm` (FreeBSD 15.1/15.0 and older, QEMU
  on Ubuntu, files synced into the VM by rsync/scp/nfs/sshfs, `prepare`/`run` steps, `mem` default 6 GB,
  `cache-after-prepare`) and `cross-platform-actions/action` (FreeBSD 15.x on x86-64/arm64, SSH + rsync)
  [8][9]. There is also **`vmactions/opnsense-vm`** (v1.0.1): it boots an image built from the official 26.7
  nano image, with the single NIC reassigned to WAN/DHCP and SSH enabled, and a `nat` input for port
  forwards; it supports only the current series because upstream keeps only that one on its mirrors [8].

**Build host choice: an OPNsense VM, not a plain FreeBSD VM.** The core's `make package` reads the PHP and
Python flavours and the dependency versions from the build host's installed packages (`pkg query` in
`make manifest`, `pkg install` of `CORE_DEPENDS` in `make package`), and `pykerberos` must link against the
exact upstream `krb5`. An OPNsense VM of the target series, updated from the upstream mirror, is by
construction the right host; this is also what `os-policy/build.sh` and `build/*/build.sh --remote` already do
against the lab firewall. A FreeBSD VM from `vmactions/freebsd-vm` would need the upstream OPNsense
repository configured, its packages forced over FreeBSD's, and `opnsense-version` faked, which is the same
work with more ways to diverge.

`opnsense/tools` is the official build system: `make base kernel ports plugins core` (each separately
repeatable, `make core-<name>` for one), `make prefetch-<base|kernel|packages>` to download prebuilt sets
instead of building them, image targets (`make nano`, `make vm-<format>`), and hotfix recipes
(`config/<series>/recipe/<version>.conf`). It wants a FreeBSD 15.1 host with at least 50 GB disk and
16 GB RAM [10], more than the 14 GB of a runner, and a full ports build is out of reach of a 6 h job. Its
core step ends in the core repository's own `make package` with `COREENV` (`CORE_PHP`, `CORE_ABI`,
`CORE_PYTHON`) set from the package set. So the minimal path is the core's own `make package` on an OPNsense
VM, with the same variables, and the tools recipes as the reference for what upstream released.

### 3.2 The shared QEMU harness (`boundgate/ci/vm`)

**Build jobs** can start with `vmactions/opnsense-vm` as is: one NIC, SSH, file sync, a `prepare` step,
which is all a build needs, and it removes the image handling from our code. Pin it by commit SHA (it is a
third-party action that runs with the job's token) and check in phase 0 that its image follows the
upstream 26.7 updates (step 5 below runs anyway).

**Test jobs** need what the action does not offer: several NICs (LAN, WAN, DMZ) attached to container
networks, a prepared `config.xml`, a previous Boundgate release installed before the candidate, and
control over reboots. They use our own harness, following the same pattern (nano image, QEMU, KVM):

1. Download the official image of the series: `OPNsense-26.7-nano-amd64.img.bz2`, "a preinstalled serial image
   ... with secondary VGA console", 3 GB, which "automatically adapt[s] to the installed media size after
   first boot" [10][11]. Verify it against the signed `OPNsense-26.7-checksums-amd64.sha256` with
   `OPNsense-26.7.pub` from the same directory. Cache the decompressed image in `actions/cache` keyed by
   series (3 GB of the 10 GB per-repository cache; entries unused for 7 days are evicted) [6].
2. Resize the image (`qemu-img resize` to 20 GB); the nano image grows its file system on first boot.
3. Boot with `qemu-system-x86_64 -enable-kvm -m 6G -smp 4`, `virtio` NICs: `vtnet0` LAN on a Linux bridge or
   QEMU socket network shared with the client containers, `vtnet1` WAN on QEMU user networking (internet
   access for the upstream mirror, port forward of host 10443 to the GUI and 10022 to ssh).
4. Supply the test configuration with upstream's **configuration importer**: early in boot
   `opnsense-importer -b` offers "Press any key to start the configuration importer" for about 7 seconds when
   no `/conf/config.xml` exists, asks for a device and copies `conf/config.xml` from it; it probes UFS,
   ZFS, MS-DOS and finally ISO 9660 file systems [11]. The harness builds a small ISO
   (`genisoimage`) with `conf/config.xml` (interfaces, an ssh key for root, an API key, the test users),
   attaches it as a second drive and answers the prompt over the serial console (`-serial mon:stdio`,
   driven by `pexpect`). The config file is generated from a template per test group
   (`boundgate/ci/config/*.xml.j2`), so its secrets are throw-away values. The ISO route is inferred from the
   importer's probe order and must be proven in phase 1; the fallback is the console menu's shell
   (option 8) writing `/conf/config.xml` fetched from the runner (10.0.2.2) and rebooting.
5. Point the upstream repository at the snapshot the candidate is built against
   (`opnsense-update -sn 26.7/MINT/<upstream version>/latest`, section 2.8), then `opnsense-update -bkp` and
   reboot if base or kernel changed. Build and test therefore use the same, frozen upstream package set,
   and a rerun a week later gives the same result.
6. Export ssh access (`ci/vm/ssh`) and the API key from the config for the later steps; these mirror
   `vm/ssh.sh` and `vm/api.sh`, so the lab scripts run unchanged with a CI `target.env`/`api.env`.

Snapshot after step 5 (`qemu-img` overlay) when several jobs in one workflow need the same base.

### 3.3 Build job

```
job build (ubuntu-24.04, timeout 120 min)
  checkout boundgate/core (full history: version.sh needs the upstream tags)
  ci/vm/boot (section 3.2, steps 1-5)
  copy the source tree into the VM (tar over ssh, like os-policy/build.sh)
  in the VM:
    make -C boundgate/ports all OUT=/tmp/out          # extra packages, sha256-pinned inputs
    make -C boundgate/bootstrap package OUT=/tmp/out  # boundgate-repo
    pkg add /tmp/out/*.pkg                            # make package installs CORE_DEPENDS and records
                                                      # their versions, so they must be installed first
    make package CORE_NAME=boundgate CORE_PRODUCT=Boundgate \
         CORE_VERSION=2026.12.011530 CORE_SERIES=26.7 \   # 2.3; CORE_ABI/PHP/PYTHON from the VM
         CORE_ADDITIONS="<former os-policy deps> boundgate-repo" CORE_WWW=https://boundgate.org/ ...
  fetch work/pkg/*.pkg + /tmp/out/*.pkg -> artifact "packages" (retention 30 days; 1-90 allowed for public repos)
  write packages.json: names, versions, sha256, upstream base version and hash
```

Estimated time (estimates, to be measured in phase 1): image download and decompress 2-4 min (cached: under 1 min), boot and update 5-10 min,
dependency install 5 min, extra packages 2 min, core package 2-3 min. **About 20-25 minutes**, well inside
the 6 h limit. Under emulation without KVM it would be several times slower, which is why KVM availability
is a hard requirement checked at the start of the job.

Static checks that need no VM run in parallel on plain Ubuntu (fast feedback, under 5 minutes): `php -l`
for changed PHP (PHP 8.x from apt or the `shivammathur/setup-php` action, matched to the series' PHP),
`python -m py_compile`, `node --check` for JS, `shellcheck` on our shell scripts, `xmllint` for XML, the
core's `make lint-*` targets that do not need the target host, and the content checks (no vendor names,
no `.DS_Store`, no lab addresses, plist complete).

---

## 4. Testing on runners

### 4.1 Test topology on one runner

```
            ubuntu-24.04 runner (Docker + QEMU/KVM)
 ┌──────────────────────────────────────────────────────────────────────┐
 │  QEMU: Boundgate VM                                                   │
 │    vtnet1 WAN  ── QEMU user net (internet, host fwd 10443/10022)      │
 │    vtnet0 LAN  ── br-lan ── lan-client (Linux container)              │
 │    vtnet2 "WAN2/DMZ" ── br-dmz ── strongswan, openvpn-peer,           │
 │                                   wireguard-peer, samba-ad, radius,   │
 │                                   web-target (HTTP/HTTPS/EICAR)       │
 └──────────────────────────────────────────────────────────────────────┘
```

Containers (Docker 28 is preinstalled on the runner [5]; the VPN containers need `--cap-add NET_ADMIN` or
`--privileged`, which works on the standard runners because the job has passwordless sudo and its own VM,
but is not stated in GitHub's documentation [15]; started with `docker run`, not as service containers,
so their networks can be attached to the VM's bridges); all images pinned by digest:

| Container | Purpose |
|---|---|
| `lan-client` (Debian) | traffic through policies: curl, dig, nc, iperf3, Playwright for the captive portal |
| `strongswan` | IPsec site-to-site and remote-access peer (IKEv2, PSK and certificates) |
| `openvpn-peer` | OpenVPN server/client counterpart, remote access with user/password |
| `wireguard-peer` | WireGuard peer (kernel module of the runner, or `wireguard-go`) |
| `samba-ad` | Samba AD DC: LDAP/LDAPS bind, groups, Kerberos realm for user/group policies |
| `radius` | FreeRADIUS: RADIUS authentication for VPN and the GUI |
| `web-target` | nginx with HTTP/HTTPS, EICAR file, test hostnames (served through the VM's DNS) |
| `oidc` (later) | Keycloak or Dex as OIDC provider for the OpenVPN single sign-on (openvpn-auth-oauth2) |

### 4.2 Test stages

| # | Stage | What | Where | Time |
|---|---|---|---|---|
| 0 | Static | lint, content checks (3.3) | Ubuntu, no VM | 5 min |
| 1 | Unit | `src/opnsense/mvc/tests` (upstream phpunit), `boundgate/tests/*_test.php/.py/.js` (today's `boundgate/tests`) | in the VM (they need `load_phalcon.php`) | 5 min |
| 2 | Install from a stock firewall | stock VM of the series, `boundgate-repo` + `boundgate` from the build artifact served as a local repository; takeover report has no failures; GUI and ssh reachable on LAN and WAN afterwards | VM | 10 min |
| 3 | Upgrade from the previous Boundgate release | VM with the previous published release and a rich `config.xml` (every module configured), upgrade to the candidate; all migrations run (`run_migrations.php` exit 0), `config.xml` diff matches expectations, no `configd` errors in the log | VM | 10 min |
| 4 | API | every API endpoint of our modules: search/get/add/set/del round trips, validation errors, apply; read-only administrator gets 403 on writes | `api.sh`-style curl from the runner | 10 min |
| 5 | Policy compile + traffic | apply a policy set; `pfctl -sr` / anchors as expected; traffic from `lan-client`: allowed/denied flows, central SNAT source address seen by `web-target`, DNS filter, web filter / EICAR block, IPS trigger, logging rows appear in Forward Traffic | VM + containers | 20 min |
| 6 | VPN | IPsec, OpenVPN and WireGuard tunnels up against the peer containers, traffic through them, user authentication against `samba-ad` (LDAP) and `radius` | VM + containers | 20 min |
| 7 | Captive portal | `lan-client` opens a page, gets redirected, logs in (local user and LDAP), gets access, is disconnected by timeout / API | Playwright in `lan-client` | 10 min |
| 8 | GUI sweep | Playwright (Chromium) logs in, loads every menu entry (menu tree read from the API), records console errors, failed requests, HTTP status; screenshots of every page in light and dark theme; fails on any console error or 4xx/5xx not on an allow-list | runner | 15 min |
| 9 | Failure checks | management stays reachable after `filter reload`, after a bad policy apply (rollback), and after reboot; WAN failover by downing one WAN interface in the VM (real failure, as in the lab rule) | VM | 15 min |
| 10 | Uninstall | switch back to `opnsense`, stock rules restored, GUI reachable | VM | 10 min |

Total about 2.5 hours of job time; split over parallel jobs (each with its own VM: install/upgrade,
traffic/VPN/portal, GUI sweep) the wall-clock time is about **60-75 minutes** per candidate, far below the
6 h job limit [5]. Public repositories have no Actions minute charge on standard runners [5].

Reuse of the lab tooling:

* `vm/api.sh` and `vm/ssh.sh` read `target.env`/`api.env`; CI writes the same files for the QEMU VM, so test
  scripts written against the lab run in CI unchanged (and vice versa).
* `vm/winshot/shot.py` (Playwright, step language `click=`, `fill=`, `waitfor=`, report.json with console
  errors and failed requests) is moved to `boundgate/ci/shot/` and made platform-neutral (credentials and
  base URL from environment variables instead of `C:\lab\gui.json`); `vm/shot.sh` keeps calling it on the
  Windows client for the lab, CI calls it directly on the runner.
* `vm/lint.sh` becomes the static stage; `deploy.sh`/`uninstall.sh` stay lab-only (CI installs packages).
* `boundgate/tests/windows-checks.ps1` stays a manual check (below).

### 4.3 Manual checks (listed in every release report)

These cannot run on GitHub-hosted Linux runners (no Windows guest, no vendor VPN clients, no Wi-Fi):

* logged-on user detection over WinRM against a Windows domain controller (NTLM and Kerberos, HTTPS and
  HTTP), workstation check, member servers;
* `windows-checks.ps1` from a Windows client (TCP/DNS over IPv4/IPv6, blocks, EICAR over HTTP/HTTPS, IPS,
  SNI) - the Linux client covers the same checks automatically, the Windows run proves the client side;
* Windows built-in IKEv2 VPN client and vendor VPN clients against the IPsec/OpenVPN remote-access setups;
* OIDC single sign-on with a real identity provider (until the `oidc` container test exists);
* wireless access points / anything needing hardware; real WAN failover with two physical uplinks.

The release report has a checklist section with these items, unchecked; the approver ticks them (or notes
"not run") in the approval comment. They are run in the existing hypervisor lab.

---

## 5. Release flow

### 5.1 Workflows

| Workflow | Trigger | Does |
|---|---|---|
| `ci.yml` | push, pull request | static + build + full test (pull requests from forks: static and build only, no secrets) |
| `upstream-watch.yml` | `schedule` every 3 hours, `workflow_dispatch` | read upstream catalogue + tags; if a new upstream version of a released series exists and no `sync/` branch for it: merge into `sync/<version>`, open a pull request (clean) or an `upstream-conflict` issue (conflict) |
| `release.yml` | the sync pull request is merged (push to `main` with an upstream bump), push of a `v*` tag, `workflow_dispatch` (our own fix releases) | build, full test, report, **approval**, publish |

Scheduled workflows in public repositories "are automatically disabled when no repository activity has
occurred in 60 days" [22];
the watcher commits nothing on quiet days, so a monthly "keepalive" (or the regular release traffic) is
needed, and the report job warns when the schedule was disabled.

### 5.2 Release pipeline

```
upstream-watch ──▶ sync PR ──(CI green: auto-merge)──▶ release.yml
  1 version      compute 2026.12.150900 (UTC date and time; record base 26.7.11), changelog of upstream + ours
  2 build        packages artifact (3.3)
  3 test         stages 0-10 (4.2) in parallel jobs; artefacts: logs, screenshots, report.json
  4 report       release report (markdown): versions, upstream changes, our changes, test results,
                 screenshot gallery link, manual check list, known issues; attached to the run and posted
                 as a draft GitHub release in boundgate/core
  5 approve      job "publish" uses environment `release` (required reviewer: the maintainer) [14]
  6 publish      sign the catalogue (key from the environment), upload packages as release assets in
                 boundgate/pkg, rebuild the Pages site, deploy; tag v2026.12.150900; publish the GitHub release;
                 docs rebuild for the series
  7 verify       fresh install from the release's images (images.yml), updates from the public pkg.boundgate.org, smoke test
  8 notify       board item / issue comment (optional)
```

Switching to automatic publishing later: remove the required reviewer from the `release` environment (or
set a wait timer as a delay window instead) [14]. Keep the approval for series upgrades and for releases
where a test was marked flaky and retried.

### 5.3 Publishing to Pages

A Pages deployment replaces the whole site, so the packages need a permanent store outside Pages:

* every published release uploads its packages as **GitHub Release assets** in `boundgate/pkg` (each file
  under 2 GiB, up to 1,000 assets per release, "no limit on the total size of a release, nor bandwidth
  usage") [14];
* the Pages workflow of `boundgate/pkg` assembles the site from the assets of the current release of each
  series, runs `pkg repo` with the signing command (2.5), adds `bootstrap/`, `keys/`, `index.html`, and
  deploys with `actions/upload-pages-artifact` + `actions/deploy-pages` [12]. The Pages artifact must not
  contain symbolic links, so the `Latest/` symlink directory of a pkg repository is left out (clients do not
  need it), and a deployment must finish within 10 minutes [12];
* the site holds only the current packages of each series (about 30 MB per series today), far below the
  1 GB site limit; bandwidth is the limit to watch (100 GB per month soft limit [12]: about 4,000 full core
  downloads a month at about 25 MB each). Pages is "not intended ... as a free web hosting service to run
  your online business"; a project's package repository is not mentioned either way, and GitHub points to
  Releases when a site outgrows its limits [12][19]. Moving to object storage is then a DNS change
  (section 1.2).

### 5.4 Board and issue reporting (optional)

With a `MONDAY_TOKEN` secret (environment `release`, so forks and pull requests never see it), the report
job creates an item on board 5108796356 per release candidate ("Release 2026.12.150900"), sets its status
(testing / waiting for approval / published / failed) and posts the release report summary as an update
via the monday GraphQL API. Without the secret the step is skipped. Conflicts and test failures always open
GitHub issues, which are the primary record.

### 5.5 Rollback

* **Before publishing**: nothing to roll back; the candidate is discarded, the issue stays open.
* **After publishing**, a regression found: *roll forward*. Revert in the source, release the next build (`2026.12.15002`). pkg
  only upgrades to higher versions, so republishing the old package would not reach firewalls that already
  updated.
* **Stop the damage quickly**: redeploy the Pages site from the previous release's assets (one
  `workflow_dispatch` input: release tag). New installs and not-yet-updated firewalls stop receiving the
  bad version within minutes; already updated ones wait for the roll-forward.
* **On a firewall**: upstream's configuration backups (System > Configuration > History) restore the
  configuration; `pkg install -f -r Boundgate boundgate` after a roll-forward. A boot environment before
  updates (ZFS installs) is the strongest local rollback and should be documented.

---

## 6. Rebrand work list

### 6.1 Build-time product variables (no source change)

`Mk/version.mk` exposes the product identity as `?=` variables that end up in
`/usr/local/opnsense/version/core` (`product_name`, `product_id`, `product_website`, `product_copyright_*`),
which the GUI uses for the title, footer and firmware page:

| Variable | Upstream | Boundgate |
|---|---|---|
| `CORE_NAME` | `opnsense` | `boundgate` |
| `CORE_PRODUCT` | `OPNsense` | `Boundgate` |
| `CORE_WWW` | `https://opnsense.org/` | `https://boundgate.org/` |
| `CORE_MAINTAINER` | project address | the GitHub no-reply address of the Boundgate account (the project has no e-mail addresses) |
| `CORE_ORIGIN` | `opnsense/${CORE_NAME}` | `boundgate/boundgate` |
| `CORE_NICKNAME`, `CORE_MESSAGE` | release nickname, message | our own or empty |
| `CORE_COPYRIGHT_HOLDER` / `_WWW` / `_YEARS` | Deciso B.V. | footer: Boundgate contributors; the licence page keeps Deciso's and every other notice |
| `CORE_PACKAGESITE` | `https://pkg.opnsense.org` | **unchanged** (it is the upstream repository URL used for `OPNsense.conf`) |

### 6.2 Source changes in the fork

* GUI: `views/layouts/default.volt` title fallback (`"OPNsense"`), login page (`src/www/authgui.inc`,
  `head.inc`, `fbegin.inc`, `foot.inc`), logos `themes/*/build/images/{default-logo,icon-logo}.svg` and
  favicons: new logo in `slate` (default theme) and a neutral version for the stock themes, or remove the
  stock themes from the theme list.
* Captive portal default template: `scripts/captiveportal/htdocs_default/images/OPNsense-logo*.svg`.
* Console and boot: boot loader logo (`src/root/boot/lua/logo-hourglass.lua.in`), console menu banner and
  `motd`, `opnsense-shell` banner text.
* Firmware page: product, repository and package names (section 2.7), changelog source, links to upstream
  forum/docs replaced by ours (`scripts/firmware/config.sh` already holds the forum host name upstream).
* Help links: the GUI links to `docs.opnsense.org` in many places; point them to `docs.boundgate.org` where we
  have a page, otherwise keep upstream's link with the text "OPNsense documentation" (attribution, factual).
* User-visible strings: an audit script lists `gettext`/`lang._` strings and templates containing
  "OPNsense" (only a handful today); each becomes "Boundgate", the neutral "the firewall", or stays when it
  names the upstream project factually.
* Vendor names: 23 new files in `core/src` still mention another vendor's products (mostly comments, 55
  occurrences); all are reworded before the repository goes public, and CI enforces it for the whole tree
  (today `sync.sh` only checks the plugin's files).
* Packages: `boundgate`, `boundgate-repo`; the `os-policy` name disappears (section 2.1). Repository name
  `Boundgate`, fingerprints `Boundgate/…/pkg.boundgate.org.<date>`, signing key comment `pkg.boundgate.org`.
* Documentation, README, CONTRIBUTING, SECURITY of the repositories: new texts; SECURITY names our contact
  and says which issues belong upstream.
* Translations: our new strings are English; upstream's `.po` files keep working for upstream strings.

### 6.3 What stays (technical identifiers, compatibility)

The configuration root element `<opnsense>`, PHP namespaces `OPNsense\…`, paths `/usr/local/opnsense/…`,
`/conf/config.xml`, command names (`opnsense-version`, `opnsense-update`, `opnsense-shell`, ...), API paths
and the upstream theme internals stay unchanged: renaming them would break configuration import/export
with upstream, every merge, and third-party plugins. They are not presented as the product name. Every
upstream copyright and licence notice stays in the source files, in `LICENSE` and on the GUI licence page
(BSD-2-Clause requires the notice in source and in the documentation of binary distributions).

### 6.4 The stock file changes

They need no special packaging any more: in the fork they are ordinary commits on `main` and are in the
`boundgate` package. The work is to commit them with meaningful messages (one commit per feature area, see
1.1), record each in `boundgate/STOCK_CHANGES.md`, and, where a change is useful to everybody (for example
the fixes in `NetworkField.php` or `arpcache.py`), offer it upstream as a pull request, which shrinks the
merge surface over time.

---

## 7. Risks and limits

| Risk | Impact | Mitigation |
|---|---|---|
| Upstream merge conflicts | release delayed, manual work | small conflict surface (hooks, new files, `STOCK_CHANGES.md`), `rerere`, conflict issue with context, upstreaming of generic fixes |
| Upstream behaviour changes without conflict (renamed functions, changed models our code uses) | broken features after a clean merge | the full test suite is the guard; tests for every hook into stock code |
| Trademark policy | name/logo use | the name and logo may promote "OPNsense based products", derivatives of the name or logo need prior permission (project@opnsense.org), and nobody may suggest they represent the OPNsense project [20]. Product, logo, domains and package names are our own; "based on OPNsense" appears only as factual attribution; no OPNsense logo anywhere; technical identifiers (6.3) are not branding. Optional: inform the project before launch |
| Upstream release before ours (2.8) | firewalls mixing new upstream packages with our older core | fast pipeline, firmware hold notice, security flag in the report |
| Series upgrade (27.1, January 2027) | flavour/ABI changes, longer manual work twice a year | dedicated series project, start with upstream's beta (`27.1.b`) on a branch, CI against the beta |
| GitHub Pages limits (1 GB site, 100 GB/month soft bandwidth, not meant as a general file host) [12] | throttling or a request to move | only current packages on Pages, release assets as archive, hostname independent of hoster (move = DNS change) |
| Actions limits (6 h per job, 10 GB cache, 14 GB disk, 60-day schedule disable) [5][6] | failed or skipped runs | parallel jobs per test group, image cache per series, disk cleanup step, keepalive |
| Nested virtualisation performance and flakiness | slow or flaky tests | KVM check at job start, retries only for infrastructure steps (boot, download), never for assertions; timings recorded per stage |
| Upstream image or mirror unavailable | build/test cannot start | try a second mirror, cache the image, the run reports "infrastructure" not "test failure" |
| Signing key leak | malicious packages trusted by every firewall | key only in the `release` environment, required approval, pre-shipped next key, revocation via `boundgate-repo` |
| Supply chain of extra packages | compromised dependency | sha256 pins (already), Dependabot-style review of pin bumps, build from source where possible |
| Things only testable manually (4.3) | regressions in Windows/vendor features | checklist in every report, lab run before approval when those areas changed |
| One maintainer as approver | releases stall during absence | timeout notice on pending approvals; later: second reviewer or automatic publishing for clean upstream-only bumps |

---

## 8. Phased plan (board items)

Each line is meant as one item on the board, with the acceptance criterion after the colon.

**Phase 0: groundwork (no public release)**

1. Commit the work: `custom-ui` changes as reviewed commits per area on a branch from `26.7.10`: `git status` clean, `vm/deploy.sh` still works from the commits.
2. Remove vendor names from the 23 files and add the tree-wide content check: check passes on the whole tree.
3. Fold `os-policy` into the core: deps via `CORE_ADDITIONS`, install/deinstall hooks, `plist` updated,
   `sync.sh` retired: `make package` on the lab box produces `boundgate-2026.12.<DD>001.pkg` that installs and
   takes over like `os-policy` did.
4. Product variables and firmware scripts (sections 2.7, 6.1): firmware page shows Boundgate, checks our
   repository, the business/devel types are gone.
5. Verify the open technical points on a lab VM and a test Pages site: colon paths (`FreeBSD:15:amd64`) on
   Pages; priority and repository pinning with both repositories; the switch sequence of 2.6 and back;
   pinning the upstream repository to `26.7/MINT/<version>/latest` with `opnsense-update -sn` incl. base and
   kernel; `pkg repo` with `signing_command` (and whether pkg builds on Ubuntu): short written result per point.
6. Create the GitHub repositories (`core`, `pkg`, `docs`, `boundgate.github.io`), DNS records, domain
   verification, redirects for .io/.net/.dev: all hosts answer over HTTPS.
7. Create the signing key and the `release` environment with the required reviewer: secret stored, first
   fingerprint committed in `boundgate/bootstrap`.

**Phase 1: CI**

8. QEMU harness (`boundgate/ci/vm`): boots the 26.7 nano image on `ubuntu-24.04` with KVM, imports the test
   config (importer ISO or console fallback), ssh and API work: harness job green, boot under 10 minutes.
   Build jobs may use `vmactions/opnsense-vm` (pinned by SHA) until the harness exists.
9. Build job: all packages built in the VM and uploaded as an artifact: reproducible versions and sha256 list.
10. Static checks job: PHP/Python/JS/shell/XML lint and content checks on every pull request.
11. Test stages 1-4 (unit, install, upgrade, API).
12. Client containers and test stages 5-7 (traffic, VPN, captive portal).
13. GUI sweep (stage 8) with the platform-neutral `shot.py`, screenshots as artifact.
14. Failure and uninstall stages (9-10).

**Phase 2: package repository and release**

15. `boundgate-repo` package (repository configuration and fingerprints), part of every image (section 2.6).
16. `boundgate/pkg` Pages workflow from release assets, signed catalogue: `pkg update` on a firewall
    accepts `pkg.boundgate.org`.
17. `release.yml` with report, approval gate, publish, post-publish verification.
18. `upstream-watch.yml`: sync pull request or conflict issue for a simulated upstream bump.
19. Changelog/feed integration on the firmware page.
20. Optional: monday reporting step.

**Phase 3: public launch**

21. Rebrand of GUI, logos, console, captive portal template, help links (section 6.2): GUI sweep screenshots
    show no OPNsense branding except attribution.
22. Documentation site with the first user guides (Firewall Policy, Central SNAT, VPN, Users and
    authentication, Installation/switching), docs version `2026.12` (platform 26.7): docs.boundgate.org live, content check green.
23. Website (boundgate.org) with the download page (images, checksums, verification), kept current by its own workflow.
24. First public release (`2026.MM.DDHHMM`) through the full pipeline, manual checks done in the lab.

**Phase 4: operations**

25. Series 27.1: CI against upstream beta, rebuild extra packages, new series directory, new docs version for platform 27.1.
26. Decide on automatic publishing after a number of clean releases.
27. Upstream pull requests for generic stock fixes; track remaining stock changes.
28. Own installer and disk images (section 2.6): built and tested with every release.

---

## Sources

All fetched on 2026-12-01. Facts marked "phase 0 check" in the text are inferences from these sources that
have not been tried on a firewall or runner yet.

1. pkg.conf(5): `PRIORITY`, `CONSERVATIVE_UPGRADE`, repository pinning, `SIGNATURE_TYPE`, fingerprints layout.
   https://github.com/freebsd/pkg/blob/main/docs/pkg.conf.5 and, for pkg 2.8.4 as shipped in 26.7,
   https://github.com/freebsd/pkg/blob/2.8.4/docs/pkg.conf.5
2. pkg version comparison, `libpkg/pkg_version.c` (identical in 2.8.4); results checked by compiling
   `pkg_version_cmp()` and running it on the version strings of section 2.3.
   https://github.com/freebsd/pkg/blob/main/libpkg/pkg_version.c
3. pkg-repo(8): signer types, `signing_command:` protocol, generated files (`meta.conf`, `data.pkg`,
   `packagesite.pkg`). https://github.com/freebsd/pkg/blob/main/docs/pkg-repo.8
4. OPNsense update tooling: `opnsense-update` script and man page
   https://github.com/opnsense/update/blob/master/src/update/opnsense-update.sh.in ,
   https://github.com/opnsense/update/blob/master/src/update/opnsense-update.8 ; set version baked in at
   build time https://github.com/opnsense/ports/blob/master/opnsense/update/Makefile ; snapshots
   https://pkg.opnsense.org/FreeBSD:15:amd64/26.7/MINT/ ; current core `26.7.10p1` in
   https://pkg.opnsense.org/FreeBSD:15:amd64/26.7/latest/packagesite.pkg ; hotfix recipe
   https://github.com/opnsense/tools/blob/master/config/26.7/recipe/26.7.10.conf
5. GitHub-hosted runners (specs, free use on public repositories, labels), limits (6 h per job, 35 days per
   run, 20 concurrent jobs on Free), runner image contents (Docker 28, no QEMU):
   https://docs.github.com/en/actions/reference/runners/github-hosted-runners ,
   https://docs.github.com/en/actions/reference/limits ,
   https://github.com/actions/runner-images/blob/main/images/ubuntu/Ubuntu2404-Readme.md
6. Dependency caching (10 GB per repository, 7-day eviction) and artifact retention (1-90 days for public
   repositories): https://docs.github.com/en/actions/reference/workflows-and-actions/dependency-caching ,
   https://docs.github.com/en/organizations/managing-organization-settings/configuring-the-retention-period-for-github-actions-artifacts-and-logs-in-your-organization
7. Hardware acceleration (KVM) on GitHub-hosted Linux runners, udev rule:
   https://github.blog/changelog/2024-04-02-github-actions-hardware-accelerated-android-virtualization-now-available/
8. vmactions: https://github.com/vmactions/freebsd-vm , https://github.com/vmactions/opnsense-vm ,
   organisation list https://github.com/vmactions
9. cross-platform-actions: https://github.com/cross-platform-actions/action
10. opnsense/tools README (build host, targets, prefetch, images, recipes):
    https://github.com/opnsense/tools/blob/master/README.md ; release images and checksums:
    https://pkg.opnsense.org/releases/26.7/
11. Configuration importer: https://github.com/opnsense/core/blob/master/src/sbin/opnsense-importer ;
    installation manual (nano image, importer): https://docs.opnsense.org/manual/install.html
12. GitHub Pages: limits https://docs.github.com/en/pages/getting-started-with-github-pages/github-pages-limits ;
    sites per account/repository https://docs.github.com/en/pages/getting-started-with-github-pages/about-github-pages ;
    custom domains https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/managing-a-custom-domain-for-your-github-pages-site
    and https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/about-custom-domains-and-github-pages ;
    Pages artifact rules https://github.com/actions/upload-pages-artifact
13. Domain verification: https://docs.github.com/en/pages/configuring-a-custom-domain-for-your-github-pages-site/verifying-your-custom-domain-for-github-pages
14. Environments (required reviewers on public repositories, environment secrets, wait timer, branch
    restrictions): https://docs.github.com/en/actions/reference/workflows-and-actions/deployments-and-environments ;
    Releases (2 GiB per file, 1,000 assets, no total size or bandwidth limit):
    https://docs.github.com/en/repositories/releasing-projects-on-github/about-releases
15. Workflow syntax, containers and service containers (`options`, unsupported `--network`):
    https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax . Privileged containers
    and `NET_ADMIN` on standard runners: not documented by GitHub; works because of passwordless sudo
    (stated in [5]).
16. Material for MkDocs maintenance mode and Zensical:
    https://squidfunk.github.io/mkdocs-material/blog/2025/11/05/zensical/
17. mike (versioned MkDocs on `gh-pages`): https://github.com/jimporter/mike
18. Read the Docs pricing https://about.readthedocs.com/pricing/ , custom domains
    https://docs.readthedocs.com/platform/stable/guides/custom-domains.html , MkDocs on RTD
    https://docs.readthedocs.com/platform/stable/intro/mkdocs.html ; MyST https://myst-parser.readthedocs.io/en/latest/
19. GitHub Terms for Additional Products and Features (Pages, Actions acceptable use):
    https://docs.github.com/en/site-policy/github-terms/github-terms-for-additional-products-and-features
20. OPNsense legal guidelines (trademark): https://opnsense.org/legal-guidelines/
21. `.io` and the Chagos Islands transfer: https://en.wikipedia.org/wiki/.io
22. Disabling scheduled workflows after 60 days without activity:
    https://docs.github.com/en/actions/how-tos/manage-workflow-runs/disable-and-enable-workflows
23. opnsense/plugins `Mk/plugins.mk` (manifest: origin, ABI only with `PLUGIN_NO_ABI`, deps from `PLUGIN_DEPENDS`):
    https://github.com/opnsense/plugins/blob/master/Mk/plugins.mk
