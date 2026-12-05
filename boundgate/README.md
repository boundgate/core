# boundgate/

Everything in this repository that is not part of the upstream source tree: packaging, extra packages,
build and test pipeline, release tooling. Upstream merges never touch this directory.

| Path | Content |
|---|---|
| `package/` | product identity of the core package (`product.mk`), package build (`build.sh`, `exclude.list`), template rendering |
| `bootstrap/` | the `boundgate-repo` package: configuration and signing key fingerprints of the package repository |
| `ports/` | packages the upstream package set does not provide yet (WinRM client chain, MaxMind DB reader, OpenVPN OIDC plugin); pinned sources, sha256 checked |
| `tools/` | generators run by hand (world map data, wireless regulatory data); `tools/artwork/`: the product artwork (mark, wordmark, favicon) and where each copy is used |
| `ci/` | content, brand and secret checks, the package build (`build-packages.sh`), the QEMU test firewall (`vm/`), the integration checks (`tests/`), release scripts (`release/`) |
| `tests/` | unit tests: Python and JavaScript run on any machine, PHP on the firewall (`php <test>.php`) |
| `docs-internal/` | design notes of the modules (developer documentation, not the user guide) |
| `STOCK_CHANGES.md` | every upstream file the product changes, with the reason |
| `UPSTREAM` | the upstream release the tree is based on: version as the upstream repository ships it (release or hotfix, e.g. 26.7.10p1), commit and source (tag, or stable/<series> at a commit); written by the release pipeline |

## Versions

Packages are versioned `YYYY.MM.DDHHMM` (UTC date and time of the build: the last component is day, hour
and minute, always six digits), tagged `vYYYY.MM.DDHHMM`, for example `2026.12.011530` for 1 December 2026
15:30 UTC. CI builds use the same form and are never released. The platform series
(26.7) is the upstream series the release is based on.

## Release channels

Every build that passes the pipeline keeps its build number and is published as a **Feature** build: a GitHub
pre-release titled "Boundgate YYYY.MM.DDHHMM (Feature)" and the `feature` channel of the package repository.
One build at a time is promoted to the **Mature** release: the same files and the same version, no rebuild;
the GitHub release becomes a full release marked Latest, titled "Boundgate YYYY.MM.DDHHMMM (Mature)", with
notes that list every change since the previous Mature release, and the package repository's `mature` channel
points at it. The "M" is a display label only: package versions and tags stay `YYYY.MM.DDHHMM`, so the
upgrade path does not change. Firewalls update from the Mature channel and show a Mature release as
`YYYY.MM.DDHHMMM` (the package repository publishes the list of Mature releases as `mature.json`). The
download page of boundgate.org lists the Mature release only.

Promote a build (default: the newest build):

```sh
gh workflow run promote.yml -R boundgate/core -f version=YYYY.MM.DDHHMM
```

Upstream security and hotfix releases do not wait for a promotion: when a build holds upstream changes only
since the Mature release (no product change of our own, `ci/release/channel.sh upstream-only`) and all tests
passed, the release pipeline promotes it right away. A build with product changes of our own stays a
Feature build until it is promoted.

## Pipeline

All of it runs on GitHub-hosted runners without manual steps:

* `.github/workflows/ci.yml` (pushes to `ci-work`, manual dispatch, pull requests): static checks, package build in a FreeBSD VM,
  integration tests on the official upstream nano image under QEMU/KVM (fresh install from a stock
  configuration, and upgrade from the previous release).
* `.github/workflows/upstream-sync.yml` (every 4 hours): mirrors the upstream branches and release tags and
  starts the release pipeline when the upstream package repository ships a core version (release or hotfix)
  the product is not based on yet.
* `.github/workflows/release.yml` (daily and on new upstream releases): merges what upstream ships (a release
  tag, or stable/<series> for a hotfix) on a `sync/<version>` branch, runs the CI pipeline on the candidate and
  only then moves `boundgate`, tags and publishes the build as a Feature build (promoting it right away when it
  holds upstream changes only); boundgate/pkg picks it up. A merge conflict or a
  failed test opens an issue ("Merge conflict with upstream X", "Upstream X failed tests") and nothing is
  published.
* `.github/workflows/promote.yml` (on demand, and from the release pipeline): makes a build the Mature release.

## Local use

```sh
sh boundgate/ci/content-check.sh                 # vendor names
sh boundgate/ci/brand-check.sh                   # links to upstream project services
python3 boundgate/tests/appcontrol_rules_test.py
python3 boundgate/tests/issue_report_test.py
node boundgate/tests/run_js_tests.js
LC_ALL=C make plist-fix                          # after adding or removing files below src/
```

## Reproducing CI locally

The CI jobs only call scripts of this directory, so every step runs the same way on a Linux machine with
KVM (qemu-system-x86, qemu-utils, lbzip2, dosfstools, mtools, genisoimage, xz-utils):

```sh
# packages: FreeBSD 15.1 VM from the official cloud image, then boundgate/ci/build-packages.sh in it
sudo sh boundgate/ci/build-local.sh 2026.12.011530 26.7 /tmp/bgout
# integration test on the upstream 26.7 nano image (fresh install; "upgrade OUT PREVDIR" for an upgrade)
sudo sh boundgate/ci/vmtest.sh install /tmp/bgout
```

Changes are tested on `ci-work`, the only branch whose pushes start CI, and reach `boundgate` only when that
run is green. One CI run per batch: collect the changes of a batch (several areas, fixes for a failed run) into
one push to `ci-work`; a newer push or dispatch on `ci-work` cancels the running one. Other branches start no
CI; fast-forwarding `boundgate` to the tested commit starts no second run (the release pipeline builds and tests
its candidate itself, with the release version). Images: `gh workflow run ci.yml --ref ci-work -f images=true`.
