# boundgate/

Everything in this repository that is not part of the upstream source tree: packaging, extra packages,
build and test pipeline, release tooling. Upstream merges never touch this directory.

| Path | Content |
|---|---|
| `package/` | product identity of the core package (`product.mk`), package build (`build.sh`, `exclude.list`), template rendering |
| `bootstrap/` | the `boundgate-repo` package: configuration and signing key fingerprints of the package repository |
| `ports/` | packages the upstream package set does not provide yet (WinRM client chain, MaxMind DB reader, OpenVPN OIDC plugin); pinned sources, sha256 checked |
| `tools/` | generators run by hand (world map data, wireless regulatory data, placeholder artwork) |
| `ci/` | content, brand and secret checks, the package build (`build-packages.sh`), the QEMU test firewall (`vm/`), the integration checks (`tests/`), release scripts (`release/`) |
| `tests/` | unit tests: Python and JavaScript run on any machine, PHP on the firewall (`php <test>.php`) |
| `docs-internal/` | design notes of the modules (developer documentation, not the user guide) |
| `STOCK_CHANGES.md` | every upstream file the product changes, with the reason |

## Versions

Packages are versioned `YYYY.MM.DDHHMM` (UTC date and time of the build: the last component is day, hour
and minute, always six digits), tagged `vYYYY.MM.DDHHMM`, for example `2026.12.011530` for 1 December 2026
15:30 UTC. CI builds use the same form and are never released. The platform series
(26.7) is the upstream series the release is based on.

## Pipeline

All of it runs on GitHub-hosted runners without manual steps:

* `.github/workflows/ci.yml` (every push and pull request): static checks, package build in a FreeBSD VM,
  integration tests on the official upstream nano image under QEMU/KVM (fresh install from a stock
  configuration, and upgrade from the previous release).
* `.github/workflows/upstream-sync.yml` (every 4 hours): mirrors the upstream branches and release tags and
  starts the release pipeline when a new upstream release appears.
* `.github/workflows/release.yml` (daily and on new upstream releases): merges the upstream release, runs the
  CI pipeline on the candidate, tags and publishes the release and hands the packages to the package
  repository (boundgate/pkg). A merge conflict or a failed test opens an issue and nothing is published.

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

Changes are tested on a branch (CI runs on every push) and reach `boundgate` only when that run is green.
