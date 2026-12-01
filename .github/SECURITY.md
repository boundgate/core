# Security policy

## Supported versions

Boundgate is released as calendar versions (for example `2026.12.011530`) on top of an upstream
platform series (for example 26.7).

| Version | Security updates |
|---|---|
| Latest release of the current platform series | yes |
| Releases of the previous platform series | for three months after the first release of the next series |
| Older releases | no |

Install the latest release before reporting a problem; the fix may already be available.

## Reporting a vulnerability

Report vulnerabilities **only** through GitHub private vulnerability reporting:
[open a private security advisory](https://github.com/boundgate/core/security/advisories/new).
Do not open a public issue, pull request or discussion for a vulnerability.

Please include:

* the affected version (Help > About) and platform;
* the affected component, page or service;
* steps to reproduce, or a proof of concept;
* the impact as you understand it.

## What happens next

* We acknowledge the report within 3 working days.
* We assess it and tell you our conclusion within 10 working days.
* We agree a disclosure date with you; fixes are normally released within 30 days of confirmation,
  sooner for actively exploited issues.
* With your permission we credit you in the advisory and the release notes.

## Upstream components

Boundgate is based on OPNsense and FreeBSD and bundles third-party software. Report vulnerabilities in
any of them here as well. When the cause is in upstream code, we coordinate the disclosure with the
upstream project and do not publish details before the upstream fix or the agreed date.
