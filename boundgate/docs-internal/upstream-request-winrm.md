# Upstream request draft: WinRM client packages in the OPNsense package set

Draft of a request to the OPNsense project (e.g. an issue in `opnsense/tools`, which holds the list of ports built for
the package repository). Once the packages ship upstream, our own builds (`boundgate/ports/winrm`) and the note in
`os-policy/Makefile` go away; the package names are the same, so `pkg upgrade` replaces them.

---

**Title:** Add security/py-pywinrm and its dependencies to the package set

**Request.** Please build these existing FreeBSD ports for the default Python flavour (py313 on 26.7):

| Port | Version in ports (2026-11) | Needed for |
|---|---|---|
| `security/py-pywinrm` | 0.5.0 | WinRM (WS-Management) client |
| `www/py-requests_ntlm` | 1.3.0 | NTLM authentication for requests (dependency of pywinrm) |
| `security/py-pyspnego` | 0.12.4 | NTLM / SPNEGO implementation (dependency of requests_ntlm) |
| `devel/py-xmltodict` | 1.0.4 | dependency of pywinrm |

All four are pure Python (no compiled code, `NO_ARCH`), MIT / ISC licensed and actively maintained upstream. Their
remaining dependencies (`py-requests`, `py-cryptography`) are already in the package set.

For Kerberos, pywinrm 0.5.0 uses the `kerberos` module (its extra `kerberos`: `pykerberos>=1.2.1,<2`), not
pyspnego. We need **pykerberos 1.2.4** (PyPI `pykerberos`, Apache 2.0, compiled against GSSAPI): it has the WinRM
message encryption functions (`authGSSWinRMEncryptMessage` / `authGSSWinRMDecryptMessage`) that pywinrm uses for
Kerberos over HTTP. FreeBSD's `security/py-kerberos` (Apple's `kerberos` 1.3.1, the dependency of the pywinrm port)
provides the same module without those functions, so with it Kerberos works over HTTPS only. Request: a port of
pykerberos (e.g. `security/py-pykerberos`, option GSSAPI_MIT to match the `krb5` package OPNsense installs), or
`security/py-kerberos` updated to a version with the WinRM functions. Both install `kerberos*.so`: they conflict.
`krb5` itself (kinit, libgssapi_krb5) is already in the package set.

**Why.** Agentless detection of logged-on Active Directory users on the firewall (user-based policies without a
sign-in): the firewall reads the logon events (4768, 4624, 4769) from the domain controllers' Security event log over WinRM with a least-privilege account (Event Log Readers,
Remote Management Users), so nothing has to be installed on the domain controllers. Without a packaged WinRM client
the only alternatives are an agent on every domain controller (log shipper pushing syslog) or bundling the libraries
inside a plugin, which duplicates code that FreeBSD already maintains and does not receive security updates through
`pkg`. Other use cases of the same packages: plugins that manage or monitor Windows hosts (e.g. reading event logs,
health checks over WS-Management).

**Size.** About 400 KB installed in total (pykerberos: about 60 KB).

**Testing done.** Built from the pinned upstream wheels for py313 on OPNsense 26.7.10 / FreeBSD 15.1 (package layout
of the ports), installed with `pkg add`; NTLM over HTTPS (with channel binding) against Windows Server 2025 works,
including the certificate check against a private CA. pykerberos 1.2.4 built from the pinned sdist against
krb5 1.22.3 (package `krb5`): Kerberos over HTTPS and over HTTP (message encryption, captured: only
`multipart/encrypted` bodies) against the same domain controller, ticket from the account's password (`kinit`), no
domain join or keytab.

---

Internal notes (not part of the request):
- Our build: `boundgate/ports/winrm/build.sh` (see its header and `packages.json`: wheel / sdist URLs + sha256 pinned
  to the versions of the FreeBSD ports; pykerberos 1.2.4 from its sdist, built on a host matching the target: FreeBSD
  15 amd64, python 3.13, krb5 1.22). Checked 2026-11-30: no py313-gssapi / py313-kerberos binary package exists in the
  OPNsense 26.7 repository or in FreeBSD:15:amd64 quarterly / latest (FreeBSD builds the py312 flavour only, linked
  against base GSSAPI), so building is the only route. Versions are bumped together with the ports.
- When upstream ships them: delete `boundgate/ports/winrm`, keep the `PLUGIN_DEPENDS` line, drop its "own repository"
  comment, and remove the packages from our repository after the next OPNsense release that carries them.
