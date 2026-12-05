Boundgate
=========

**Boundgate is a free, open-source NGFW (next-generation firewall) built on FreeBSD.**

It is organised around ordered firewall policies between interfaces, with security profiles, SD-WAN and
VPN attached to those policies, and it is managed entirely from its web interface.

- Website: <https://boundgate.org>
- Download: <https://boundgate.org/download/>
- Documentation: <https://docs.boundgate.org>
- Package repository: <https://pkg.boundgate.org>

Features
--------

- **Firewall policies** with incoming and outgoing interfaces, zones, address and service objects,
  schedules, users and groups, and an Implicit Deny; per-policy NAT or Central SNAT; Local-In policies for
  traffic to the firewall itself.
- **Security profiles:** web filter, DNS filter, application control, intrusion prevention, antivirus,
  file filter, Geo Blocking, scan protection, threat feeds and SSL/SSH inspection.
- **SD-WAN** with performance SLAs, rules and load balancing; static and policy routes; traffic shaping;
  server load balancing.
- **VPN:** IPsec (site-to-site and remote access, IKEv1/IKEv2), WireGuard and OpenVPN, with monitors and a
  VPN map.
- **Users and authentication:** local users, LDAP/Active Directory and RADIUS, firewall user identity and a
  captive portal.
- **WiFi controller** for OpenWrt-based access points.
- **IPv4 and IPv6** throughout; dashboards, logs and reports.

Getting started
---------------

Download an installer image from <https://boundgate.org/download/>, verify it against `SHA256SUMS`, write it
to a USB stick or boot it in a virtual machine and install. The default login is `root` / `boundgate`; the
setup wizard on the first login sets a new password and the basic network settings. See the
[documentation](https://docs.boundgate.org) for every feature.

Existing firewalls update from **System > Firmware**. Releases are signed and published automatically on
<https://github.com/boundgate/core/releases> and in the package repository.

Building
--------

This repository is the core of Boundgate: the web interface, the configuration and the system scripts. The
Boundgate additions (packaging, extra packages, build and test pipeline, release tooling) live in
[`boundgate/`](boundgate/README.md). Installer images can be built on a Linux host with KVM with
[`boundgate/ci/image/make-iso.sh`](boundgate/ci/image/make-iso.sh).

Reporting problems
------------------

- Bugs and feature requests: <https://github.com/boundgate/core/issues> (the firewall's **Help > Report a
  problem** prepares a report for you).
- Security issues: please use private vulnerability reporting, see the [security policy](SECURITY.md).

Licence
-------

Boundgate is open source under the BSD 2-Clause licence, see [LICENSE](LICENSE). It is based on OPNsense®
and FreeBSD, whose copyright notices are kept in the source and the product.

OPNsense® is a registered trademark of Deciso B.V. Boundgate is an independent project and is not affiliated
with or endorsed by Deciso B.V.
