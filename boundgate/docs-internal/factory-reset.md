# Factory reset (System > Configuration > Restore)

A separate **Factory reset** box at the bottom of the Restore tab of `/ui/policy_config/backup` (danger styling:
red border and heading, warning icon). Two modes, like the reference firewall's two CLI reset commands (reset
everything / reset but keep interfaces, routing and administrative access); the reference's GUI has no reset on
its Restore page (checked on 7.6.5), so the box and its wording are our own.

## Modes

| Mode (API `mode`) | What happens |
|---|---|
| Reset everything (`full`) | Upstream's factory reset underneath: `/conf/*`, `/var/log/*`, `/root/.history` removed as in `system.inc` `reset_factory_defaults()`, then `shutdown -or now` (no shutdown hooks, so nothing writes the configuration back) instead of upstream's power-off. The next boot loads `/usr/local/etc/config.xml` (config.xml.sample): factory LAN address, root / boundgate, `trigger_initial_wizard` set (setup wizard on the first sign-in). Also removed: the product's state outside the configuration (identity state, log database, device inventory, HA, Wi-Fi, WireGuard, OpenVPN, SD-WAN state, admin key usage, DNS statistics, confirmation snapshots and rollback timers in `/var/db/ospolicy`). Downloaded data (ISDB, GeoIP, IPS signatures, web filter categories) stays. |
| Reset but keep network access (`keep`) | `FactoryReset::keptConfig()` builds a new configuration from config.xml.sample plus the kept parts of the current one; it is loaded with `Config::restoreBackup()`, the revision history is flushed and the configuration saved as the only revision ("Factory reset, network access kept"); `config_restored.sh reboot` makes its Local-In the confirmed one, then `factory_reset.sh keep` removes the state of the former configuration, records the kept routing as confirmed and restarts normally (`rc.reboot`). |

Kept by `keep`:

- interfaces with addresses and their devices (`interfaces`, `vlans`, `laggs`, `bridges`, `gifs`, `gres`, `ppps`,
  `wireless`, `ifgroups`, `virtualip`, `OPNsense/Interfaces`), interface settings and Administrative Access
  (`PolicyNet/Interfaces`), port names, zones;
- static routes and gateways (`staticroutes`, `OPNsense/Gateways`, `PolicyRoute` routes over interfaces);
- host name, domain, DNS servers and their gateways, console settings, web GUI (without remote authentication
  servers: `authmode` removed, local database) and SSH settings, the GUI certificate with its CA chain;
- local and REST API administrators (`system/user` of root and of `PolicyAdmin` admins of type local / api, groups
  `admins` and `shelladmins` with their members), admin profiles, trusted hosts;
- Local-In policies (also the deny policies that restrict administrative access), lockout settings, service
  objects, and the address objects these and the kept routes use (nested members too, with their display names).

Removed although kept sections refer to them: VPN tunnel interfaces (`ipsecN`, `ovpncN` / `ovpnsN`, `wgN` and the
`enc0`, `openvpn`, `wireguard` groups) with their interface settings, zone memberships, gateways, routes, VIPs, GUI
listen entries and Local-In policies only on them; routes over SD-WAN zones; policy routes; address objects of reset
features (`pol_*`: threat feeds, Geo Blocking) and their entries in Local-In policies (a policy left without source,
destination or interface goes); Geo Blocking profile references of Local-In; remote and wildcard administrators
(their LDAP / RADIUS servers and user groups are reset). The factory DHCP range is kept only when it lies in the
kept LAN network (IPv6 constructor range always). No setup wizard.

## Confirmation and access

- One confirmation (BootstrapDialog, danger): names the mode and its consequence, says it cannot be undone without
  a backup, and requires the host name of the firewall to be typed (case-insensitive); the button stays disabled
  until it matches. The box has a **Download backup** button (unencrypted download, as the Backup tab's default).
- API `POST /api/policy_config/backup/factory_reset {mode, hostname}`: same host name check, refuses read-only
  users and everyone who is not super_admin (root, admin record with the super_admin profile, or `page-all`). The
  page ACL `page-policyconfig-backup` is already super_admin only (`PolicyAdmin\Areas::SUPER_ONLY`).
- Events: the audit line `factory reset (<mode>) started by <user> from <address>` is classified as a System event
  (category config, subtype factory_reset, warning, "Factory reset (<mode>)"). After `full` the local logs are
  erased with the rest, as upstream's reset does.

## Files

| File | |
|---|---|
| `src/opnsense/mvc/app/library/OPNsense/PolicyConfig/FactoryReset.php` | new: modes, `keptConfig()`, `keep()`, `full()` |
| `src/opnsense/mvc/app/controllers/OPNsense/PolicyConfig/Api/BackupController.php` | `factory_reset` action; `get` also returns `hostname`, `factory_lan` |
| `src/opnsense/mvc/app/views/OPNsense/PolicyConfig/backup.volt` | strings |
| `src/opnsense/www/js/policy_config/backup.js` | factory reset box and confirmation; `saveFile()` shared with the Backup tab |
| `src/opnsense/www/css/policy_config.css` | `.pcf-reset*` |
| `src/opnsense/service/conf/actions.d/actions_policy_config.conf` | new: `configctl policy_config factory_reset full\|keep` |
| `src/opnsense/scripts/policy_config/factory_reset.sh` | new (mode 755) |
| `src/opnsense/scripts/policylog/lib/events.py` | event pattern |
| `boundgate/tests/factory_reset_test.php` | unit test of `keptConfig()` (runs in the development tree or on a firewall) |
| `boundgate/tests/events_test.py` | event classification |
| `boundgate/ci/tests/factory_reset.py` | destructive VM check of both modes (not part of `vmtest.sh`: run it on its own VM or last) |

## Upstream coupling (next upstream import)

- `factory_reset.sh full` mirrors `system.inc` `reset_factory_defaults()` (removed paths, `opnsense-beep stop`,
  `shutdown -o`). When upstream changes that function, compare and follow.
- The default configuration path comes from `AppConfig application.configDefault` (`/usr/local/etc/config.xml`).
- Upstream's own reset (`configctl system reset_factory_defaults`, `/api/core/defaults/factory_defaults`) is not
  used by our pages; it powers off.

## Test evidence (2026-12-05)

- Unit: `boundgate/tests/factory_reset_test.php` 52/52 (development tree and on the test VM),
  `boundgate/tests/events_test.py` ok.
- Throw-away VM (release 2026.12.050516 nano image under `boundgate/ci/vm/vm.sh` with the working-tree files copied
  in, CI test configuration from `setup_config.py`; deleted afterwards), `boundgate/ci/tests/factory_reset.py`:
  - keep: 24/24 checks. Refusals (GET, unknown mode, wrong / empty host name) leave config.xml unchanged; reset
    with the host name in upper case; audit line logged; after the restart SSH (same root key) and the API (root
    API key) answer on the same LAN address; host name, LAN, gateways, a second local administrator (earlier run)
    kept; IPsec / WireGuard / OpenVPN interfaces gone; 11 policies -> 0; firewall users -> only the factory `guest`;
    no wizard flag; every revision newer than the reset, one of them "Factory reset, network access kept";
    identity state removed; no PHP errors; policy and Local-In anchors loaded; default route kept.
  - full: 22/22 checks (after the restart through the QEMU guest agent): local database accepts root / boundgate and
    refuses opnsense; LAN 192.0.2.1 configured and up, WAN by DHCP, no other interfaces; host name boundgate;
    wizard flag set; only root; no policies; firewall users only `guest`; every revision newer than the reset;
    identity state removed; new SSH host keys and GUI certificate (console screenshot).
- The reset was never run on the lab firewall. The lab got the UI files only (guarded deploy, lab lock); its
  screenshots show the box and the confirmation dialog (opened, cancelled).
- Evidence files (not published): `vm/factory-reset-evidence/` (run log, screenshots, reference Restore page).

## Notes for the release / CI

- `factory_reset.py` is not wired into `vmtest.sh`: it destroys the test configuration; run it last or on its own VM.
  The full mode needs the QEMU guest agent channel of `vm.sh` (qga.sock).
- `vm.sh image` with `BG_IMAGE=<...>-vm-amd64.qcow2` creates a 20 GB overlay over a 21.3 GB image, so the disk is
  cut short and the kernel cannot find `/dev/gpt/rootfs` (mountroot prompt); that image also has no serial console,
  so `provision` cannot log in. The nano image works.
- The Restore page and docs refer to the reset as of this change; the docs page (boundgate/docs
  `guides/system/backup-restore.md`) was updated in the same step.
