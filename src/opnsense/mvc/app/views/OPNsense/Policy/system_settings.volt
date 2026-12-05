{#
 # Copyright (c) 2026 Boundgate contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

{#
 # System > Settings, laid out like the reference's System Settings page: host name, system time (time zone, NTP or
 # manual time, local NTP server), administration settings (HTTPS / SSH ports, certificate, idle timeout), view
 # settings and system operation settings (Central SNAT = NAT mode, see boundgate/docs-internal/nat-modes.md). Every field
 # is a stock setting (Api/SystemSettingsController), the stock pages stay reachable under To Sort.
 # Login lockout: the stock sshlockout mechanism (failed SSH / web GUI logins) with its settings, the never-lock-out
 # list and the locked-out addresses (unlock), see scripts/policy/lockout.py.
 # Device Detection: the global settings of the Detected Devices page (OPNsense.PolicyAssets); the per interface
 # switch stays in the interface editor. #device-detection (and #lldp) open the section.
 # ACME / Let's Encrypt: the settings of the Let's Encrypt certificates of System > Certificates (module PolicyCert,
 # os-acme-client): HTTP-01 interfaces, account e-mail, CA (production / staging), renewal window, default key type.
 # #acme opens the section.
 # IP versions (System Operation Settings): IPv4 + IPv6 / IPv6 only / IPv4 only, interfaces kept for the firewall itself,
 # DNS64 (OPNsense\Policy\IpVersions, boundgate/docs-internal/ip-versions-design.md). A change is applied with the Local-In
 # rollback timer: the banner (localin_confirm.js) confirms it from this page, else it is rolled back.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/localin_confirm.js') }}"></script>
{{ partial('OPNsense/PolicyReport/hovercard') }}
<style>
    .osp-lockout-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 6px; }
    .osp-lockout-table { margin: 0; max-width: 1000px; }
    .osp-lockout-table td, .osp-lockout-table th { vertical-align: middle !important; white-space: nowrap; }
    .osp-lockout-table .flag-icon { margin-right: 6px; }
    .osp-lockout-check { width: 28px; }
    .osp-lockout-empty { padding: 4px 0; }
    .lic-banner .alert { margin-bottom: 10px; }
    .lic-banner .lic-buttons { margin-left: 10px; display: inline-flex; gap: 6px; }
    .lic-banner .lic-msg { margin-top: 4px; }
    .lic-banner .lic-restored { margin: 4px 0 6px 18px; padding: 0; }
</style>

<script>
    $(document).ready(function() {
        const O = OSPolicy.Objects;
        const util = OSPolicy.util;
        const el = util.el;
        OSPolicy.setI18n({
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            save: "{{ lang._('Apply') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: ""
        });
        const tr = {
            title: "{{ lang._('System Settings') }}",
            hostname: "{{ lang._('Host name') }}",
            domain: "{{ lang._('Domain') }}",
            domainHint: "{{ lang._('internal (default)') }}",
            domainHelp: "{{ lang._('Optional. Completes the firewall name (host name.domain) used by the local DNS zone, the hosts file, the GUI certificate and syslog, and the default domain DHCP clients get when an interface sets none. Empty uses internal.') }}",
            sectionTime: "{{ lang._('System Time') }}",
            currentTime: "{{ lang._('Current system time') }}",
            timezone: "{{ lang._('Time zone') }}",
            setTime: "{{ lang._('Set Time') }}",
            ntp: "{{ lang._('NTP') }}",
            manual: "{{ lang._('Manual settings') }}",
            selectServer: "{{ lang._('Select server') }}",
            defaultServers: "{{ lang._('Default') }}",
            custom: "{{ lang._('Custom') }}",
            servers: "{{ lang._('NTP servers') }}",
            serversHelp: "{{ lang._('One host name or address per row.') }}",
            addServer: "{{ lang._('Add NTP server') }}",
            badServer: "{{ lang._('Enter a host name or an IP address.') }}",
            defaultHelp: "{{ lang._('The default public NTP pool servers.') }}",
            date: "{{ lang._('Date') }}",
            time: "{{ lang._('Time') }}",
            manualHelp: "{{ lang._('Sets the clock once on Apply (time of the selected time zone). NTP synchronization is turned off.') }}",
            localNtp: "{{ lang._('Serve time to local clients (NTP server)') }}",
            localNtpHelp: "{{ lang._('Answer NTP requests of other devices on the selected interfaces (none selected: all internal interfaces). WAN interfaces only when selected. The firewall synchronizes in either case.') }}",
            listen: "{{ lang._('Listen on Interfaces') }}",
            ntpWanWarning: "{{ lang._('NTP will be answered for any source on this interface; restrict sources with a Local-In policy.') }}",
            allInterfaces: "{{ lang._('All interfaces') }}",
            selectInterfaces: "{{ lang._('Select interfaces') }}",
            sectionAdmin: "{{ lang._('Administration Settings') }}",
            httpsPort: "{{ lang._('HTTPS port') }}",
            portHelp: "{{ lang._('Changing it restarts the web interface on the new port: the ADMIN-HTTPS service of the Local-In policies follows it, the page moves to the new port.') }}",
            redirect: "{{ lang._('Redirect HTTP to HTTPS') }}",
            redirectHelp: "{{ lang._('Answer HTTP on port 80 with a redirect to the HTTPS port.') }}",
            cert: "{{ lang._('HTTPS server certificate') }}",
            sshPort: "{{ lang._('SSH port') }}",
            sshHelp: "{{ lang._('The ADMIN-SSH service of the Local-In policies follows it.') }}",
            idle: "{{ lang._('Idle timeout') }}",
            idleHelp: "{{ lang._('Minutes (1 - 1440) of inactivity before a web interface session ends.') }}",
            pqKex: "{{ lang._('Post-quantum Key Exchange') }}",
            pqKexHelp: "{{ lang._('HTTPS and SSH offer a hybrid key exchange (X25519 with ML-KEM-768) to browsers and SSH clients that support it, so recorded sessions stay protected against a future quantum computer. Other clients use the classical key exchange as before. Off: classical key exchange only.') }}",
            sectionView: "{{ lang._('View Settings') }}",
            language: "{{ lang._('Language') }}",
            sectionOperation: "{{ lang._('System Operation Settings') }}",
            guestAgent: "{{ lang._('Hypervisor guest agent') }}",
            guestAgentHelp: "{{ lang._('Automatic starts the agent of the hypervisor this system runs on (QEMU/KVM incl. Proxmox, VMware, Hyper-V) and none on hardware. The hypervisor uses it for shutdown, addresses and backups.') }}",
            sectionLldp: "{{ lang._('LLDP') }}",
            lldpRx: "{{ lang._('Receive LLDP') }}",
            lldpTx: "{{ lang._('Transmit LLDP') }}",
            lldpHelp: "{{ lang._('Default for interfaces whose LLDP setting is \"Use global setting\" (Network > Interfaces). Interfaces can enable or disable LLDP on their own; by default LAN interfaces transmit and WAN interfaces receive.') }}",
            sectionDetection: "{{ lang._('Device Detection') }}",
            detEnabled: "{{ lang._('Passive OS and device detection') }}",
            detEnabledHelp: "{{ lang._('Listens (without scanning) for DHCP, DHCPv6, mDNS, NetBIOS, SSDP, LLDP and CDP packets on interfaces with device detection (Network > Interfaces) and identifies operating systems and device types for the Detected Devices page.') }}",
            detTcp: "{{ lang._('TCP fingerprints') }}",
            detTcpHelp: "{{ lang._('Samples one in eight new TCP connections of the clients (TTL, window size, option layout).') }}",
            detLogs: "{{ lang._('Use IPS logs') }}",
            detLogsHelp: "{{ lang._('Reads HTTP User-Agents and TLS client fingerprints of the clients from the IPS logs.') }}",
            detHistory: "{{ lang._('List devices seen within (hours)') }}",
            detHistoryHelp: "{{ lang._('The list window (1 - 720 hours): devices and addresses not seen for longer are left out of the device lists and of MAC address objects (policies). Their identity data is kept (see below). IPv6 temporary addresses change daily.') }}",
            detForget: "{{ lang._('Forget devices offline for (days)') }}",
            detForgetHelp: "{{ lang._('The identity data (detection evidence, OS and device type) of devices not seen for longer is deleted, checked hourly. 0 keeps it forever.') }}",
            detSnmp: "{{ lang._('Active SNMP probe') }}",
            detSnmpHelp: "{{ lang._('Off by default. Queries the SNMP system group (description, object ID, name, services) of devices on interfaces with device detection, at most every 6 hours per device; identified computers and phones are skipped. This sends packets to the devices.') }}",
            snmpVersion: "{{ lang._('SNMP version') }}",
            snmpCommunity: "{{ lang._('Community') }}",
            snmpUser: "{{ lang._('SNMP user') }}",
            snmpLevel: "{{ lang._('Security level') }}",
            snmpAuthProto: "{{ lang._('Authentication protocol') }}",
            snmpAuthPass: "{{ lang._('Authentication passphrase') }}",
            snmpPrivProto: "{{ lang._('Privacy protocol') }}",
            snmpPrivPass: "{{ lang._('Privacy passphrase') }}",
            assets: "{{ lang._('Detected Devices') }}",
            centralSnat: "{{ lang._('Central SNAT') }}",
            natHelp: "{{ lang._('On: source NAT is configured in the Central SNAT table and enabled virtual IPs apply on their own (firewall policies match the mapped, real address). Off: policy-based NAT, every firewall policy has its own NAT settings (outgoing interface address or IP pools) and virtual IPs are applied by the policies naming them as destination.') }}",
            keptRules: "{{ lang._('Central SNAT rules are kept while policy-based NAT is active, they are hidden and not applied (%s rules).') }}",
            blocked: "{{ lang._('Central NAT can only be enabled when no firewall policy uses a virtual IP or an IP pool.') }}",
            ipVersions: "{{ lang._('IP versions') }}",
            ipDual: "{{ lang._('IPv4 + IPv6') }}",
            ipV6only: "{{ lang._('IPv6 only') }}",
            ipV4only: "{{ lang._('IPv4 only') }}",
            ipVersionsHelp: "{{ lang._('IPv4 + IPv6: both versions (default). IPv6 only / IPv4 only: the other version is turned off. The firewall drops its traffic before any policy, configures none of its addresses on the interfaces (except the kept ones), serves no DHCP or router advertisements for it, IPsec does not negotiate it, and its settings are hidden on the configuration pages. Objects of the turned off version stay in the configuration and work again when it is turned back on. A change is applied with a 60 second rollback: it is reverted unless this page still reaches the firewall and confirms it.') }}",
            ipKeep: "{{ lang._('Keep for the firewall itself') }}",
            ipKeepHelp: "{{ lang._("Interfaces that keep their addresses of the turned off version for the firewall's own traffic: management (Local-In policies decide), the firewall's own connections (updates, DNS resolution) and, with IPv6 only, the IPv4 side of NAT64 (keep the internet uplink). Traffic of that version is never forwarded, and no DHCP or router advertisements are served there.") }}",
            ipKeepNone: "{{ lang._('None') }}",
            ipKeepTitle: "{{ lang._('Select interfaces') }}",
            dns64: "{{ lang._('DNS64') }}",
            dns64Help: "{{ lang._('The DNS service answers AAAA queries of destinations that only have IPv4 with an address in the NAT64 prefix, so IPv6-only clients reach them through NAT64 policies. Same setting as Network > DNS.') }}",
            dns64Prefix: "{{ lang._('DNS64 prefix') }}",
            dns64PrefixHelp: "{{ lang._('Prefix of the synthesized addresses, also used by the NAT64 policies. Empty: the well-known prefix 64:ff9b::/96.') }}",
            nat64None: "{{ lang._('No firewall policy translates IPv6 to IPv4 (NAT64): IPv6-only clients reach IPv4-only destinations only through such a policy. Create a policy with NAT64 from the internal interfaces to the internet uplink, and keep the uplink for the firewall itself.') }}",
            nat64Count: "{{ lang._('NAT64 policies (IPv6 clients to IPv4 servers): %s.') }}",
            ipSession: "{{ lang._('This session uses %s.') }}",
            unconfirmed: "{{ lang._('Unconfirmed IP version change:') }}",
            confirmWithin: "{{ lang._('confirm within %s s or it is rolled back.') }}",
            confirm: "{{ lang._('Confirm') }}",
            revert: "{{ lang._('Revert') }}",
            checking: "{{ lang._('Checking that this browser still reaches the firewall...') }}",
            confirmed: "{{ lang._('IP version change confirmed.') }}",
            confirmFailed: "{{ lang._('The confirmation did not get through.') }}",
            autoFailed: "{{ lang._('Not confirmed automatically: confirm by hand, or the change is rolled back when the timer ends.') }}",
            rolledBackAt: "{{ lang._('Changes from %s were rolled back because they were not confirmed.') }}",
            revertedAt: "{{ lang._('Changes from %s were reverted.') }}",
            rolledBackWhen: "{{ lang._('(rolled back at %s) Restored:') }}",
            nothingRestored: "{{ lang._('no difference to the restored configuration') }}",
            dismiss: "{{ lang._('Dismiss') }}",
            usedBy: "{{ lang._('Policies using virtual IPs or IP pools') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            vips: "{{ lang._('Virtual IPs') }}",
            ipPools: "{{ lang._('IP Pools') }}",
            dns: "{{ lang._('DNS') }}",
            stockGeneral: "{{ lang._('All general settings (legacy page)') }}",
            stockAdmin: "{{ lang._('All administration settings (legacy page)') }}",
            stockNtp: "{{ lang._('All NTP settings (legacy page)') }}",
            moving: "{{ lang._('The web interface restarts on port %s, opening it there...') }}",
            sectionAcme: "{{ lang._("ACME / Let's Encrypt") }}",
            acmeInterface: "{{ lang._('ACME interface') }}",
            acmeInterfaceHelp: "{{ lang._("Interfaces that answer the HTTP-01 challenge: their address must be what the certificate's domain names resolve to.") }}",
            acmePort80: "{{ lang._('HTTP-01 needs TCP port 80 of the ACME interface reachable from the internet, but only while a certificate is requested: port 80 is then redirected to the ACME challenge responder (127.0.0.1:%s, only /.well-known/acme-challenge/), and the redirect is removed right after. The admin GUI is never exposed by it.') }}",
            acmeEmail: "{{ lang._('Account email') }}",
            acmeEmailHelp: "{{ lang._('Contact address of the ACME account at the CA (optional): expiry notices.') }}",
            acmeCa: "{{ lang._('CA environment') }}",
            acmeCaHelp: "{{ lang._('Staging issues untrusted test certificates with high rate limits: use it to try the setup, then switch to production and renew the certificates.') }}",
            acmeProduction: "{{ lang._('Production') }}",
            acmeStaging: "{{ lang._('Staging (test)') }}",
            acmeStagingNote: "{{ lang._("New Let's Encrypt certificates use the staging CA: test certificates, not trusted by browsers.") }}",
            acmeKeyType: "{{ lang._('Default key type') }}",
            acmeKeyTypeHelp: "{{ lang._('Preselected for new certificates; ECDSA P-256 is smaller and faster, RSA for old clients.') }}",
            acmeRenew: "{{ lang._('Renew days before expiry') }}",
            acmeRenewHelp: "{{ lang._('Certificates with automatic renewal are renewed this many days before they expire (at most a third of their lifetime), by the update scheduler (System > Firmware & Updates).') }}",
            acmeMissing: "{{ lang._("The ACME client (os-acme-client) is not installed: Let's Encrypt certificates are not available.") }}",
            acmeDns: "{{ lang._("DNS-01 provider credentials are stored per certificate (System > Certificates, Create/Import > Certificate > Let's Encrypt).") }}",
            certificates: "{{ lang._('Certificates') }}",
            sectionMail: "{{ lang._('Email Service') }}",
            mailHelp: "{{ lang._('Mail server for the alerts of the firewall (Monit service checks). Monit itself and its alerts are configured on their own page.') }}",
            smtp: "{{ lang._('SMTP Server') }}",
            port: "{{ lang._('Port') }}",
            auth: "{{ lang._('Authentication') }}",
            username: "{{ lang._('Username') }}",
            password: "{{ lang._('Password') }}",
            passwordHint: "{{ lang._('stored, leave empty to keep') }}",
            security: "{{ lang._('Security Mode') }}",
            starttls: "{{ lang._('STARTTLS') }}",
            smtps: "{{ lang._('SMTPS') }}",
            securityHelp: "{{ lang._('STARTTLS is used whenever the server offers it; SMTPS connects with TLS right away (usually port 465).') }}",
            verify: "{{ lang._('Verify server certificate') }}",
            testMail: "{{ lang._('Send test email') }}",
            testTo: "{{ lang._('Recipient') }}",
            testHelp: "{{ lang._('Uses the applied settings: apply changes first.') }}",
            testOk: "{{ lang._('Sent') }}",
            monit: "{{ lang._('Monit (service checks and alerts)') }}",
            sectionLockout: "{{ lang._('Login Lockout') }}",
            lockoutEnabled: "{{ lang._('Lock out failed logins') }}",
            lockoutEnabledHelp: "{{ lang._('A source address with repeated failed SSH or web GUI logins is blocked from the SSH and web GUI ports of every interface. Off: no automatic block rules.') }}",
            lockoutWhitelist: "{{ lang._('Never lock out') }}",
            lockoutWhitelistHelp: "{{ lang._('Address objects, groups and addresses that are never locked out, however many logins fail. Locked-out addresses in this list are unlocked when it is applied.') }}",
            lockoutWhitelistEmpty: "{{ lang._('None') }}",
            lockoutAttempts: "{{ lang._('Failed logins') }}",
            lockoutAttemptsHelp: "{{ lang._('Failed logins of one address within the time window that lock it out (default 6).') }}",
            lockoutWindow: "{{ lang._('Time window (minutes)') }}",
            lockoutWindowHelp: "{{ lang._('Failed logins are counted for this many minutes (default 60). A successful login or an unlock restarts the count.') }}",
            lockoutDuration: "{{ lang._('Lockout duration (minutes)') }}",
            lockoutDurationHelp: "{{ lang._('How long an address stays locked out (default 60, checked every minute); 0 keeps it locked out until it is unlocked here or the firewall restarts.') }}",
            addresses: "{{ lang._('Addresses') }}",
            selectAddresses: "{{ lang._('Select addresses') }}",
            sectionLocked: "{{ lang._('Locked-out Addresses') }}",
            noLocked: "{{ lang._('No locked-out addresses') }}",
            address: "{{ lang._('Address') }}",
            service: "{{ lang._('Service') }}",
            failed: "{{ lang._('Failed logins') }}",
            users: "{{ lang._('User names') }}",
            since: "{{ lang._('Locked out since') }}",
            until: "{{ lang._('until') }}",
            untilUnlocked: "{{ lang._('until unlocked') }}",
            unlock: "{{ lang._('Unlock') }}",
            unlockAll: "{{ lang._('Unlock all') }}",
            refresh: "{{ lang._('Refresh') }}",
            unlocked: "{{ lang._('Unlocked: %s') }}",
            unlockFailed: "{{ lang._('The addresses could not be unlocked.') }}",
            confirmAll: "{{ lang._('Unlock all %s locked-out addresses?') }}",
            selectAll: "{{ lang._('Select all') }}",
            ssh: "{{ lang._('SSH') }}",
            gui: "{{ lang._('Web GUI') }}",
            addedByHand: "{{ lang._('added by hand') }}",
            inWhitelist: "{{ lang._('In the never-lock-out list (%s), unlocked within a minute') }}",
            lockoutDisabled: "{{ lang._('Login lockout is off: addresses in this table are not blocked.') }}",
            lockedHelp: "{{ lang._('Addresses blocked from SSH and the web GUI after failed logins. Unlocking restores access at once and restarts the failed login count of the address. Locks and unlocks are listed in Log & Report > Events (category login).') }}",
            events: "{{ lang._('Events') }}",
            stockFirewall: "{{ lang._('Firewall settings (legacy page)') }}"
        };
        Object.keys(tr).forEach((k) => { tr[k] = util.decodeEntities(tr[k]); });
        O.page('#settings_page');
        O.formUi();

        let nat = {conflicts: [], snat_rules: 0, mode: 'policy'};
        const isNtp = (v) => v.time_mode !== 'manual';
        const detOn = (v) => v.asset_enabled === '1';
        const snmpOn = (v) => detOn(v) && v.asset_snmp_probe === '1';
        const snmpV3 = (v) => snmpOn(v) && v.asset_snmp_version === 'v3';
        const isIp = (v) => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) && v.split('.').every((o) => Number(o) <= 255) || (/^[0-9a-f:]+$/i.test(v) && v.indexOf(':') !== -1);
        function conflictsBlock() {
            if (!nat.conflicts.length) {
                return null;
            }
            const list = el('ul', {class: 'ospo-aside-refs'});
            nat.conflicts.forEach(function(ref) {
                list.appendChild(el('li', {}, [
                    el('a', {href: '/ui/policy/policy_edit/' + encodeURIComponent(ref.uuid), text: ref.name + ' (' + ref.sequence + ')'}),
                    el('span', {class: 'ospl-muted', text: ' ' + ref.vips.concat(ref.pools).join(', ')})
                ]));
            });
            return el('div', {class: 'osp-aside-block'}, [el('h4', {class: 'osp-aside-title', text: tr.usedBy}), list]);
        }

        /* locked-out addresses (pf table sshlockout): Unlock selected / all, not part of the form */
        const lockoutApi = '/api/policy/system_settings/';
        const serviceLabel = (s) => String(s || '').split('/').filter(Boolean).map((x) => tr[x] || x).join(', ');
        const fmtTime = (epoch) => (epoch ? new Date(epoch * 1000).toLocaleString() : '');
        function lockedList() {
            const box = el('div', {class: 'osp-lockout'});
            const status = el('span', {class: 'ospl-muted'});
            let rows = [];
            let enabled = true;
            const chosen = new Set();
            const countries = {};
            function unlock(addresses, all) {
                const req = all ? OSPolicy.List.api.post(lockoutApi + 'unlock_all', {})
                    : OSPolicy.List.api.post(lockoutApi + 'unlock', {addresses: addresses});
                req.then(function(res) {
                    const done = (res.data && res.data.unlocked) || [];
                    chosen.clear();
                    load(res.ok && res.data.status === 'ok' ? OSPolicy.fmt(tr.unlocked, done.join(', ') || '-') : tr.unlockFailed);
                });
            }
            function render(message) {
                util.clear(box);
                const unlockBtn = el('button', {type: 'button', class: 'btn btn-default', disabled: chosen.size === 0,
                    on: {click: () => unlock(Array.from(chosen), false)}}, [util.icon('fa-unlock'), el('span', {text: ' ' + tr.unlock})]);
                const allBtn = el('button', {type: 'button', class: 'btn btn-default', disabled: rows.length === 0,
                    on: {click: () => {
                        BootstrapDialog.confirm({
                            title: tr.unlockAll, message: OSPolicy.fmt(tr.confirmAll, rows.length), type: BootstrapDialog.TYPE_WARNING,
                            btnOKLabel: tr.unlockAll, callback: (ok) => { if (ok) { unlock([], true); } }
                        });
                    }}}, [util.icon('fa-unlock-alt'), el('span', {text: ' ' + tr.unlockAll})]);
                const refreshBtn = el('button', {type: 'button', class: 'btn btn-default', title: tr.refresh, 'aria-label': tr.refresh,
                    on: {click: () => load()}}, util.icon('fa-refresh'));
                status.textContent = message || '';
                box.appendChild(el('div', {class: 'osp-lockout-tools'}, [unlockBtn, allBtn, refreshBtn, status]));
                if (!enabled) {
                    box.appendChild(el('div', {class: 'alert alert-info ospl-inline-alert'}, tr.lockoutDisabled));
                }
                if (!rows.length) {
                    box.appendChild(el('div', {class: 'osp-lockout-empty ospl-muted', text: tr.noLocked}));
                    return;
                }
                const head = el('tr', {}, [
                    el('th', {class: 'osp-lockout-check'}, el('input', {type: 'checkbox', title: tr.selectAll, 'aria-label': tr.selectAll,
                        checked: chosen.size === rows.length,
                        on: {change: (e) => { rows.forEach((r) => (e.target.checked ? chosen.add(r.address) : chosen.delete(r.address))); render(); }}})),
                    el('th', {text: tr.address}), el('th', {text: tr.service}), el('th', {text: tr.failed}), el('th', {text: tr.since})
                ]);
                const body = rows.map((r) => {
                    const cc = countries[r.address];
                    const addr = el('span', {}, [
                        cc ? el('span', {class: 'flag-icon flag-icon-' + cc.toLowerCase(), title: cc, 'aria-hidden': 'true'}) : null,
                        el('span', {'data-ospl-card': 'ip', 'data-value': r.address, tabindex: '0', text: r.address}),
                        r.whitelisted ? el('div', {class: 'ospl-muted', text: OSPolicy.fmt(tr.inWhitelist, r.whitelisted)}) : null
                    ]);
                    return el('tr', {}, [
                        el('td', {}, el('input', {type: 'checkbox', 'aria-label': tr.unlock + ' ' + r.address, checked: chosen.has(r.address),
                            on: {change: (e) => { e.target.checked ? chosen.add(r.address) : chosen.delete(r.address); render(); }}})),
                        el('td', {}, addr),
                        el('td', {}, [el('div', {text: r.service ? serviceLabel(r.service) : tr.addedByHand}),
                            (r.users || []).length ? el('div', {class: 'ospl-muted', title: tr.users, text: r.users.join(', ')}) : null]),
                        el('td', {text: r.attempts ? String(r.attempts) : ''}),
                        el('td', {}, [el('div', {text: fmtTime(r.since)}),
                            el('div', {class: 'ospl-muted', text: tr.until + ' ' + (r.expires ? fmtTime(r.expires) : tr.untilUnlocked)})])
                    ]);
                });
                box.appendChild(el('div', {style: {overflowX: 'auto'}},
                    el('table', {class: 'table table-condensed table-hover osp-lockout-table'}, [el('thead', {}, head), el('tbody', {}, body)])));
            }
            function load(message) {
                OSPolicy.List.api.get(lockoutApi + 'lockout_list', {}, true).then(function(res) {
                    const data = res.data || {};
                    rows = Array.isArray(data.rows) ? data.rows : [];
                    enabled = !data.settings || data.settings.enabled !== false;
                    Array.from(chosen).forEach((a) => { if (!rows.some((r) => r.address === a)) { chosen.delete(a); } });
                    render(message);
                    const missing = rows.map((r) => r.address).filter((a) => !(a in countries) && a.indexOf('/') === -1).slice(0, 20);
                    if (missing.length) {
                        OSPolicy.List.api.get('/api/policy_report/ipinfo/lookup', {ip: missing.join(',')}, true).then(function(info) {
                            const results = (info.data && info.data.results) || {};
                            missing.forEach((a) => { countries[a] = (results[a] && results[a].geo && results[a].geo.country_code) || ''; });
                            render(message);
                        });
                    }
                });
            }
            load();
            return box;
        }
        let lockedNode = null;

        const form = new OSPolicy.Form('#settings_editor', {
            modelKey: 'settings',
            getUrl: '/api/policy/system_settings/get/',
            setUrl: '/api/policy/system_settings/set/',
            uuid: 'system',
            sections: [
                {
                    id: 'host', title: '', fields: [
                        {id: 'hostname', type: 'text', label: tr.hostname, required: true, maxlength: 63},
                        {id: 'domain', type: 'text', label: tr.domain, hint: tr.domainHint, help: tr.domainHelp, advanced: true}
                    ]
                },
                {
                    id: 'time', title: tr.sectionTime, fields: [
                        {id: 'current_time', type: 'static', local: true, label: tr.currentTime, render: (fs) => String(fs.record.current_time || '')},
                        {id: 'timezone', type: 'select', label: tr.timezone},
                        {id: 'time_mode', type: 'toggle', label: tr.setTime, options: [{value: 'ntp', label: tr.ntp}, {value: 'manual', label: tr.manual}]},
                        {
                            id: 'ntp_select', type: 'toggle', label: tr.selectServer, help: tr.defaultHelp, visibleWhen: isNtp,
                            options: [{value: 'default', label: tr.defaultServers}, {value: 'custom', label: tr.custom}]
                        },
                        {
                            /* one row per server (shared multitext field), sent as a list */
                            id: 'ntp_servers', type: 'multitext', ip: 'host', label: tr.servers, help: tr.serversHelp, hint: 'pool.ntp.org',
                            max: 10, addLabel: tr.addServer, required: true,
                            validateItem: (v) => (/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/i.test(v) || isIp(v) ? '' : tr.badServer),
                            visibleWhen: (v) => isNtp(v) && v.ntp_select === 'custom'
                        },
                        {id: 'manual_date', type: 'text', inputType: 'date', label: tr.date, help: tr.manualHelp, visibleWhen: (v) => !isNtp(v)},
                        {id: 'manual_time', type: 'text', inputType: 'time', label: tr.time, visibleWhen: (v) => !isNtp(v)},
                        {id: 'ntp_server', type: 'switch', label: tr.localNtp, help: tr.localNtpHelp, visibleWhen: isNtp},
                        {
                            id: 'ntp_interfaces', type: 'picker', label: tr.listen, visibleWhen: (v) => isNtp(v) && v.ntp_server === '1',
                            picker: {title: tr.selectInterfaces, icon: 'fa-exchange', interfaces: true, emptyLabel: tr.allInterfaces}
                        },
                        {
                            /* a WAN-role interface chosen explicitly: NTP is answered for any source there */
                            id: 'ntp_wan_warning', type: 'static', local: true, label: '', noLabel: true,
                            visibleWhen: (v) => isNtp(v) && v.ntp_server === '1' &&
                                (v.ntp_interfaces || []).some((i) => String(form.record.ntp_uplinks || '').split(',').indexOf(i) !== -1),
                            render: () => el('div', {class: 'alert alert-warning ospl-inline-alert'}, [util.icon('fa-exclamation-triangle'), ' ', tr.ntpWanWarning])
                        }
                    ]
                },
                {
                    id: 'admin', title: tr.sectionAdmin, fields: [
                        {id: 'https_port', type: 'number', label: tr.httpsPort, help: tr.portHelp, required: true},
                        {id: 'http_redirect', type: 'switch', label: tr.redirect, help: tr.redirectHelp},
                        {id: 'https_cert', type: 'select', label: tr.cert},
                        {id: 'ssh_port', type: 'number', label: tr.sshPort, help: tr.sshHelp, required: true},
                        {id: 'idle_timeout', type: 'number', label: tr.idle, help: tr.idleHelp, required: true},
                        {id: 'pq_kex', type: 'switch', label: tr.pqKex, help: tr.pqKexHelp}
                    ]
                },
                {
                    /* stock sshlockout: failed logins counted by the stock lockout handler, block rules for <sshlockout> */
                    id: 'lockout', title: tr.sectionLockout, fields: [
                        {id: 'lockout_enabled', type: 'switch', label: tr.lockoutEnabled, help: tr.lockoutEnabledHelp},
                        {
                            /* address objects / groups (pf tables) and literal addresses or networks */
                            id: 'lockout_whitelist', type: 'picker', label: tr.lockoutWhitelist, help: tr.lockoutWhitelistHelp, optional: true,
                            picker: {title: tr.selectAddresses, emptyLabel: tr.lockoutWhitelistEmpty,
                                sources: [OSPolicy.Picker.presets.addresses({label: tr.addresses,
                                    exclude: (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || '')) || String(row.type) === 'mac'})]}
                        },
                        {id: 'lockout_attempts', type: 'number', label: tr.lockoutAttempts, help: tr.lockoutAttemptsHelp, required: true, advanced: true,
                            visibleWhen: {field: 'lockout_enabled', is: '1'}},
                        {id: 'lockout_window', type: 'number', label: tr.lockoutWindow, help: tr.lockoutWindowHelp, required: true, advanced: true,
                            visibleWhen: {field: 'lockout_enabled', is: '1'}},
                        {id: 'lockout_duration', type: 'number', label: tr.lockoutDuration, help: tr.lockoutDurationHelp, required: true, advanced: true,
                            visibleWhen: {field: 'lockout_enabled', is: '1'}}
                    ]
                },
                {
                    id: 'locked', title: tr.sectionLocked, fields: [
                        {
                            id: 'lockout_list', type: 'static', local: true, label: '', noLabel: true, help: '',
                            render: () => {
                                lockedNode = lockedNode || lockedList();
                                return el('div', {style: {minWidth: '0', maxWidth: '100%'}}, [el('p', {class: 'ospl-muted', text: tr.lockedHelp}), lockedNode]);
                            }
                        }
                    ]
                },
                {
                    id: 'mail', title: tr.sectionMail, fields: [
                        {id: 'mail_server', type: 'text', label: tr.smtp, help: tr.mailHelp, required: true},
                        {id: 'mail_port', type: 'number', label: tr.port, required: true},
                        {id: 'mail_auth', type: 'switch', label: tr.auth},
                        {id: 'mail_username', type: 'text', label: tr.username, visibleWhen: {field: 'mail_auth', is: '1'}},
                        {id: 'mail_password', type: 'text', inputType: 'password', label: tr.password, hint: tr.passwordHint, visibleWhen: {field: 'mail_auth', is: '1'}},
                        {id: 'mail_security', type: 'toggle', label: tr.security, help: tr.securityHelp,
                            options: [{value: 'starttls', label: tr.starttls}, {value: 'smtps', label: tr.smtps}]},
                        {id: 'mail_verify', type: 'switch', label: tr.verify, advanced: true},
                        {
                            id: 'mail_test', type: 'static', local: true, label: tr.testMail, help: tr.testHelp,
                            render: () => {
                                const input = el('input', {type: 'email', class: 'form-control osp-input', placeholder: tr.testTo, 'aria-label': tr.testTo, style: {maxWidth: '260px'}});
                                const out = el('span', {class: 'ospl-muted', style: {marginLeft: '8px'}});
                                const btn = el('button', {type: 'button', class: 'btn btn-default', style: {marginLeft: '8px'}, on: {click: () => {
                                    btn.disabled = true;
                                    out.textContent = '…';
                                    OSPolicy.List.api.post('/api/policy/system_settings/mailtest', {to: input.value}).then(function(res) {
                                        btn.disabled = false;
                                        const data = res.data || {};
                                        out.textContent = data.status === 'ok' ? tr.testOk + ': ' + (data.message || '') : String(data.message || '');
                                        out.className = data.status === 'ok' ? 'text-success' : 'text-danger';
                                    });
                                }}}, [util.icon('fa-envelope-o'), el('span', {text: ' ' + tr.testMail})]);
                                return el('div', {style: {display: 'flex', alignItems: 'center', flexWrap: 'wrap'}}, [input, btn, out]);
                            }
                        }
                    ]
                },
                {
                    /* ACME / Let's Encrypt (System > Certificates); absent without the PolicyCert module */
                    id: 'acme', title: tr.sectionAcme, fields: [
                        {
                            id: 'acme_missing', type: 'static', local: true, label: '', noLabel: true,
                            visibleWhen: (v, fs) => String(fs.record.acme_installed) === '0',
                            render: () => el('div', {class: 'alert alert-warning'}, tr.acmeMissing)
                        },
                        {id: 'acme_ca', type: 'toggle', label: tr.acmeCa, help: tr.acmeCaHelp, optional: true,
                            labels: {letsencrypt: tr.acmeProduction, letsencrypt_test: tr.acmeStaging}},
                        {
                            id: 'acme_staging_note', type: 'static', local: true, label: '', noLabel: true,
                            visibleWhen: {field: 'acme_ca', is: 'letsencrypt_test'},
                            render: () => el('div', {class: 'alert alert-warning'}, [el('i', {class: 'fa fa-flask'}), ' ', tr.acmeStagingNote])
                        },
                        {id: 'acme_email', type: 'text', inputType: 'email', label: tr.acmeEmail, help: tr.acmeEmailHelp, hint: 'admin@example.com', optional: true},
                        {id: 'acme_interfaces', type: 'picker', label: tr.acmeInterface, help: tr.acmeInterfaceHelp, optional: true},
                        {
                            id: 'acme_port_note', type: 'static', local: true, label: '', noLabel: true, optional: false,
                            visibleWhen: (v, fs) => fs.record.acme_ca !== undefined,
                            render: (fs) => el('div', {class: 'alert alert-info'}, OSPolicy.fmt(tr.acmePort80, String(fs.record.acme_challenge_port || '')))
                        },
                        {id: 'acme_key_type', type: 'select', label: tr.acmeKeyType, help: tr.acmeKeyTypeHelp, optional: true, advanced: true},
                        {id: 'acme_renew_days', type: 'number', label: tr.acmeRenew, help: tr.acmeRenewHelp, required: true, optional: true, advanced: true},
                        {
                            id: 'acme_dns_note', type: 'static', local: true, label: '', noLabel: true, advanced: true,
                            visibleWhen: (v, fs) => fs.record.acme_ca !== undefined,
                            render: () => el('div', {class: 'text-muted'}, [tr.acmeDns, ' ', el('a', {href: '/ui/policy_cert', text: tr.certificates})])
                        }
                    ]
                },
                {
                    id: 'view', title: tr.sectionView, fields: [
                        {id: 'language', type: 'select', label: tr.language}
                    ]
                },
                {
                    id: 'operation', title: tr.sectionOperation, fields: [
                        {id: 'central_snat', type: 'switch', label: tr.centralSnat, help: tr.natHelp},
                        {id: 'ip_versions', type: 'toggle', label: tr.ipVersions, help: tr.ipVersionsHelp,
                            options: [{value: 'dual', label: tr.ipDual}, {value: 'ipv6', label: tr.ipV6only}, {value: 'ipv4', label: tr.ipV4only}]},
                        {
                            id: 'ipv_keep', type: 'picker', label: tr.ipKeep, help: tr.ipKeepHelp, visibleWhen: (v) => v.ip_versions !== 'dual',
                            picker: {title: tr.ipKeepTitle, icon: 'fa-exchange', interfaces: true, emptyLabel: tr.ipKeepNone}
                        },
                        {id: 'ipv_dns64', type: 'switch', label: tr.dns64, help: tr.dns64Help, optional: true, visibleWhen: (v) => v.ip_versions === 'ipv6'},
                        {id: 'ipv_dns64prefix', type: 'text', ip: 'cidr', label: tr.dns64Prefix, help: tr.dns64PrefixHelp, hint: '64:ff9b::/96', optional: true,
                            visibleWhen: (v) => v.ip_versions === 'ipv6' && v.ipv_dns64 === '1'},
                        {
                            id: 'ipv_note', type: 'static', local: true, label: '', noLabel: true, visibleWhen: (v) => v.ip_versions !== 'dual',
                            render: (fs) => {
                                const notes = [];
                                const fam = String(fs.record.ipv_session_family || '');
                                if (fam !== '') {
                                    notes.push(OSPolicy.fmt(tr.ipSession, (fam === 'inet6' ? 'IPv6' : 'IPv4') +
                                        (fs.record.ipv_session_interface ? ' (' + String(fs.record.ipv_session_interface).toUpperCase() + ')' : '')));
                                }
                                if (fs.get('ip_versions') === 'ipv6') {
                                    const n = Number(fs.record.ipv_nat64 || 0);
                                    notes.push(n > 0 ? OSPolicy.fmt(tr.nat64Count, n) : tr.nat64None);
                                }
                                return notes.length ? el('div', {class: 'alert alert-info ospl-inline-alert'}, notes.join(' ')) : '';
                            }
                        },
                        {
                            id: 'mode_note', type: 'static', local: true, label: '', noLabel: true,
                            render: (fs) => {
                                const notes = [];
                                if (fs.get('central_snat') === '0' && Number(nat.snat_rules) > 0) {
                                    notes.push(OSPolicy.fmt(tr.keptRules, nat.snat_rules));
                                }
                                if (fs.get('central_snat') === '1' && nat.conflicts.length && nat.mode === 'policy') {
                                    notes.push(tr.blocked);
                                }
                                return notes.length ? el('div', {class: 'alert alert-info ospl-inline-alert'}, notes.join(' ')) : '';
                            }
                        },
                        {id: 'guest_agent', type: 'select', label: tr.guestAgent, help: tr.guestAgentHelp, optional: true}
                    ]
                },
                {
                    /* reference: VDOM settings, labelled "Receive LLDP" / "Transmit LLDP" like its interface settings, the default of every interface
                       whose LLDP setting is "Use global setting" (Network > Interfaces) */
                    id: 'lldp', title: tr.sectionLldp, fields: [
                        {id: 'lldp_rx', type: 'switch', label: tr.lldpRx, help: tr.lldpHelp, optional: true},
                        {id: 'lldp_tx', type: 'switch', label: tr.lldpTx, optional: true}
                    ]
                },
                {
                    /* Detected Devices (OPNsense.PolicyAssets), global like the LLDP defaults; the SNMP probe and its
                       credentials (write only, empty keeps the stored value) below the advanced options */
                    id: 'device-detection', title: tr.sectionDetection, fields: [
                        {id: 'asset_enabled', type: 'switch', label: tr.detEnabled, help: tr.detEnabledHelp, optional: true},
                        {id: 'asset_tcp', type: 'switch', label: tr.detTcp, help: tr.detTcpHelp, optional: true, visibleWhen: detOn},
                        {id: 'asset_logs', type: 'switch', label: tr.detLogs, help: tr.detLogsHelp, optional: true, visibleWhen: detOn},
                        {id: 'asset_history_hours', type: 'number', label: tr.detHistory, help: tr.detHistoryHelp, required: true, optional: true},
                        {id: 'asset_forget_days', type: 'number', label: tr.detForget, help: tr.detForgetHelp, required: true, optional: true},
                        {id: 'asset_snmp_probe', type: 'switch', label: tr.detSnmp, help: tr.detSnmpHelp, optional: true, advanced: true,
                            default: '0', visibleWhen: detOn},
                        {id: 'asset_snmp_version', type: 'select', label: tr.snmpVersion, optional: true, advanced: true, default: 'v2c',
                            visibleWhen: snmpOn},
                        {id: 'asset_snmp_community', type: 'text', inputType: 'password', label: tr.snmpCommunity, hint: tr.passwordHint,
                            optional: true, advanced: true, default: '', visibleWhen: (v) => snmpOn(v) && v.asset_snmp_version === 'v2c'},
                        {id: 'asset_snmp_user', type: 'text', label: tr.snmpUser, optional: true, advanced: true, default: '', visibleWhen: snmpV3},
                        {id: 'asset_snmp_level', type: 'select', label: tr.snmpLevel, optional: true, advanced: true, default: 'authPriv',
                            visibleWhen: snmpV3},
                        {id: 'asset_snmp_auth_proto', type: 'select', label: tr.snmpAuthProto, optional: true, advanced: true, default: 'SHA',
                            visibleWhen: (v) => snmpV3(v) && v.asset_snmp_level !== 'noAuthNoPriv'},
                        {id: 'asset_snmp_auth_pass', type: 'text', inputType: 'password', label: tr.snmpAuthPass, hint: tr.passwordHint,
                            optional: true, advanced: true, default: '', visibleWhen: (v) => snmpV3(v) && v.asset_snmp_level !== 'noAuthNoPriv'},
                        {id: 'asset_snmp_priv_proto', type: 'select', label: tr.snmpPrivProto, optional: true, advanced: true, default: 'AES',
                            visibleWhen: (v) => snmpV3(v) && v.asset_snmp_level === 'authPriv'},
                        {id: 'asset_snmp_priv_pass', type: 'text', inputType: 'password', label: tr.snmpPrivPass, hint: tr.passwordHint,
                            optional: true, advanced: true, default: '', visibleWhen: (v) => snmpV3(v) && v.asset_snmp_level === 'authPriv'}
                    ]
                }
            ],
            title: tr.title,
            returnUrl: '/ui/policy/system_settings',
            /* the clock is only set when the date / time were edited or manual time was just chosen */
            beforeSave: (record, f) => {
                const untouched = record.manual_date === String(f.record.manual_date) && record.manual_time === String(f.record.manual_time);
                if (record.time_mode !== 'manual' || (untouched && String(f.record.time_mode) === 'manual')) {
                    record.manual_date = '';
                    record.manual_time = '';
                }
                return record;
            },
            onChange: (id, value, f) => {
                const note = f.fieldset.widgets.mode_note;
                if (id === 'central_snat' && note && note.refresh) {
                    note.refresh();
                }
                const ipNote = f.fieldset.widgets.ipv_note;
                if (id === 'ip_versions' && ipNote && ipNote.refresh) {
                    ipNote.refresh();
                }
            },
            onSaved: (data) => {
                if (data && data.redirect) {
                    const url = window.location.protocol + '//' + window.location.hostname + ':' + data.redirect + window.location.pathname;
                    document.getElementById('settings_page').prepend(el('div', {class: 'alert alert-info'}, OSPolicy.fmt(tr.moving, data.redirect)));
                    window.setTimeout(() => { window.location.href = url; }, 8000);
                    return;
                }
                window.location.reload();
            },
            onCancel: () => { window.location.reload(); },
            aside: (frm, node) => O.infoAside(frm, node, {
                apiUrl: () => '/api/policy/system_settings/set/system',
                blocks: [conflictsBlock()],
                links: [
                    {href: '/ui/policy_net/dns', icon: 'fa-globe', text: tr.dns},
                    {href: '/ui/policy/policy', icon: 'fa-list-ol', text: tr.policies},
                    {href: '/ui/policy/vip', icon: 'fa-random', text: tr.vips},
                    {href: '/ui/policy/ip_pool', icon: 'fa-tint', text: tr.ipPools},
                    {href: '/system_general.php', icon: 'fa-cogs', text: tr.stockGeneral},
                    {href: '/system_advanced_admin.php', icon: 'fa-cogs', text: tr.stockAdmin},
                    {href: '/services_ntpd.php', icon: 'fa-clock-o', text: tr.stockNtp},
                    {href: '/system_advanced_firewall.php', icon: 'fa-cogs', text: tr.stockFirewall},
                    {href: '/ui/policy_report/events#q=category%3Alogin', icon: 'fa-bell', text: tr.events},
                    {href: '/ui/monit', icon: 'fa-heartbeat', text: tr.monit},
                    {href: '/ui/policy_net/assets', icon: 'fa-desktop', text: tr.assets},
                    {href: '/ui/policy_cert', icon: 'fa-certificate', text: tr.certificates}
                ]
            }),
            onLoaded: (f) => {
                O.compactHelp(f);
                /* "stored, leave empty to keep" only where an SNMP secret is stored */
                ['asset_snmp_community', 'asset_snmp_auth_pass', 'asset_snmp_priv_pass'].forEach((id) => {
                    const input = f.fieldset.rows[id] && f.fieldset.rows[id].querySelector('input');
                    if (input && String(f.record[id + '_set']) !== '1') {
                        input.placeholder = '';
                    }
                });
                /* deep links: #lldp (interface editor), #device-detection (Detected Devices), #acme (Certificates) */
                const openSection = () => {
                    const id = window.location.hash.replace(/^#/, '');
                    const node = id && f.sectionNodes && f.sectionNodes[id];
                    if (node) {
                        /* after the sections are laid out */
                        window.setTimeout(() => node.scrollIntoView({block: 'start'}), 300);
                    }
                };
                openSection();
                window.addEventListener('hashchange', openSection);
            }
        });
        /* IP versions: rollback timer of an unconfirmed change, confirmed automatically while this page reaches the firewall */
        OSPolicy.LocalInConfirm.mount(document.getElementById('localin_confirm'), {
            tr: {unconfirmed: tr.unconfirmed, confirmWithin: tr.confirmWithin, confirm: tr.confirm, revert: tr.revert,
                checking: tr.checking, confirmed: tr.confirmed, confirmFailed: tr.confirmFailed, autoFailed: tr.autoFailed,
                rolledBackAt: tr.rolledBackAt, revertedAt: tr.revertedAt, rolledBackWhen: tr.rolledBackWhen,
                nothingRestored: tr.nothingRestored, dismiss: tr.dismiss},
            onRolledBack: () => window.location.reload()
        });
        OSPolicy.List.api.get('/api/policy/nat/get', {}, true).then(function(res) {
            if (res.ok && res.data) {
                nat = {conflicts: res.data.conflicts || [], snat_rules: res.data.snat_rules || 0, mode: res.data.mode};
            }
            form.load();
        });
    });
</script>

<div id="localin_confirm"></div>
<div class="content-box ospl-page" id="settings_page">
    <div id="settings_editor"></div>
</div>
