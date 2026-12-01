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

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
{{ partial('OPNsense/PolicyReport/hovercard') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/localin_confirm.js') }}"></script>

<style>
    /* Local-In page only: implicit rows (Service/Port), takeover report, rollback dialog, settings tab */
    /* Local-In rollback timer banner / rollback notice (localin_confirm.js) */
    .lic-banner .alert { margin-bottom: 10px; }
    .lic-banner .lic-buttons { margin-left: 10px; display: inline-flex; gap: 6px; }
    .lic-banner .lic-msg { margin-top: 4px; }
    .lic-banner .lic-restored { margin: 4px 0 6px 18px; padding: 0; }
    /* Scan protection: blocked sources (same look as the locked-out addresses of System > Settings) */
    .osp-lockout-tools { display: flex; align-items: center; flex-wrap: wrap; gap: 8px; margin-bottom: 6px; }
    .osp-lockout-table { margin: 0; max-width: 1000px; }
    .osp-lockout-table td, .osp-lockout-table th { vertical-align: middle !important; white-space: nowrap; }
    .osp-lockout-check { width: 28px; }
    .osp-lockout-empty { padding: 4px 0; }
    .lip-settings {
        padding: 16px 20px;
        max-width: 980px;
    }
    .lip-settings-footer {
        display: flex;
        gap: 8px;
        padding-top: 12px;
        margin-top: 8px;
        border-top: 1px solid var(--osp-border, #ddd);
    }
    .lip-geo-head h4 {
        margin: 16px 0 4px;
        font-weight: 600;
    }
    .lip-port {
        display: inline-flex;
        align-items: baseline;
        flex-wrap: wrap;
        gap: .2em .5em;
    }
    .lip-family {
        padding: 0 .35em;
        border: 1px solid var(--osp-border);
        border-radius: 3px;
        font-size: .78em;
        line-height: 1.5em;
        opacity: .75;
        white-space: nowrap;
    }
    .lip-early {
        opacity: .55;
        cursor: help;
    }
    .lip-section {
        border-bottom: 1px solid var(--osp-border);
        font-size: var(--ospl-fs, 14px);
    }
    .lip-band {
        display: flex;
        align-items: center;
        gap: .5em;
        width: 100%;
        min-height: 2.3em;
        padding: .3em .75em;
        border: 0;
        border-top: 1px solid rgba(0, 0, 0, .25);
        border-bottom: 1px solid rgba(0, 0, 0, .25);
        background: var(--ospl-band, #3B4852);
        color: var(--ospl-band-text, #FFFFFF);
        font-weight: 600;
        text-align: left;
        cursor: pointer;
    }
    .lip-band:hover {
        background: #46545F;
    }
    .lip-band:focus-visible {
        outline: 2px solid var(--osp-accent);
        outline-offset: -2px;
    }
    .lip-band .lip-band-note {
        font-weight: 400;
        opacity: .8;
    }
    .lip-band .lip-count {
        display: inline-block;
        min-width: 1.5em;
        padding: 0 .4em;
        border-radius: 1em;
        background: #FFFFFF;
        color: var(--ospl-band, #3B4852);
        font-size: .85em;
        line-height: 1.5em;
        text-align: center;
    }
    .lip-band .lip-caret {
        width: 1em;
        opacity: .85;
    }
    .lip-table {
        width: 100%;
        table-layout: fixed;
        border-collapse: collapse;
    }
    .lip-table th {
        padding: .55em .6em;
        border-bottom: 1px solid var(--osp-border-strong);
        font-weight: 600;
        text-align: left;
        white-space: nowrap;
    }
    .lip-table td {
        height: 2.6em;
        padding: .45em .6em;
        border-bottom: 1px solid var(--osp-border);
        vertical-align: middle;
    }
    .lip-table tbody tr:last-child td {
        border-bottom: 0;
    }
    .ospl-page .lip-table .ospl-chip-label {
        overflow: visible;
        white-space: normal;
        text-overflow: clip;
    }
    .lip-desc {
        display: block;
        margin-top: .1em;
        font-size: .85em;
        opacity: .7;
        overflow-wrap: anywhere;
    }
    /* takeover report */
    .lip-report-body {
        padding: .75em;
    }
    .lip-summary {
        display: flex;
        flex-wrap: wrap;
        gap: .5em;
        margin-bottom: .75em;
    }
    .lip-stat {
        display: inline-flex;
        align-items: baseline;
        gap: .4em;
        padding: .3em .75em;
        border: 1px solid var(--osp-border);
        border-radius: var(--osp-radius);
        background: var(--osp-soft);
    }
    .lip-stat strong {
        font-size: 1.15em;
    }
    .lip-stat--warn {
        border-color: rgba(211, 158, 0, .55);
        background: rgba(211, 158, 0, .1);
    }
    .lip-result {
        display: inline-block;
        padding: 0 .5em;
        border-radius: 3px;
        font-size: .82em;
        font-weight: 600;
        line-height: 1.6em;
        text-transform: uppercase;
        white-space: nowrap;
    }
    .lip-result--converted {
        background: rgba(46, 139, 87, .14);
        color: #1F6B41;
    }
    .lip-result--kept {
        background: rgba(211, 158, 0, .16);
        color: #7A5B00;
    }
    .lip-result--duplicate,
    .lip-result--skipped,
    .lip-result--other {
        background: var(--osp-soft);
    }
    .lip-flags {
        margin: 0;
        padding-left: 1.1em;
        font-size: .9em;
    }
    .lip-flags li {
        color: #7A5B00;
    }
    .lip-report-table td {
        vertical-align: top;
    }
    /* rollback confirmation */
    .lip-rollback {
        font-size: 14px;
    }
    .lip-rollback-count {
        display: flex;
        align-items: center;
        gap: .75em;
        margin: .25em 0 .75em;
    }
    .lip-rollback-secs {
        min-width: 2.6em;
        font-size: 2em;
        font-weight: 700;
        font-variant-numeric: tabular-nums;
        text-align: right;
    }
    .lip-rollback-bar {
        height: 6px;
        border-radius: 3px;
        background: var(--osp-border);
        overflow: hidden;
    }
    .lip-rollback-bar > span {
        display: block;
        height: 100%;
        background: var(--osp-warn);
        transition: width .9s linear;
    }
    .lip-rollback-state {
        display: flex;
        align-items: flex-start;
        gap: .5em;
        margin-top: .9em;
    }
    .lip-rollback-state.is-ok {
        color: var(--osp-accept);
        font-weight: 600;
    }
    .lip-rollback-state.is-error {
        color: var(--osp-deny);
    }
    .lip-explain {
        margin: 0;
        padding-left: 1.1em;
    }
    .lip-explain li {
        margin-bottom: .35em;
    }
    .lip-explain li.is-active {
        font-weight: 600;
    }
</style>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy/local_in/';
        const editorUrl = '/ui/policy/local_in_edit';
        /* set by the editor after a save: the list applies (with rollback confirmation) when it opens */
        const FLASH_KEY = 'ospolicy.flash.local_in';
        sessionStorage.removeItem('ospolicy.pending.local_in');
        const formSettings = {{ formSettingsJson }};
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const tr = {
            id: "{{ lang._('ID') }}",
            name: "{{ lang._('Name') }}",
            source: "{{ lang._('Source') }}",
            destination: "{{ lang._('Destination') }}",
            schedule: "{{ lang._('Schedule') }}",
            action: "{{ lang._('Action') }}",
            log: "{{ lang._('Log') }}",
            ipVersion: "{{ lang._('IP version') }}",
            counters: "{{ lang._('Bytes / Hits') }}",
            all: "{{ lang._('all') }}",
            any: "{{ lang._('any') }}",
            allServices: "{{ lang._('ALL') }}",
            always: "{{ lang._('always') }}",
            both: "{{ lang._('IPv4 + IPv6') }}",
            logOn: "{{ lang._('Logging all sessions') }}",
            logOff: "{{ lang._('Not logged') }}",
            logAll: "{{ lang._('All') }}",
            logDisabled: "{{ lang._('Disabled') }}",
            packets: "{{ lang._('Hits (packets)') }}",
            bytes: "{{ lang._('Bytes') }}",
            states: "{{ lang._('Active sessions') }}",
            evaluations: "{{ lang._('Evaluations') }}",
            statsUnavailable: "{{ lang._('Statistics unavailable') }}",
            settings: "{{ lang._('Local-In settings') }}",
            openSettings: "{{ lang._('Settings') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            localInOff: "{{ lang._('Local-In policy is disabled: traffic to the firewall is handled by the regular firewall rules. The policies below are not enforced.') }}",
            settingsUnavailable: "{{ lang._('The Local-In settings could not be read.') }}",
            geoTitle: "{{ lang._('Geo Blocking') }}",
            scanTitle: "{{ lang._('Scan protection') }}",
            scanHelp: "{{ lang._('Blocks sources that scan this firewall or the networks behind it (TCP port scans and UDP scans): blocked connection attempts to many different ports within the detection window put the source on a block list for the block duration. Applied with the Local-In rollback timer.') }}",
            scanBlockedTitle: "{{ lang._('Blocked sources') }}",
            scanNone: "{{ lang._('No source is blocked.') }}",
            scanOff: "{{ lang._('Scan protection is off: the sources listed are not blocked.') }}",
            scanNotRunning: "{{ lang._('The scan detection is not running. Apply the Local-In settings.') }}",
            scanSource: "{{ lang._('Source') }}",
            scanReason: "{{ lang._('Detected') }}",
            scanRemaining: "{{ lang._('Remaining') }}",
            scanSince: "{{ lang._('Blocked since') }}",
            scanPorts: "{{ lang._('%n %p ports') }}",
            scanUnblock: "{{ lang._('Unblock') }}",
            scanUnblockAll: "{{ lang._('Unblock all') }}",
            scanUnblockConfirm: "{{ lang._('Unblock all %s sources now?') }}",
            scanUnblocked: "{{ lang._('Unblocked: %s') }}",
            scanUnblockFailed: "{{ lang._('The sources could not be unblocked.') }}",
            scanClientExempt: "{{ lang._('Your current address %a is never blocked (%r).') }}",
            scanClientNotExempt: "{{ lang._('Your current address %a is not exempt. It is only blocked if it scans, but consider adding it to the Never lock out list (System > Settings) or to the exceptions.') }}",
            scanRefresh: "{{ lang._('Refresh') }}",
            scanAddresses: "{{ lang._('Addresses') }}",
            scanSelectAddresses: "{{ lang._('Select addresses') }}",
            scanExceptionsEmpty: "{{ lang._('None') }}",
            geoNone: "{{ lang._('Off') }}",
            geoHelp: "{{ lang._('Blocks connections to this firewall from the countries of a Geo Blocking profile on the selected interfaces: VPN listeners (IPsec, OpenVPN, WireGuard), administrative access and every other service, before the Local-In policies. Also while the Local-In policies are off. The Never lock out list, the networks connected to the interface and private addresses are never blocked. Applied with the Local-In rollback timer.') }}",
            geoBlocked: "{{ lang._('Your current address %a (%c) would be blocked on %i: you would lose access. Add it to the exceptions of the profile or to the Never lock out list; the apply would be rolled back.') }}",
            geoSafe: "{{ lang._('Your current address %a is not blocked (%r).') }}",
            geoReasons: {
                private: "{{ lang._('private address') }}", exception: "{{ lang._('exception of the profile') }}",
                never_lockout: "{{ lang._('Never lock out list') }}", connected: "{{ lang._('network of the interface') }}",
                allowed: "{{ lang._('country not blocked') }}", country: "{{ lang._('connection arrives on another interface') }}",
                no_country: "{{ lang._('connection arrives on another interface') }}"
            },
            emptyText: "{{ lang._('No Local-In policies yet. Traffic to the firewall is decided by the administrative access of the interfaces, the system services and the implicit deny.') }}",
            createFirst: "{{ lang._('Create New Local-In Policy') }}",
            firewallPolicy: "{{ lang._('Firewall Policy') }}",
            /* implicit groups */
            from: "{{ lang._('From') }}",
            servicePort: "{{ lang._('Service/Port') }}",
            custom: "{{ lang._('Custom') }}",
            groupAdmin: "{{ lang._('Implicit - Admin') }}",
            groupDefault: "{{ lang._('Implicit - Default') }}",
            groupNetwork: "{{ lang._('Implicit - Network provided') }}",
            groupOther: "{{ lang._('Implicit - Other') }}",
            early: "{{ lang._('Evaluated before the Custom policies') }}",
            protection: "{{ lang._('System protections') }}",
            antilockout: "{{ lang._('Anti-lockout: admin ports not ticked') }}",
            implicitDenyStrict: "{{ lang._('Implicit Deny (strict)') }}",
            implicitDenySystem: "{{ lang._('Implicit Deny (system default deny)') }}",
            noImplicit: "{{ lang._('The implicit rules could not be read.') }}",
            adminPortsTitle: "{{ lang._('Management port mismatch:') }}",
            adminPortsFix: "{{ lang._('Use ADMIN-HTTPS / ADMIN-SSH') }}",
            adminPortsFixTitle: "{{ lang._('Replace the pinned HTTPS / SSH services of these policies by the built-in services that follow the management ports, then apply (rollback timer).') }}",
            /* takeover report */
            report: "{{ lang._('Takeover report') }}",
            reportNote: "{{ lang._('legacy firewall rules converted at install time') }}",
            converted: "{{ lang._('Converted') }}",
            keptStock: "{{ lang._('Kept as legacy rule') }}",
            flagged: "{{ lang._('Flagged') }}",
            duplicates: "{{ lang._('Skipped as duplicate') }}",
            toLocalIn: "{{ lang._('to Local-In') }}",
            toPolicy: "{{ lang._('to Firewall Policy') }}",
            origin: "{{ lang._('Origin') }}",
            originalRule: "{{ lang._('Original rule') }}",
            result: "{{ lang._('Result') }}",
            targets: "{{ lang._('Target policies') }}",
            notes: "{{ lang._('Flags / notes') }}",
            generated: "{{ lang._('Generated') }}",
            mode: "{{ lang._('Mode') }}",
            noItems: "{{ lang._('No rules were taken over.') }}",
            resultLabels: {
                converted: "{{ lang._('converted') }}",
                kept: "{{ lang._('kept') }}",
                duplicate: "{{ lang._('duplicate') }}",
                skipped: "{{ lang._('skipped') }}"
            },
            /* apply with rollback */
            applyTitle: "{{ lang._('Apply Local-In changes') }}",
            pageHelp: "{{ lang._('Administrative Access of the interfaces opens the management services (Network: Interfaces). Local-In policies only restrict traffic to the firewall: the first matching policy decides, DENY drops the traffic, ACCEPT opens nothing (it only exempts the traffic from later denies). Custom policies are evaluated before the implicit ones.') }}",
            adminAccess: "{{ lang._('Administrative Access') }}",
            appliedToast: "{{ lang._('Local-In changes applied and confirmed') }}",
            applyFailed: "{{ lang._('The changes could not be applied.') }}",
            applyNoAnswer: "{{ lang._('The firewall did not answer. If the change cut this session off, the previous Local-In configuration comes back within 60 seconds; reload this page afterwards.') }}",
            waiting: "{{ lang._('Applied. Waiting for the firewall to finish reloading...') }}",
            confirmWithin: "{{ lang._('Confirm the change within %s s or it is rolled back.') }}",
            seconds: "{{ lang._('s') }}",
            checking: "{{ lang._('Checking that this session still reaches the firewall...') }}",
            confirmed: "{{ lang._('Change confirmed. The new Local-In policy is active.') }}",
            refusedTail: "{{ lang._('The previous configuration comes back when the timer ends.') }}",
            confirmFailed: "{{ lang._('The confirmation did not get through. If this page can not reach the firewall any more, the previous configuration comes back when the timer ends.') }}",
            rolledBack: "{{ lang._('The change was not confirmed in time: the previous Local-In configuration has been restored.') }}",
            unreachable: "{{ lang._('The firewall does not answer. The previous configuration should be active again; reload this page once the firewall is reachable.') }}",
            confirm: "{{ lang._('Confirm') }}",
            close: "{{ lang._('Close') }}",
            enableWarning: "{{ lang._('Once applied, traffic to the firewall that no Local-In policy, administrative access or system service accepts is blocked. The change is applied with a 60 second rollback timer.') }}",
            warning: "{{ lang._('Warning:') }}",
            denySystem: "{{ lang._('System') }}",
            denyStrict: "{{ lang._('Strict') }}",
            denySystemHelp: "{{ lang._('System: traffic falls through to the automatic system rules, then the system default deny.') }}",
            denyStrictHelp: "{{ lang._('Strict: everything else is blocked at the end of the Local-In policy; only the system services listed under Implicit pass.') }}"
        };
        Object.keys(tr).forEach((key) => {
            if (typeof tr[key] === 'string') {
                tr[key] = util.decodeEntities(tr[key]);
            }
        });
        OSPolicy.setI18n({
            exportTitle: "{{ lang._('Export') }}",
            refEdit: "{{ lang._('Edit') }}",
            refShow: "{{ lang._('Show in list') }}",
            refOpen: "{{ lang._('Open page') }}",
            refAddress: "{{ lang._('Address') }}",
            refService: "{{ lang._('Service') }}",
            refServiceGroup: "{{ lang._('Service group') }}",
            refInterface: "{{ lang._('Interface') }}",
            refThreatFeed: "{{ lang._('Threat feed') }}",
            refCountry: "{{ lang._('Country') }}",
            refAny: "{{ lang._('any') }}",
            exportCsv: "{{ lang._('CSV') }}",
            exportJson: "{{ lang._('JSON') }}",
            addFilter: "{{ lang._('Add filter') }}",
            filterableColumns: "{{ lang._('Filterable Columns') }}",
            filter: "{{ lang._('Filter') }}",
            filterColumn: "{{ lang._('Filter...') }}",
            contains: "{{ lang._('Contains') }}",
            exactMatch: "{{ lang._('Exact Match') }}",
            suggestions: "{{ lang._('Suggestions') }}",
            noSuggestions: "{{ lang._('No values') }}",
            applyFilter: "{{ lang._('Apply') }}",
            removeFilter: "{{ lang._('Remove filter') }}",
            filterValues: "{{ lang._('Value') }}",
            addValue: "{{ lang._('Add value') }}",
            filterByColumn: "{{ lang._('Filter by %s') }}",
            hideColumn: "{{ lang._('Hide column') }}",
            insert: "{{ lang._('Insert') }}",
            insertAbove: "{{ lang._('Policy above') }}",
            insertBelow: "{{ lang._('Policy below') }}",
            setStatus: "{{ lang._('Set Status') }}",
            more: "{{ lang._('More') }}",
            view: "{{ lang._('View') }}",
            selectedCount: "{{ lang._('%s selected') }}",
            countOf: "{{ lang._('%1 of %2') }}",
            createNew: "{{ lang._('Create new') }}",
            selectRow: "{{ lang._('Select') }}",
            selectAll: "{{ lang._('Select all') }}",
            unappliedHelp: "{{ lang._('Local-In changes are only activated by this Apply (with automatic rollback).') }}"
        });

        /* null until loaded once; a failed refresh keeps the last values */
        let stats = null;
        let general = null;
        let generalFailed = false;
        let implicitData = null;
        let implicitFailed = false;
        let ifNames = null;
        let rowCount = -1;
        let serverPending = false;

        /* ---------- helpers ---------- */

        const ifName = function(key, fallback) {
            const n = ifNames && ifNames[key];
            if (!n || !n.name) {
                return fallback;
            }
            return n.alias && n.alias !== n.name ? n.name + ' (' + n.alias + ')' : n.name;
        };
        const isAnyInterface = (row) => {
            const keys = L.splitList(row.interface);
            return keys.length === 0 || keys.indexOf('any') !== -1;
        };
        const interfaceItems = function(row) {
            const keys = L.splitList(row.interface);
            const items = L.pairs(row, 'interface');
            if (keys.length && items.length === keys.length && items.every((it, i) => it.value === keys[i])) {
                return items.map((it) => ({value: it.value, label: ifName(it.value, it.label)}));
            }
            return items;
        };
        const anyChip = (label) => L.chip(label, 'fa-asterisk', {cls: 'ospl-chip--any'});
        const interfaceChips = (row) => (isAnyInterface(row)
            ? L.chipList([anyChip(tr.any)])
            : L.chipList(interfaceItems(row).map((it) => L.chip(it.label, 'fa-exchange', {title: it.label + (it.value !== it.label ? ' (' + it.value + ')' : ''),
                ref: L.refInterface(it.value), card: ['intf', it.value]}))));
        const interfaceText = (row) => (isAnyInterface(row) ? tr.any : interfaceItems(row).map((it) => it.label).join(', '));
        const familyText = (family) => (family === 'inet' ? 'IPv4' : (family === 'inet6' ? 'IPv6' : tr.both));
        const counterLabels = {packets: tr.packets, bytes: tr.bytes, states: tr.states, evaluations: tr.evaluations};
        const hitsFor = (uuid) => (stats ? (stats[uuid] || null) : undefined);
        const addressValues = function(row, field) {
            const meta = row['alias_meta_' + field];
            const items = Array.isArray(meta) && meta.length ? meta : L.splitList(row[field] || 'any').map((v) => ({value: v, '%value': v}));
            return items.map((i) => (i.value === 'any' ? tr.all : L.plainText(i['%value'] || i.value)));
        };

        /* ---------- implicit rules (read-only pinned groups) ---------- */

        /* display order of the groups: Custom (the policies) first */
        const GROUPS = ['admin', 'default', 'network', 'other'];
        const groupLabels = {admin: tr.groupAdmin, default: tr.groupDefault, network: tr.groupNetwork, other: tr.groupOther};

        function implicitName(rule) {
            switch (rule.section) {
                case 'implicit_deny':
                    return implicitData && implicitData.implicit_deny === 'strict' ? tr.implicitDenyStrict : tr.implicitDenySystem;
                case 'antilockout':
                    return tr.antilockout;
                case 'protection':
                    return rule.service === 'ALL' ? tr.protection : L.plainText(rule.description || rule.service || '');
                default:
                    return L.plainText(rule.description || rule.service || '');
            }
        }

        /** list rows of the implicit rules: group order, evaluation order within a group */
        function implicitRows() {
            if (!implicitData) {
                return [];
            }
            const rows = implicitData.rows.map((rule, i) => ({
                uuid: 'implicit:' + i,
                _pinGroup: GROUPS.indexOf(rule.group) !== -1 ? rule.group : 'other',
                implicit: rule,
                name: implicitName(rule)
            }));
            return GROUPS.reduce((out, group) => out.concat(rows.filter((row) => row._pinGroup === group)), []);
        }

        const imp = (row) => (row._pinned ? row.implicit : null);
        const impInterface = (rule) => (rule.interface ? ifName(rule.interface, String(rule.interface_name || rule.interface)) : '');
        const impPort = (rule) => String(rule.port || 'Any');
        const impTitle = (rule) => [
            implicitName(rule),
            [rule.service && rule.service !== 'ALL' ? rule.service : '', rule.proto, impPort(rule)].filter(Boolean).join(' '),
            rule.family ? familyText(rule.family) : '',
            rule.early ? tr.early : ''
        ].filter(Boolean).join('\n');
        const blank = () => '';

        /** column parts for an implicit row (cell render / text / filter values) */
        const implicitCell = {
            sequence: (rule) => (rule.early ? el('span', {class: 'lip-early', title: tr.early}, util.icon('fa-level-up')) : ''),
            name: (rule) => el('span', {class: 'ospl-policy-name'}, el('span', {class: 'ospl-policy-name-text', text: implicitName(rule)})),
            interface: (rule) => L.chipList([impInterface(rule)
                ? L.chip(impInterface(rule), 'fa-exchange', {ref: L.refInterface(rule.interface), card: ['intf', rule.interface]})
                : anyChip(tr.any)]),
            services: (rule) => el('span', {class: 'lip-port', title: impTitle(rule)}, [
                el('span', {text: impPort(rule)}),
                rule.family ? el('span', {class: 'lip-family', text: familyText(rule.family)}) : null
            ]),
            action: (rule) => L.actionBadge(rule.action === 'deny' ? 'deny' : 'accept'),
            ipprotocol: (rule) => el('span', {text: familyText(rule.family)}),
            log: (rule) => (rule.section === 'implicit_deny' && general
                ? el('span', {class: ['ospl-log', general.implicit_deny_log === '1' ? 'is-on' : 'is-off']}, [
                    util.icon(general.implicit_deny_log === '1' ? 'fa-check-circle' : 'fa-times-circle'),
                    el('span', {text: general.implicit_deny_log === '1' ? tr.logAll : tr.logDisabled})
                ])
                : el('span', {class: 'ospl-muted', text: '—'})),
            hits: (rule) => (rule.stats ? L.counters(rule.stats, counterLabels) : el('span', {class: 'ospl-counters ospl-muted', text: '—'}))
        };
        const implicitText = {
            name: (rule) => implicitName(rule),
            interface: (rule) => impInterface(rule) || tr.any,
            services: (rule) => impPort(rule) + (rule.service && rule.service !== 'ALL' ? ' ' + rule.service : ''),
            action: (rule) => (rule.action === 'deny' ? 'DENY' : 'ACCEPT'),
            ipprotocol: (rule) => familyText(rule.family),
            log: (rule) => (rule.section === 'implicit_deny' && general ? (general.implicit_deny_log === '1' ? tr.logAll : tr.logDisabled) : ''),
            hits: (rule) => (rule.stats ? L.countersText(rule.stats) : '')
        };
        const implicitValues = {
            services: (rule) => [impPort(rule), rule.service && rule.service !== 'ALL' ? rule.service : ''],
            action: (rule) => [implicitText.action(rule)]
        };

        /** column definition helper: the policy render/text/values, or the implicit ones on pinned rows */
        function col(def) {
            const id = def.id;
            const render = def.render || ((r) => def.text(r));
            const text = def.text;
            const values = def.values;
            return Object.assign({}, def, {
                render: (r) => (imp(r) ? (implicitCell[id] || blank)(imp(r)) : render(r)),
                text: (r) => (imp(r) ? (implicitText[id] || blank)(imp(r)) : text(r)),
                values: (r) => (imp(r)
                    ? (implicitValues[id] ? implicitValues[id](imp(r)) : [(implicitText[id] || blank)(imp(r))]).filter(Boolean)
                    : (values ? values(r) : [text(r)]))
            });
        }

        /* ---------- data ---------- */

        function load() {
            return Promise.all([
                L.api.search(endpoint + 'search_policy'),
                L.api.get(endpoint + 'stats', {}, true),
                L.api.get(endpoint + 'get', {}, true),
                L.api.get(endpoint + 'implicit', {}, true),
                L.api.get(endpoint + 'takeover_report', {}, true),
                /* optional, provided by the interfaces module */
                ifNames === null ? L.api.get('/api/policy_net/interfaces/names', {}, true) : Promise.resolve(null)
            ]).then(function(res) {
                if (res[1].ok && res[1].data && typeof res[1].data.stats === 'object') {
                    stats = res[1].data.stats || {};
                }
                const settings = res[2].ok && res[2].data && res[2].data.localin ? res[2].data.localin.general : null;
                generalFailed = !settings;
                if (settings) {
                    general = settings;
                }
                const implicit = res[3].ok && res[3].data && Array.isArray(res[3].data.rows) ? res[3].data : null;
                implicitFailed = !implicit;
                if (implicit) {
                    implicitData = implicit;
                }
                /*
                 * The server knows whether the saved Local-In configuration differs from the last confirmed one.
                 * Changes are applied right away; this is only left over when an apply failed (banner with Apply).
                 */
                if (implicit && typeof implicit.pending === 'boolean') {
                    serverPending = implicit.pending;
                    paintBanner();
                }
                if (res[5] !== null) {
                    ifNames = res[5].ok && res[5].data && typeof res[5].data === 'object' && !Array.isArray(res[5].data) ? res[5].data : {};
                }
                const rows = (res[0] || []).map((row) => Object.assign(row, {hits: hitsFor(row.uuid)}));
                rowCount = rows.length;
                paintState();
                paintReport(res[4].ok && res[4].data ? res[4].data : null);
                return rows;
            });
        }

        /* ---------- columns (order: ID, From, Source, Destination, Service/Port, Schedule, Action) ---------- */

        const columns = [
            col({id: 'sequence', title: tr.id, minWidth: 58, width: 66, grow: 0, fixed: true, priority: 0, text: (r) => String(r.sequence)}),
            col({
                id: 'name', title: tr.name, visible: false, minWidth: 150, grow: 2.2, priority: 3, fitMax: 30,
                render: (r) => el('span', {class: 'ospl-policy-name'}, el('span', {class: 'ospl-policy-name-text', text: String(r.name || '')})),
                text: (r) => String(r.name || '')
            }),
            col({id: 'interface', title: tr.from, minWidth: 110, grow: 1.2, priority: 1, render: interfaceChips, text: interfaceText,
                values: (r) => (isAnyInterface(r) ? [tr.any] : interfaceItems(r).map((it) => it.label))}),
            col({id: 'source', title: tr.source, minWidth: 130, grow: 2, priority: 2, fitMax: 14, render: (r) => L.addressChips(r, 'source'),
                text: (r) => L.addressText(r, 'source'), values: (r) => addressValues(r, 'source')}),
            col({id: 'destination', title: tr.destination, minWidth: 130, grow: 1.6, priority: 3, fitMax: 14, render: (r) => L.addressChips(r, 'destination'),
                text: (r) => L.addressText(r, 'destination'), values: (r) => addressValues(r, 'destination')}),
            col({id: 'services', title: tr.servicePort, minWidth: 110, grow: 1.5, priority: 1, render: (r) => L.serviceChips(r, 'services', tr.allServices),
                text: (r) => L.serviceText(r, 'services', tr.allServices),
                values: (r) => ((r.services_meta || []).length ? r.services_meta.map((m) => m.name) : [tr.allServices])}),
            col({
                id: 'schedule', title: tr.schedule, minWidth: 90, grow: 0.8, priority: 5,
                render: (r) => L.chipList([L.chip(r.schedule ? L.plainText(r['%schedule'] || r.schedule) : tr.always, 'fa-clock-o')]),
                text: (r) => (r.schedule ? L.plainText(r['%schedule'] || r.schedule) : tr.always)
            }),
            col({id: 'action', title: tr.action, minWidth: 104, grow: 0.5, priority: 0, render: (r) => L.actionBadge(r.action),
                text: (r) => (r.action === 'accept' ? 'ACCEPT' : 'DENY')}),
            col({
                id: 'ipprotocol', title: tr.ipVersion, visible: false, minWidth: 96, grow: 0.5, priority: 6,
                render: (r) => el('span', {text: familyText(r.ipprotocol)}),
                text: (r) => familyText(r.ipprotocol)
            }),
            col({
                id: 'log', title: tr.log, visible: false, minWidth: 84, grow: 0.4, priority: 4,
                render: (r) => el('span', {class: ['ospl-log', r.log === '1' ? 'is-on' : 'is-off'], title: r.log === '1' ? tr.logOn : tr.logOff}, [
                    util.icon(r.log === '1' ? 'fa-check-circle' : 'fa-times-circle'),
                    el('span', {text: r.log === '1' ? tr.logAll : tr.logDisabled})
                ]),
                text: (r) => (r.log === '1' ? tr.logAll : tr.logDisabled)
            }),
            col({
                id: 'hits', title: tr.counters, visible: false, minWidth: 116, grow: 0.6, align: 'right', headerAlign: 'right', priority: 5,
                filterable: false,
                render: (r) => (r.hits === undefined
                    ? el('span', {class: 'ospl-counters ospl-muted', title: tr.statsUnavailable, text: '—'})
                    : L.counters(r.hits, counterLabels)),
                text: (r) => (r.hits === undefined ? '' : L.countersText(r.hits))
            })
        ];

        /* ---------- actions ---------- */

        const go = (url) => { window.location.href = url; };
        const query = (params) => '?' + new URLSearchParams(params).toString();
        let list = null;

        const actions = {
            create: () => go(editorUrl),
            edit: (row) => go(editorUrl + '/' + encodeURIComponent(row.uuid)),
            clone: (row) => go(editorUrl + query({clone: row.uuid})),
            insert: function(row, where) {
                let before = row;
                if (where === 'below') {
                    const idx = list.rows.indexOf(list.byUuid[row.uuid]);
                    before = list.rows[idx + 1] || null;
                }
                go(before ? editorUrl + query({before: before.uuid}) : editorUrl);
            },
            /* every change is applied right away, with the rollback confirmation (applyLater) */
            remove: (rows) => L.api.sequential(rows, (row) => L.api.post(endpoint + 'del_policy/' + encodeURIComponent(row.uuid))).then(applyLater),
            toggle: (rows, enable) => L.api.sequential(rows,
                (row) => L.api.post(endpoint + 'toggle_policy/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'))).then(applyLater),
            move: (uuids, before) => L.api.post(endpoint + 'move_policy_before/' + uuids.join(',') + '/' + encodeURIComponent(before)).then(applyLater),
            moveEnd: (uuids) => L.api.post(endpoint + 'move_policy_end/' + uuids.join(',')).then(applyLater)
        };

        list = new L('#localin_list', {
            id: 'local_in',
            load: load,
            columns: columns,
            /* one view: the Custom policies (draggable, evaluated in this order), then the implicit groups */
            views: [{id: 'sequence', label: '', movable: true, groupBy: () => 'custom', groupLabel: () => tr.custom}],
            defaultView: 'sequence',
            primaryColumn: 'sequence',
            pinned: implicitRows,
            pinnedGroupLabel: (key) => groupLabels[key] || groupLabels.other,
            filterPinned: true,
            groupCountBadge: true,
            checkboxes: true,
            label: (row) => (row.sequence ? row.sequence + ' ' : '') + row.name,
            actions: actions,
            leftTools: [],
            selectionToolbar: false,
            inlineActions: true,
            exportFormats: ['csv', 'json'],
            filterBuilder: true,
            headerMenu: true,
            menuStyle: 'grouped',
            statusBar: true,
            responsive: true,
            /* no "pending" option: changes are applied right away, the banner only stays after a failed apply */
            empty: {text: tr.emptyText, createLabel: tr.createFirst}
        });

        list.setFooter([util.icon('fa-info-circle'), ' ', tr.pageHelp, ' ',
            el('a', {href: '/ui/policy_net/interfaces', text: tr.adminAccess})]);

        const reportNode = el('div', {class: 'lip-section lip-report', hidden: true});
        list.root.appendChild(reportNode);

        /* ---------- state notice ---------- */

        function paintState() {
            /* without policies the implicit groups still show; the table only goes when there is nothing at all */
            list.tableNode.hidden = rowCount === 0 && !(implicitData && implicitData.rows.length);
            if (general && general.enabled === '0') {
                list.setNotice([
                    util.icon('fa-info-circle'),
                    el('span', {text: tr.localInOff + ' '}),
                    el('button', {type: 'button', class: 'btn btn-link btn-xs', text: tr.openSettings, on: {click: openSettings}})
                ], 'info');
            } else if (generalFailed) {
                list.setNotice([util.icon('fa-info-circle'), el('span', {text: ' ' + tr.settingsUnavailable})], 'info');
            } else if (implicitFailed && !implicitData) {
                list.setNotice([util.icon('fa-exclamation-triangle'), el('span', {text: ' ' + tr.noImplicit})], 'warning');
            } else if (adminPortWarnings().messages.length) {
                /* a policy pins a former GUI / SSH port (e.g. after System: Settings: Administration changed it) */
                const warn = adminPortWarnings();
                const stale = warn.mismatches.map((m) => m.uuid).filter((u, i, all) => all.indexOf(u) === i);
                list.setNotice([
                    util.icon('fa-exclamation-triangle'),
                    el('strong', {text: ' ' + tr.adminPortsTitle + ' '}),
                    el('span', {class: 'lip-admin-ports'}, warn.messages.map((m) => el('span', {style: {display: 'block'}, text: m}))),
                    stale.length ? el('button', {
                        type: 'button', class: 'btn btn-default btn-xs', 'data-osp-write': '1', text: tr.adminPortsFix, title: tr.adminPortsFixTitle,
                        on: {click: () => L.api.post(endpoint + 'admin_services', {uuids: stale.join(',')}).then(applyLater)}
                    }) : null
                ], 'danger');
            } else {
                list.setNotice(null);
            }
        }

        /* AdminPorts::warnings() from the implicit rows request */
        function adminPortWarnings() {
            const data = implicitData && implicitData.admin_ports && typeof implicitData.admin_ports === 'object' ? implicitData.admin_ports : {};
            return {
                messages: Array.isArray(data.messages) ? data.messages.map(String) : [],
                mismatches: Array.isArray(data.mismatches) ? data.mismatches : []
            };
        }

        /* collapsible bands outside the table (takeover report), state remembered per browser */
        const collapsed = JSON.parse(localStorage.getItem('ospolicy.local_in.collapsed') || '{}');

        function band(key, iconCls, title, note, count, body) {
            const open = !collapsed[key];
            const caret = util.icon(open ? 'fa-minus-square-o lip-caret' : 'fa-plus-square-o lip-caret');
            const btn = el('button', {type: 'button', class: 'lip-band', 'aria-expanded': open ? 'true' : 'false'}, [
                caret, util.icon(iconCls), el('span', {text: title}),
                count !== null ? el('span', {class: 'lip-count', text: String(count)}) : null,
                note ? el('span', {class: 'lip-band-note', text: '· ' + note}) : null
            ]);
            body.hidden = !open;
            btn.addEventListener('click', function() {
                const now = body.hidden;
                body.hidden = !now;
                btn.setAttribute('aria-expanded', now ? 'true' : 'false');
                caret.className = 'fa fa-fw ' + (now ? 'fa-minus-square-o' : 'fa-plus-square-o') + ' lip-caret';
                collapsed[key] = !now;
                localStorage.setItem('ospolicy.local_in.collapsed', JSON.stringify(collapsed));
            });
            return [btn, body];
        }

        /* ---------- takeover report ---------- */

        function paintReport(data) {
            util.clear(reportNode);
            const report = data && data.status === 'ok' && data.report && typeof data.report === 'object' ? data.report : null;
            reportNode.hidden = !report;
            if (!report) {
                return;
            }
            const summary = report.summary && typeof report.summary === 'object' ? report.summary : {};
            const items = Array.isArray(report.items) ? report.items : [];
            const num = (v) => (v === undefined || v === null || isNaN(Number(v)) ? null : Number(v));
            const count = (key, fallback) => {
                const value = num(summary[key]);
                return value !== null ? value : fallback;
            };
            const byResult = (r) => items.filter((it) => it && it.result === r).length;
            const flaggedCount = items.filter((it) => it && Array.isArray(it.flags) && it.flags.length).length;
            const stat = (label, value, cls) => el('span', {class: ['lip-stat', cls]}, [el('strong', {text: String(value)}), el('span', {text: label})]);
            const converted = count('converted', byResult('converted'));
            const parts = [];
            if (num(summary.local_in) !== null || num(summary.firewall) !== null) {
                parts.push((num(summary.local_in) || 0) + ' ' + tr.toLocalIn, (num(summary.firewall) || 0) + ' ' + tr.toPolicy);
            }
            const flagged = count('flagged', flaggedCount);
            const stats = el('div', {class: 'lip-summary'}, [
                stat(tr.converted + (parts.length ? ' (' + parts.join(', ') + ')' : ''), converted),
                stat(tr.keptStock, count('kept', byResult('kept')), count('kept', byResult('kept')) ? 'lip-stat--warn' : ''),
                stat(tr.flagged, flagged, flagged ? 'lip-stat--warn' : ''),
                stat(tr.duplicates, count('duplicates', byResult('duplicate')))
            ]);
            const meta = [];
            if (report.generated) {
                const when = typeof report.generated === 'number' ? new Date(report.generated * 1000) : new Date(String(report.generated));
                meta.push(tr.generated + ': ' + (isNaN(when.getTime()) ? String(report.generated) : when.toLocaleString()));
            }
            if (report.mode) {
                meta.push(tr.mode + ': ' + String(report.mode));
            }
            const targetCell = function(item) {
                const targets = Array.isArray(item.targets) ? item.targets : [];
                if (!targets.length) {
                    return el('span', {class: 'ospl-muted', text: '—'});
                }
                return L.chipList(targets.map(function(target) {
                    target = target || {};
                    const local = target.type === 'local_in';
                    const label = String(target.name || target.uuid || '?') + (String(target.enabled) === '0' ? ' (' + tr.disabled + ')' : '');
                    const node = L.chip(label, local ? 'fa-sign-in' : 'fa-list-ol', {title: (local ? 'Local-In' : tr.firewallPolicy) + ': ' + label});
                    if (target.uuid && /^[0-9a-f-]{36}$/i.test(String(target.uuid))) {
                        return el('a', {href: (local ? editorUrl : '/ui/policy/policy_edit') + '/' + encodeURIComponent(target.uuid)}, node);
                    }
                    return node;
                }));
            };
            const notesCell = function(item) {
                const flags = Array.isArray(item.flags) ? item.flags.filter((f) => f !== null && f !== undefined && String(f) !== '') : [];
                return [
                    flags.length ? el('ul', {class: 'lip-flags'}, flags.map((f) => el('li', {text: String(f)}))) : null,
                    item.reason ? el('div', {class: 'lip-desc', text: String(item.reason)}) : null,
                    !flags.length && !item.reason ? el('span', {class: 'ospl-muted', text: '—'}) : null
                ];
            };
            const resultCell = function(item) {
                const r = String(item.result || '');
                const known = ['converted', 'kept', 'duplicate', 'skipped'].indexOf(r) !== -1;
                return el('span', {class: ['lip-result', 'lip-result--' + (known ? r : 'other')], text: tr.resultLabels[r] || r || '?'});
            };
            const table = items.length ? el('table', {class: 'lip-table lip-report-table'}, [
                el('colgroup', {}, ['14%', '28%', '11%', '24%', '23%'].map((w) => el('col', {style: {width: w}}))),
                el('thead', {}, el('tr', {}, [tr.origin, tr.originalRule, tr.result, tr.targets, tr.notes].map((h) => el('th', {text: h})))),
                el('tbody', {}, items.filter((it) => it && typeof it === 'object').map((item) => el('tr', {}, [
                    el('td', {text: String(item.origin || '')}),
                    el('td', {}, [
                        el('span', {text: String(item.description || '')}),
                        item.id ? el('span', {class: 'lip-desc', text: String(item.id)}) : null
                    ]),
                    el('td', {}, resultCell(item)),
                    el('td', {}, targetCell(item)),
                    el('td', {}, notesCell(item))
                ])))
            ]) : el('div', {class: 'ospl-muted', text: tr.noItems});
            if (collapsed.report === undefined) {
                collapsed.report = true;
            }
            util.append(reportNode, band('report', 'fa-file-text-o', tr.report, [tr.reportNote].concat(meta).join(' · '), items.length,
                el('div', {class: 'lip-report-body'}, [stats, table])));
        }

        /* ---------- page tabs: the list and the settings (former slide-out) ---------- */

        let settingsBuilt = false;
        function showTab(tab) {
            const settings = tab === 'settings';
            document.getElementById('localin_list').hidden = settings;
            document.getElementById('localin_settings').hidden = !settings;
            document.querySelectorAll('#localin_tabs li').forEach((li) => li.classList.toggle('active',
                li.querySelector('a').dataset.lipTab === tab));
            if (settings && !settingsBuilt) {
                settingsBuilt = true;
                buildSettings(document.getElementById('localin_settings'));
            }
        }
        /* old links / buttons that opened the slide-out go to the Settings tab */
        function openSettings() {
            history.replaceState(null, '', '#settings');
            showTab('settings');
        }
        document.querySelectorAll('#localin_tabs a').forEach(function(a) {
            a.addEventListener('click', function(e) {
                e.preventDefault();
                history.replaceState(null, '', a.dataset.lipTab === 'settings' ? '#settings' : window.location.pathname);
                showTab(a.dataset.lipTab);
            });
        });
        window.addEventListener('hashchange', () => showTab(window.location.hash === '#settings' ? 'settings' : 'list'));

        function buildSettings(panel) {
            const xmlFields = (OSPolicy.Form.sectionsFromFormXml(formSettings, 'localin.general')[0] || {fields: []}).fields;
            const fields = [];
            let geoProfiles = [];
            let geoCheck = null;
            const geoOn = (values) => !!values.geo_profile;
            const scanOn = (values) => values.scan_enabled === '1';
            let scanNode = null;
            xmlFields.forEach(function(f) {
                if (f.id === 'geo_profile') {
                    fields.push({
                        id: 'geo_heading', type: 'static', local: true, label: '', noLabel: true,
                        render: () => el('div', {class: 'lip-geo-head'}, [el('h4', {text: tr.geoTitle}), el('p', {class: 'osp-help', text: tr.geoHelp})])
                    });
                    fields.push(Object.assign({}, f, {type: 'select', options: () => [{value: '', label: tr.geoNone}].concat(
                        geoProfiles.map((p) => ({value: p.uuid, label: p.name + (p.enabled ? '' : ' (' + tr.disabled + ')')})))}));
                } else if (f.id === 'geo_interfaces') {
                    fields.push(Object.assign({}, f, {type: 'picker', picker: {interfaces: true}, visibleWhen: geoOn, clearWhenHidden: true}));
                } else if (f.id === 'geo_out') {
                    fields.push(Object.assign({}, f, {onLabel: tr.enabled, offLabel: tr.disabled, visibleWhen: geoOn}));
                    fields.push({
                        id: 'geo_check', type: 'static', local: true, label: '', noLabel: true, visibleWhen: geoOn,
                        render: function() {
                            if (!geoCheck || !geoCheck.address) {
                                return el('span');
                            }
                            const country = geoCheck.country ? (geoCheck.country_name || geoCheck.country) + ', ' + geoCheck.country : '-';
                            const text = geoCheck.blocked
                                ? tr.geoBlocked.replace('%a', geoCheck.address).replace('%c', country).replace('%i', geoCheck.interface)
                                : tr.geoSafe.replace('%a', geoCheck.address).replace('%r', (!geoCheck.affected ? tr.geoReasons.country : tr.geoReasons[geoCheck.reason]) || geoCheck.reason);
                            return el('div', {class: geoCheck.blocked ? 'alert alert-danger ospl-inline-alert' : 'osp-note'}, [
                                util.icon(geoCheck.blocked ? 'fa-exclamation-triangle' : 'fa-shield'), el('span', {text: ' ' + text})]);
                        }
                    });
                } else if (f.id === 'scan_enabled') {
                    fields.push({
                        id: 'scan_heading', type: 'static', local: true, label: '', noLabel: true,
                        render: () => el('div', {class: 'lip-geo-head'}, [el('h4', {text: tr.scanTitle}), el('p', {class: 'osp-help', text: tr.scanHelp})])
                    });
                    fields.push(Object.assign({}, f, {onLabel: tr.enabled, offLabel: tr.disabled}));
                } else if (f.id === 'scan_interfaces') {
                    fields.push(Object.assign({}, f, {type: 'picker', picker: {interfaces: true}, visibleWhen: scanOn}));
                } else if (['scan_tcp_ports', 'scan_udp_ports', 'scan_window', 'scan_duration'].indexOf(f.id) !== -1) {
                    fields.push(Object.assign({}, f, {type: 'number', required: true, visibleWhen: scanOn}));
                } else if (f.id === 'scan_log') {
                    fields.push(Object.assign({}, f, {onLabel: tr.enabled, offLabel: tr.disabled, visibleWhen: scanOn}));
                } else if (f.id === 'scan_exceptions') {
                    /* address objects / groups (pf tables) and literal addresses or networks, one per row */
                    const presets = window.OSPolicy.Picker && OSPolicy.Picker.presets;
                    fields.push(Object.assign({}, f, presets && presets.addresses ? {
                        type: 'picker', optional: true, visibleWhen: scanOn,
                        picker: {title: tr.scanSelectAddresses, emptyLabel: tr.scanExceptionsEmpty,
                            sources: [presets.addresses({label: tr.scanAddresses,
                                exclude: (row) => /^pol_(fqdn|rep|geo|scan)_/.test(String(row.name || '')) || String(row.type) === 'mac'})]}
                    } : {type: 'multitext', ip: 'network', optional: true, visibleWhen: scanOn}));
                    fields.push({
                        id: 'scan_list', type: 'static', local: true, label: tr.scanBlockedTitle,
                        render: () => { scanNode = scanNode || scanList(); return scanNode; }
                    });
                } else if (f.type === 'switch') {
                    fields.push(Object.assign({}, f, {onLabel: tr.enabled, offLabel: tr.disabled}));
                } else if (f.id === 'implicit_deny') {
                    fields.push(Object.assign({}, f, {type: 'toggle', labels: {system: tr.denySystem, strict: tr.denyStrict},
                        icons: {system: 'fa-cogs', strict: 'fa-ban'}}));
                    fields.push({
                        id: 'implicit_deny_explain', type: 'static', local: true, label: '', noLabel: true,
                        render: (set) => el('ul', {class: 'lip-explain osp-help'}, [
                            el('li', {class: set.get('implicit_deny') === 'system' ? 'is-active' : '', text: tr.denySystemHelp}),
                            el('li', {class: set.get('implicit_deny') === 'strict' ? 'is-active' : '', text: tr.denyStrictHelp})
                        ])
                    });
                } else {
                    fields.push(f);
                }
            });
            fields.splice(1, 0, {
                id: 'enable_warning', type: 'static', local: true, label: '', noLabel: true,
                visibleWhen: (values, set) => values.enabled === '1' && String(set.record.enabled) !== '1',
                render: () => el('div', {class: 'alert alert-warning ospl-inline-alert', role: 'alert'}, [
                    el('strong', {text: tr.warning + ' '}), tr.enableWarning
                ])
            });
            /* Geo Blocking: would the administrator's own connection be blocked? */
            let geoTimer = null;
            const runGeoCheck = function() {
                clearTimeout(geoTimer);
                geoTimer = setTimeout(function() {
                    const values = fs.serialize();
                    if (!values.geo_profile) {
                        geoCheck = null;
                        return;
                    }
                    L.api.post(endpoint + 'geo_check', {profile: values.geo_profile, interfaces: values.geo_interfaces}).then(function(res) {
                        geoCheck = res.ok ? res.data : null;
                        if (fs.widgets.geo_check) {
                            fs.widgets.geo_check.refresh();
                        }
                    });
                }, 250);
            };
            const fs = new OSPolicy.FieldSet(fields, {
                onChange: function(id) {
                    if (id === 'implicit_deny' && fs.widgets.implicit_deny_explain) {
                        fs.widgets.implicit_deny_explain.refresh();
                    }
                    if (String(id).indexOf('geo_') === 0) {
                        runGeoCheck();
                    }
                }
            });
            const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'},
                el('div', {class: 'osp-loading'}, [util.icon('fa-spinner fa-pulse'), OSPolicy.i18n.loading]));
            let loadedRecord = null;
            const saveBtn = el('button', {type: 'button', class: 'btn btn-primary', disabled: true}, [util.icon('fa-check'), el('span', {text: OSPolicy.i18n.save})]);
            /* Cancel: back to the saved values */
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => {
                if (loadedRecord) {
                    fs.clearErrors();
                    alertNode.hidden = true;
                    fs.setRecord(loadedRecord);
                    fs.fields.forEach((f) => fs.widgets[f.id] && fs.widgets[f.id].refresh && fs.widgets[f.id].refresh());
                    fs.updateVisibility();
                    runGeoCheck();
                }
            }}}, el('span', {text: OSPolicy.i18n.cancel}));
            const save = function() {
                saveBtn.disabled = true;
                fs.clearErrors();
                alertNode.hidden = true;
                L.api.post(endpoint + 'set', {localin: {general: fs.serialize()}}).then(function(res) {
                    saveBtn.disabled = false;
                    if (res.ok && res.data.result === 'saved') {
                        loadedRecord = fs.serialize();
                        list.changed();
                        apply();
                        return;
                    }
                    const unmatched = res.data.validations ? fs.showErrors(res.data.validations, 'localin.general') : [];
                    util.clear(alertNode);
                    alertNode.appendChild(el('strong', {text: OSPolicy.i18n.saveFailed}));
                    unmatched.forEach((u) => alertNode.appendChild(el('div', {text: u[0] + ': ' + u[1]})));
                    alertNode.hidden = false;
                });
            };
            saveBtn.addEventListener('click', save);
            util.append(panel, el('div', {class: 'lip-settings'}, [
                alertNode,
                el('form', {class: 'osp-form lip-settings-form', novalidate: true, on: {submit: (e) => {
                    e.preventDefault();
                    save();
                }}}, rowsNode),
                el('div', {class: 'lip-settings-footer'}, [saveBtn, cancelBtn])
            ]));
            Promise.all([L.api.get(endpoint + 'get'), L.api.get(endpoint + 'geo')]).then(function(all) {
                const res = all[0];
                geoProfiles = all[1].ok && all[1].data && Array.isArray(all[1].data.profiles) ? all[1].data.profiles : [];
                util.clear(rowsNode);
                const record = res.ok && res.data.localin ? res.data.localin.general : null;
                if (!record) {
                    alertNode.textContent = OSPolicy.i18n.loadFailed;
                    alertNode.hidden = false;
                    return;
                }
                loadedRecord = record;
                fs.setRecord(record);
                fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
                fs.updateVisibility();
                saveBtn.disabled = false;
                runGeoCheck();
            });
        }

        /* ---------- Scan protection: blocked sources (remaining time, unblock), not part of the form ---------- */
        function scanList() {
            const box = el('div', {class: 'osp-lockout'});
            const status = el('span', {class: 'ospl-muted'});
            const chosen = new Set();
            let data = {rows: []};
            const fmtLeft = function(sec) {
                if (sec === null || sec === undefined) {
                    return '';
                }
                const h = Math.floor(sec / 3600), m = Math.floor((sec % 3600) / 60), s = sec % 60;
                return (h ? h + 'h ' : '') + (h || m ? m + 'm ' : '') + s + 's';
            };
            function unblock(addresses, all) {
                (all ? L.api.post(endpoint + 'scan_unblock_all', {}) : L.api.post(endpoint + 'scan_unblock', {addresses: addresses}))
                    .then(function(res) {
                        chosen.clear();
                        const done = (res.data && res.data.unblocked) || [];
                        load(res.ok && res.data.status === 'ok' ? tr.scanUnblocked.replace('%s', done.join(', ') || '-') : tr.scanUnblockFailed);
                    });
            }
            function render(message) {
                util.clear(box);
                const rows = Array.isArray(data.rows) ? data.rows : [];
                const unblockBtn = el('button', {type: 'button', class: 'btn btn-default', disabled: chosen.size === 0,
                    on: {click: () => unblock(Array.from(chosen), false)}}, [util.icon('fa-unlock'), el('span', {text: ' ' + tr.scanUnblock})]);
                const allBtn = el('button', {type: 'button', class: 'btn btn-default', disabled: rows.length === 0,
                    on: {click: () => BootstrapDialog.confirm({
                        title: tr.scanUnblockAll, message: tr.scanUnblockConfirm.replace('%s', rows.length), type: BootstrapDialog.TYPE_WARNING,
                        btnOKLabel: tr.scanUnblockAll, callback: (ok) => { if (ok) { unblock([], true); } }
                    })}}, [util.icon('fa-unlock-alt'), el('span', {text: ' ' + tr.scanUnblockAll})]);
                const refreshBtn = el('button', {type: 'button', class: 'btn btn-default', title: tr.scanRefresh, 'aria-label': tr.scanRefresh,
                    on: {click: () => load()}}, util.icon('fa-refresh'));
                status.textContent = message || '';
                box.appendChild(el('div', {class: 'osp-lockout-tools'}, [unblockBtn, allBtn, refreshBtn, status]));
                if (data.client && data.client.address) {
                    box.appendChild(el('div', {class: 'osp-note'}, [util.icon(data.client.exempt ? 'fa-shield' : 'fa-info-circle'), el('span', {text: ' ' +
                        (data.client.exempt ? tr.scanClientExempt.replace('%a', data.client.address).replace('%r', data.client.exempt)
                            : tr.scanClientNotExempt.replace('%a', data.client.address))})]));
                }
                if (!data.enabled && rows.length) {
                    box.appendChild(el('div', {class: 'alert alert-info ospl-inline-alert'}, tr.scanOff));
                } else if (data.enabled && !data.running) {
                    box.appendChild(el('div', {class: 'alert alert-warning ospl-inline-alert'}, tr.scanNotRunning));
                }
                if (!rows.length) {
                    box.appendChild(el('div', {class: 'osp-lockout-empty ospl-muted', text: tr.scanNone}));
                    return;
                }
                const head = el('tr', {}, [
                    el('th', {class: 'osp-lockout-check'}, el('input', {type: 'checkbox', 'aria-label': tr.scanUnblockAll,
                        checked: chosen.size === rows.length,
                        on: {change: (e) => { rows.forEach((r) => (e.target.checked ? chosen.add(r.address) : chosen.delete(r.address))); render(); }}})),
                    el('th', {text: tr.scanSource}), el('th', {text: tr.scanReason}), el('th', {text: tr.scanSince}), el('th', {text: tr.scanRemaining})
                ]);
                const body = rows.map((r) => el('tr', {}, [
                    el('td', {}, el('input', {type: 'checkbox', 'aria-label': tr.scanUnblock + ' ' + r.address, checked: chosen.has(r.address),
                        on: {change: (e) => { e.target.checked ? chosen.add(r.address) : chosen.delete(r.address); render(); }}})),
                    el('td', {}, el('span', {'data-ospl-card': 'ip', 'data-value': r.address, tabindex: '0', text: r.address})),
                    el('td', {}, [el('div', {text: r.proto ? tr.scanPorts.replace('%n', r.ports).replace('%p', String(r.proto).toUpperCase()) : ''}),
                        el('div', {class: 'ospl-muted', text: [r.interface, (r.sample || []).slice(0, 8).join(', ')].filter(Boolean).join(': ')})]),
                    el('td', {text: r.since ? new Date(r.since * 1000).toLocaleString() : ''}),
                    el('td', {text: fmtLeft(r.remaining)})
                ]));
                box.appendChild(el('div', {style: {overflowX: 'auto'}},
                    el('table', {class: 'table table-condensed table-hover osp-lockout-table'}, [el('thead', {}, head), el('tbody', {}, body)])));
            }
            function load(message) {
                L.api.get(endpoint + 'scan_blocked').then(function(res) {
                    data = res.ok && res.data && res.data.status === 'ok' ? res.data : {rows: []};
                    Array.from(chosen).forEach((a) => { if (!data.rows.some((r) => r.address === a)) { chosen.delete(a); } });
                    render(message);
                });
            }
            load();
            return box;
        }

        /* ---------- apply with rollback timer ---------- */

        let applying = false;

        function setApplyBusy(busy) {
            applying = busy;
            const btn = list.applyBtn;
            btn.disabled = busy;
            btn.querySelector('i').className = 'fa fa-fw ' + (busy ? 'fa-spinner fa-pulse' : 'fa-check');
            btn.querySelector('span').textContent = busy ? OSPolicy.i18n.applying : OSPolicy.i18n.apply;
            paintBanner();
        }

        /* "Unapplied changes" + Apply: only after a failed or refused apply (the server still reports changes) */
        function paintBanner() {
            list.banner.hidden = !(serverPending && !applying);
        }

        function clearPending() {
            serverPending = false;
            paintBanner();
        }

        /* after a list action: pass its result on, apply once it is done */
        function applyLater(result) {
            window.setTimeout(apply, 0);
            return result;
        }

        /* a fresh request: never served from a cache, not counted as global ajax activity */
        function freshPost(url, data) {
            return new Promise(function(resolve) {
                $.ajax({
                    type: 'POST', url: url, data: data, dataType: 'json', cache: false, global: false, timeout: 10000,
                    headers: {'Cache-Control': 'no-store', 'Pragma': 'no-cache'},
                    complete: (xhr, status) => resolve({ok: status === 'success', data: xhr.responseJSON || {}})
                });
            });
        }
        function freshGet(url) {
            return new Promise(function(resolve) {
                $.ajax({
                    type: 'GET', url: url, dataType: 'json', cache: false, global: false, timeout: 8000,
                    headers: {'Cache-Control': 'no-store', 'Pragma': 'no-cache'},
                    complete: (xhr, status) => resolve({ok: status === 'success', data: xhr.responseJSON || {}})
                });
            });
        }

        function apply() {
            if (applying) {
                return;
            }
            setApplyBusy(true);
            freshPost(endpoint + 'apply', {}).then(function(res) {
                const data = res.data || {};
                if (!res.ok || data.status !== 'ok' || !/^[a-f0-9]{32}$/.test(String(data.token || ''))) {
                    /* not applied: the banner offers Apply again */
                    serverPending = true;
                    setApplyBusy(false);
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, title: tr.applyTitle, message: $(el('div', {}, [
                        el('p', {text: res.ok || data.status ? tr.applyFailed : tr.applyNoAnswer}),
                        data.message ? el('p', {text: String(data.message)}) : null
                    ]))});
                    return;
                }
                rollbackDialog(String(data.token), Number(data.seconds) || 60);
            });
        }
        /* the list's banner button calls list.apply() */
        list.apply = apply;

        function rollbackDialog(token, seconds) {
            const total = seconds;
            let deadline = Date.now() + seconds * 1000;
            let finished = false;
            let confirming = false;
            let timer = null;
            let poller = null;

            const secsNode = el('span', {class: 'lip-rollback-secs', text: String(seconds)});
            const textNode = el('span', {text: OSPolicy.fmt(tr.confirmWithin, seconds)});
            const barFill = el('span', {style: {width: '100%'}});
            const stateIcon = util.icon('fa-spinner fa-pulse');
            const stateText = el('span', {text: tr.waiting});
            const stateNode = el('div', {class: 'lip-rollback-state'}, [stateIcon, stateText]);
            const countNode = el('div', {}, [
                el('div', {class: 'lip-rollback-count'}, [util.icon('fa-clock-o fa-2x'), secsNode, textNode]),
                el('div', {class: 'lip-rollback-bar'}, barFill)
            ]);
            const body = el('div', {class: 'lip-rollback'}, [countNode, stateNode]);

            const remaining = () => Math.max(0, Math.ceil((deadline - Date.now()) / 1000));
            const paintCount = function() {
                const left = remaining();
                secsNode.textContent = String(left);
                textNode.textContent = OSPolicy.fmt(tr.confirmWithin, left);
                barFill.style.width = Math.max(0, Math.min(100, left / total * 100)) + '%';
            };
            const setState = function(kind, text) {
                stateNode.className = 'lip-rollback-state' + (kind === 'ok' ? ' is-ok' : (kind === 'error' ? ' is-error' : ''));
                stateIcon.className = 'fa fa-fw ' + (kind === 'ok' ? 'fa-check-circle' : (kind === 'error' ? 'fa-exclamation-triangle'
                    : (kind === 'busy' ? 'fa-spinner fa-pulse' : 'fa-info-circle')));
                stateText.textContent = text;
            };

            let dialog = null;
            const buttons = function() {
                return dialog ? {confirm: dialog.getButton('lip-confirm'), close: dialog.getButton('lip-close')} : {};
            };
            const stopTimers = function() {
                window.clearInterval(timer);
                window.clearInterval(poller);
            };
            const finish = function(kind, text) {
                finished = true;
                stopTimers();
                countNode.hidden = true;
                setState(kind, text);
                const b = buttons();
                if (b.confirm) {
                    b.confirm.hide();
                }
                if (b.close) {
                    b.close.enable();
                }
                dialog.setClosable(true);
                clearPending();
                setApplyBusy(false);
                list.reload();
            };
            /* after a refusal or a failed request, follow the timer on the server */
            const startPolling = function() {
                if (poller) {
                    return;
                }
                poller = window.setInterval(function() {
                    freshGet(endpoint + 'rollback_status').then(function(res) {
                        if (finished || !res.ok) {
                            return;
                        }
                        if (res.data.armed === false) {
                            finish('error', tr.rolledBack);
                        } else if (Number(res.data.remaining) > 0) {
                            deadline = Date.now() + Number(res.data.remaining) * 1000;
                        }
                    });
                }, 2000);
            };
            const confirmNow = function() {
                if (finished || confirming) {
                    return;
                }
                confirming = true;
                setState('busy', tr.checking);
                const b = buttons();
                if (b.confirm) {
                    b.confirm.disable();
                }
                freshPost(endpoint + 'confirm', {token: token}).then(function(res) {
                    confirming = false;
                    if (finished) {
                        return;
                    }
                    const data = res.data || {};
                    if (res.ok && data.status === 'ok') {
                        finish('ok', tr.confirmed);
                        /* confirmed automatically: nothing left to decide, the dialog goes away */
                        window.setTimeout(() => dialog.close(), 1200);
                        if (OSPolicy.AutoApply && OSPolicy.AutoApply.toast) {
                            OSPolicy.AutoApply.toast(tr.appliedToast);
                        }
                        return;
                    }
                    if (b.confirm) {
                        b.confirm.enable();
                    }
                    if (res.ok && data.status === 'refused') {
                        setState('error', [String(data.message || ''), tr.refusedTail].filter(Boolean).join(' '));
                    } else if (res.ok && data.message) {
                        setState('error', String(data.message) + ' ' + tr.refusedTail);
                    } else {
                        setState('error', tr.confirmFailed);
                    }
                    startPolling();
                });
            };

            dialog = BootstrapDialog.show({
                type: BootstrapDialog.TYPE_WARNING,
                title: tr.applyTitle,
                message: $(body),
                closable: false,
                buttons: [
                    {id: 'lip-confirm', label: tr.confirm, icon: 'fa fa-check', cssClass: 'btn-primary', action: confirmNow},
                    {id: 'lip-close', label: tr.close, cssClass: 'btn-default', action: (d) => d.close()}
                ],
            });
            buttons().close.disable();
            let unreachableShown = false;
            timer = window.setInterval(function() {
                paintCount();
                if (!finished && remaining() === 0) {
                    /* the server decides: keep polling until it reports the rollback */
                    startPolling();
                    if (!unreachableShown && Date.now() > deadline + 20000) {
                        unreachableShown = true;
                        setState('error', tr.unreachable);
                        buttons().close.enable();
                        dialog.setClosable(true);
                    }
                }
            }, 500);
            /*
             * Confirm automatically: the server only accepts the confirmation from a fresh request of this client,
             * so a change that cuts this session off is never confirmed and rolls back. A refused or unanswered
             * confirmation leaves the dialog open (manual Confirm, polling, rollback when the timer ends).
             */
            window.setTimeout(confirmNow, 2000);
        }

        /* an armed rollback timer from another page / an earlier apply: banner, confirmed from here; rollback notice */
        OSPolicy.LocalInConfirm.mount(document.getElementById('localin_confirm'), {
            tr: {
            unconfirmed: "{{ lang._('Unconfirmed Local-In changes:') }}",
            confirmWithin: "{{ lang._('confirm within %s s or they are rolled back.') }}",
            confirm: "{{ lang._('Confirm') }}",
            revert: "{{ lang._('Revert') }}",
            checking: "{{ lang._('Checking that this browser still reaches the firewall...') }}",
            confirmed: "{{ lang._('Local-In changes confirmed.') }}",
            confirmFailed: "{{ lang._('The confirmation did not get through.') }}",
            autoFailed: "{{ lang._('Not confirmed automatically: confirm by hand, or the changes are rolled back when the timer ends.') }}",
            rolledBackAt: "{{ lang._('Local-In changes from %s were rolled back because they were not confirmed.') }}",
            revertedAt: "{{ lang._('Local-In changes from %s were reverted.') }}",
            rolledBackWhen: "{{ lang._('(rolled back at %s) Restored:') }}",
            nothingRestored: "{{ lang._('no difference to the restored configuration') }}",
            dismiss: "{{ lang._('Dismiss') }}"
        },
            skip: () => applying,
            onConfirmed: () => list.reload(),
            onRolledBack: () => list.reload()
        });

        /* coming back from the editor after a save: apply it now */
        if (sessionStorage.getItem(FLASH_KEY)) {
            sessionStorage.removeItem(FLASH_KEY);
            apply();
        }
        list.reload();
        if (window.location.hash === '#settings') {
            showTab('settings');
        }
    });
</script>

<div id="localin_confirm"></div>

<ul class="ospl-pagetabs" id="localin_tabs" aria-label="{{ lang._('Local-In Policy') }}">
    <li class="active"><a href="#" data-lip-tab="list">{{ lang._('Local-In Policy') }}</a></li>
    <li><a href="#settings" data-lip-tab="settings">{{ lang._('Settings') }}</a></li>
</ul>

<div class="content-box ospl-page">
    <div id="localin_list"></div>
    <div id="localin_settings" hidden></div>
</div>
