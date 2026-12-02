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
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_match.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy/policy/';
        const editorUrl = '/ui/policy/policy_edit';
        const IMPLICIT_ID = 'implicit_deny';
        /*
         * NAT mode of the policy engine (System: Settings): 'central' shows the matching Central SNAT
         * rules in the NAT column, 'policy' the policy's own NAT switch and an IP Pool column (like the reference).
         */
        const NAT_MODE = '{{ natMode }}';
        /* changes are applied on save: drop the "unapplied changes" flags of earlier versions */
        ['ospolicy.pending.policy', 'ospolicy.pending.central_snat', 'ospolicy.pending.service'].forEach((k) => sessionStorage.removeItem(k));
        const autoApply = OSPolicy.AutoApply.attach('#policy_list', {
            retryUrl: endpoint + 'apply',
            statusUrl: endpoint + 'apply_status',
            flashKey: 'ospolicy.flash.policy',
            onApplied: () => list && list.reload()
        });
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const tr = {
            title: "{{ lang._('Firewall Policy') }}",
            id: "{{ lang._('ID') }}",
            name: "{{ lang._('Name') }}",
            from: "{{ lang._('From') }}",
            to: "{{ lang._('To') }}",
            source: "{{ lang._('Source') }}",
            destination: "{{ lang._('Destination') }}",
            schedule: "{{ lang._('Schedule') }}",
            service: "{{ lang._('Service') }}",
            action: "{{ lang._('Action') }}",
            nat: "{{ lang._('NAT') }}",
            profiles: "{{ lang._('Security Profiles') }}",
            log: "{{ lang._('Log') }}",
            counters: "{{ lang._('Bytes / Hits') }}",
            implicitDeny: "{{ lang._('Implicit Deny') }}",
            pairView: "{{ lang._('Grouped by Interface Pair') }}",
            sequenceView: "{{ lang._('By Sequence') }}",
            all: "{{ lang._('all') }}",
            allServices: "{{ lang._('ALL') }}",
            logOn: "{{ lang._('Logging all sessions') }}",
            logOff: "{{ lang._('Not logged') }}",
            packets: "{{ lang._('Hits (packets)') }}",
            bytes: "{{ lang._('Bytes') }}",
            states: "{{ lang._('Active sessions') }}",
            evaluations: "{{ lang._('Evaluations') }}",
            noNat: "{{ lang._('no NAT') }}",
            natPartial: "{{ lang._('Matches only part of the traffic of this policy') }}",
            natFull: "{{ lang._('Translates the traffic of this policy') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            engineOff: "{{ lang._('The policy engine is disabled: policies are not enforced.') }}",
            engineOn: "{{ lang._('Enable') }}",
            engineOnFailed: "{{ lang._('The policy engine could not be enabled.') }}",
            natOn: "{{ lang._('NAT') }}",
            natOff: "{{ lang._('Disabled') }}",
            nat46: "{{ lang._('NAT46') }}",
            nat64: "{{ lang._('NAT64') }}",
            ipPool: "{{ lang._('IP Pool') }}",
            outgoingIf: "{{ lang._('Outgoing interface address') }}",
            logViolation: "{{ lang._('Violation') }}",
            logViolationTitle: "{{ lang._('Logging violation traffic') }}",
            statsUnavailable: "{{ lang._('Statistics unavailable') }}",
            statsStale: "{{ lang._('Statistics could not be refreshed, the counters show the last known values.') }}",
            statsMissing: "{{ lang._('Statistics are unavailable at the moment.') }}",
            settingsUnavailable: "{{ lang._('The policy engine settings could not be read.') }}",
            unknown: "{{ lang._('Unknown') }}",
            emptyText: "{{ lang._('No firewall policies yet. Forwarded traffic only passes when a policy accepts it.') }}",
            createFirst: "{{ lang._('Create New Policy') }}",
            policy: "{{ lang._('Policy') }}",
            implicit: "{{ lang._('Implicit') }}",
            always: "{{ lang._('always') }}",
            logAll: "{{ lang._('All') }}",
            logDisabled: "{{ lang._('Disabled') }}",
            policyMatch: "{{ lang._('Policy match') }}",
            disabledPolicy: "{{ lang._('Disabled') }}",
            proxy: "{{ lang._('Proxy') }}",
            snatRule: "{{ lang._('Central SNAT rule') }}",
            proxyTitle: "{{ lang._('Proxy-based inspection') }}",
            flow: "{{ lang._('Flow') }}",
            flowTitle: "{{ lang._('Flow-based inspection') }}",
            notInEffect: "{{ lang._('Not in effect: %s') }}",
            notInEffectShort: "{{ lang._('not in effect') }}",
            otherMode: "{{ lang._('This profile can not be used with %s.') }}",
            typeOtherMode: "{{ lang._('This profile type is not available with %s.') }}",
            profileOff: "{{ lang._('This profile can not be used at the moment.') }}",
            unknownProfile: "{{ lang._('Unknown profile (deleted or not offered for this inspection mode)') }}",
            profileTypes: {
                antivirus: "{{ lang._('AntiVirus') }}",
                webfilter: "{{ lang._('Web Filter') }}",
                dnsfilter: "{{ lang._('DNS Filter') }}",
                appcontrol: "{{ lang._('Application Control') }}",
                ips: "{{ lang._('IPS') }}",
                filefilter: "{{ lang._('File Filter') }}",
                ssl: "{{ lang._('SSL/SSH Inspection') }}",
                geoip: "{{ lang._('Geo Blocking') }}"
            },
            notesTitle: "{{ lang._('Security profile notes of the running ruleset:') }}",
            notes: {
                proxy_down: "{{ lang._('The proxy listener of this policy is not available: web traffic passes uninspected.') }}",
                ips_pass: "{{ lang._('The IPS instance of this policy is not ready: traffic passes uninspected (fail open).') }}",
                ips_block: "{{ lang._('The IPS instance of this policy is not ready: traffic is blocked (fail closed).') }}",
                engine_error: "{{ lang._('The security profiles could not be resolved: the policy runs without them.') }}",
                shadowed_web: "{{ lang._('Part of the web traffic is matched first by policy %s and not inspected by this policy.') }}",
                shadowed_dns: "{{ lang._('Part of the DNS traffic is matched first by policy %s and not filtered by this policy.') }}",
                no_target: "{{ lang._('An incoming interface has no %s address to redirect to: that traffic is not inspected.') }}",
                isdb_nodata: "{{ lang._('Its internet service has no data yet: the policy matches nothing.') }}",
                nat_exempt_negated: "{{ lang._('Negated source: the inspected traffic can not be exempted from the automatic outbound NAT.') }}",
                af_no_profiles: "{{ lang._('NAT46 / NAT64 policies are not inspected: the security profiles of this policy do not apply.') }}",
                af_unsupported_match: "{{ lang._('NAT46 / NAT64: the IP version or internet services of this policy can not be translated, nothing is translated.') }}",
                af_no_destination: "{{ lang._('NAT46 / NAT64: no usable destination (NAT64: all, IPv4 addresses / networks or a virtual IP mapping to IPv4; NAT46: a virtual IP mapping to IPv6).') }}",
                af_no_pool: "{{ lang._('NAT46 / NAT64: no IP pool with NAT64 / NAT46 for the outgoing interface.') }}",
                af_share_forward: "{{ lang._('NAT46 / NAT64 needs Shared forwarding off (Firewall: Settings: Advanced): with it on, the packet filter drops the translated packets.') }}",
                other: "{{ lang._('Note: %s') }}"
            },
            notesClick: "{{ lang._('Click to show policy %s in the list.') }}",
            internetService: "{{ lang._('Internet service') }}",
            internetServiceGroup: "{{ lang._('Internet service group') }}",
            byIsdb: "{{ lang._('Internet service') }}",
            byIsdbTitle: "{{ lang._('Defined by the internet service of the destination') }}",
            isdbRanges: "{{ lang._('%s IPv4 / %s IPv6 ranges') }}",
            isdbStatus: {
                partial: "{{ lang._('Partial data: some of its sources have not been downloaded') }}",
                nodata: "{{ lang._('No data downloaded yet: the policy matches nothing') }}",
                disabled: "{{ lang._('Its source is disabled: the policy matches nothing') }}",
                empty: "{{ lang._('The source lists no addresses: the policy matches nothing') }}",
                unknown: "{{ lang._('Unknown internet service: the policy matches nothing') }}"
            }
        };
        const trMatch = {
            title: "{{ lang._('Policy Test') }}",
            incoming: "{{ lang._('Incoming interface') }}",
            outgoing: "{{ lang._('Outgoing interface') }}",
            outgoingAuto: "{{ lang._('Automatic (route lookup)') }}",
            protocol: "{{ lang._('Protocol') }}",
            protocolNumber: "{{ lang._('Protocol name or number') }}",
            protocolHint: "{{ lang._('e.g. gre or 47') }}",
            other: "{{ lang._('Other') }}",
            source: "{{ lang._('Source') }}",
            sourceHint: "{{ lang._('IPv4 or IPv6 address') }}",
            sourcePort: "{{ lang._('Source port') }}",
            portOptional: "{{ lang._('Optional 1-65535') }}",
            destination: "{{ lang._('Destination') }}",
            destinationHint: "{{ lang._('IP address or hostname') }}",
            destinationPort: "{{ lang._('Destination port') }}",
            icmpType: "{{ lang._('ICMP type') }}",
            find: "{{ lang._('Run test') }}",
            searching: "{{ lang._('Searching...') }}",
            showInList: "{{ lang._('Show in list') }}",
            matches: "{{ lang._('Matching policy') }}",
            implicitDeny: "{{ lang._('Implicit Deny') }}",
            implicitHelp: "{{ lang._('No policy matches, the traffic is blocked by the implicit deny.') }}",
            zone: "{{ lang._('zone') }}",
            intrazone: "{{ lang._('Intra-zone traffic of zone %s') }}",
            intrazoneHelp: "{{ lang._('No policy matches. Both interfaces are members of this zone and the zone does not block intra-zone traffic, so the traffic is allowed.') }}",
            local: "{{ lang._('The destination is an address of this firewall. Traffic to the firewall is not forwarded and is handled by the firewall rules, not by policies.') }}",
            engineOff: "{{ lang._('The policy engine is disabled: policies are not enforced.') }}",
            route: "{{ lang._('route lookup') }}",
            resolved: "{{ lang._('resolved') }}",
            evaluation: "{{ lang._('Evaluation') }}",
            failed: "{{ lang._('The request failed.') }}",
            notLoaded: "{{ lang._('Not active in the running ruleset (apply pending changes).') }}",
            widened: "{{ lang._('Contains entries that can not be resolved, they match any (deny policy).') }}",
            dropped: "{{ lang._('Entries that can not be resolved are ignored.') }}",
            reasons: {
                match: "{{ lang._('matches') }}",
                disabled: "{{ lang._('disabled') }}",
                schedule: "{{ lang._('outside its schedule') }}",
                unresolved: "{{ lang._('skipped, an address can not be resolved') }}",
                srcintf: "{{ lang._('incoming interface differs') }}",
                dstintf: "{{ lang._('outgoing interface differs') }}",
                source: "{{ lang._('source does not match') }}",
                destination: "{{ lang._('destination does not match') }}",
                service: "{{ lang._('service does not match') }}"
            },
            icmpTypes: {
                echoreq: "{{ lang._('Echo request (ping)') }}",
                echorep: "{{ lang._('Echo reply') }}",
                unreach: "{{ lang._('Destination unreachable') }}",
                timex: "{{ lang._('Time exceeded') }}",
                paramprob: "{{ lang._('Parameter problem') }}",
                redir: "{{ lang._('Redirect') }}",
                toobig: "{{ lang._('Packet too big (IPv6)') }}",
                neighbrsol: "{{ lang._('Neighbor solicitation (IPv6)') }}",
                neighbradv: "{{ lang._('Neighbor advertisement (IPv6)') }}",
                routersol: "{{ lang._('Router solicitation') }}",
                routeradv: "{{ lang._('Router advertisement') }}"
            }
        };
        OSPolicy.setI18n({
            exportTitle: "{{ lang._('Export') }}",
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
            copy: "{{ lang._('Copy') }}",
            paste: "{{ lang._('Paste') }}",
            pasteAbove: "{{ lang._('Paste above') }}",
            pasteBelow: "{{ lang._('Paste below') }}",
            more: "{{ lang._('More') }}",
            view: "{{ lang._('View') }}",
            selectedCount: "{{ lang._('%s selected') }}",
            countOf: "{{ lang._('%1 of %2') }}",
            createNew: "{{ lang._('Create new') }}",
            refEdit: "{{ lang._('Edit') }}",
            refShow: "{{ lang._('Show in list') }}",
            refOpen: "{{ lang._('Open page') }}",
            refAddress: "{{ lang._('Address') }}",
            refService: "{{ lang._('Service') }}",
            refServiceGroup: "{{ lang._('Service group') }}",
            refInterface: "{{ lang._('Interface') }}",
            refThreatFeed: "{{ lang._('Threat feed') }}",
            refCountry: "{{ lang._('Country') }}",
            refAny: "{{ lang._('any') }}"
        });

        /* null until loaded once; a failed refresh keeps the last values instead of showing zeros / "off" */
        let stats = null;
        let general = null;
        let statsFailed = false;
        let generalFailed = false;
        let snatRules = [];

        /* ---------- data ---------- */

        const uuidRe = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
        const anyService = (row) => {
            const meta = row.services_meta || [];
            return meta.length === 0 || meta.some((s) => s.type === 'service' && s.summary === 'IP');
        };

        /**
         * Central SNAT rules (first match, per address family) that translate traffic of an ACCEPT policy.
         * Compared by object name, so an alias overlapping a different address counts as no match.
         */
        /* NAT46 / NAT64 of a policy row ('' for none; policy-based NAT: only under the NAT switch) */
        function afOf(row) {
            const af = row.nat_af === 'nat46' || row.nat_af === 'nat64' ? row.nat_af : '';
            return row.action === 'accept' && (NAT_MODE !== 'policy' || String(row.nat) === '1' || row.policyNat) ? af : '';
        }

        function natFor(policy) {
            if (policy.action !== 'accept' || !snatRules.length) {
                return [];
            }
            /* NAT46 / NAT64 policies take their source from the NAT46 / NAT64 rules of their original family only */
            const af = afOf(policy);
            const sets = {
                srcintf: L.splitList(policy.srcintf),
                dstintf: L.splitList(policy.dstintf),
                source: L.splitList(policy.source || 'any'),
                destination: L.splitList(policy.destination || 'any'),
                services: anyService(policy) ? [] : L.splitList(policy.services)
            };
            const cover = (ruleList, policyList, negated, anyValue) => {
                const ruleAny = ruleList.length === 0 || ruleList.indexOf(anyValue) !== -1;
                const policyAny = policyList.length === 0 || policyList.indexOf(anyValue) !== -1;
                if (ruleAny) {
                    return 'full';
                }
                if (policyAny || negated) {
                    return 'partial';
                }
                const common = policyList.filter((v) => ruleList.indexOf(v) !== -1);
                if (!common.length) {
                    return 'none';
                }
                return common.length === policyList.length ? 'full' : 'partial';
            };
            const done = {};
            const result = [];
            snatRules.forEach((rule) => {
                const family = rule.ipprotocol === 'inet6' ? 'inet6' : 'inet';
                if (done[family] || String(rule.enabled) !== '1') {
                    return;
                }
                if (String(rule.af_translate) === '1' ? (af === '' || family !== (af === 'nat64' ? 'inet6' : 'inet')) : af !== '') {
                    return;
                }
                const ruleServices = anyService(rule) ? [] : L.splitList(rule.services);
                const parts = [
                    cover(L.splitList(rule.srcintf), sets.srcintf, false, 'any'),
                    cover(L.splitList(rule.dstintf), sets.dstintf, false, 'any'),
                    cover(L.splitList(rule.source || 'any'), sets.source, String(policy.source_not) === '1', 'any'),
                    cover(L.splitList(rule.destination || 'any'), sets.destination, String(policy.destination_not) === '1', 'any'),
                    cover(ruleServices, sets.services, false, '')
                ];
                if (parts.indexOf('none') !== -1) {
                    return;
                }
                const full = parts.every((p) => p === 'full');
                result.push({rule: rule, full: full, family: family});
                if (full) {
                    done[family] = true;
                }
            });
            return result;
        }

        /* "port1 (LAN)" names of the interfaces endpoint, when available (else the interface descriptions) */
        let ifNames = null;
        const ifName = function(key, fallback) {
            const n = ifNames && ifNames[key];
            if (!n || !n.name) {
                return fallback;
            }
            return n.alias && n.alias !== n.name ? n.name + ' (' + n.alias + ')' : n.name;
        };
        const relabel = function(row, field) {
            const keys = L.splitList(row[field]);
            const items = L.pairs(row, field);
            if (ifNames && keys.length && items.length === keys.length && items.every((it, i) => it.value === keys[i])) {
                row['%' + field] = items.map((it) => ifName(it.value, it.label)).join(', ');
            }
        };

        /* ---------- security profiles ---------- */

        /* display order and type tags of the reference firewall */
        const PROFILE_TYPES = [
            {type: 'antivirus', field: 'av_profile', tag: 'AV'},
            {type: 'webfilter', field: 'webfilter_profile', tag: 'WEB'},
            {type: 'dnsfilter', field: 'dnsfilter_profile', tag: 'DNS'},
            {type: 'appcontrol', field: 'appcontrol_profile', tag: 'APP'},
            {type: 'ips', field: 'ips_profile', tag: 'IPS'},
            {type: 'filefilter', field: 'filefilter_profile', tag: 'FILE'},
            {type: 'ssl', field: 'ssl_profile', tag: 'SSL'},
            {type: 'geoip', field: 'geoip_profile', tag: 'GEO'}
        ];
        /*
         * per inspection mode: {type: {page, label, state, reason, available, unavailable, names: {uuid: name},
         * profiles: {uuid: {available, reason}}}}; a failed request is retried on the next load
         */
        const profileCache = {};
        let inspectionNotes = {};
        const profileMode = (row) => (row.inspection_mode === 'proxy' ? 'proxy' : 'flow');
        const hasProfiles = (row) => row.action === 'accept' && PROFILE_TYPES.some((p) => String(row[p.field] || '') !== '');

        function loadProfileOptions(modes) {
            return Promise.all(modes.filter((m) => !profileCache[m]).map((mode) =>
                L.api.get('/api/policy_security/profiles/options', {mode: mode, action: 'accept'}, true).then(function(res) {
                    const types = res.ok && res.data && res.data.types && typeof res.data.types === 'object' ? res.data.types : null;
                    if (!types) {
                        return;
                    }
                    const entry = {};
                    Object.keys(types).forEach(function(type) {
                        const names = {};
                        const profiles = {};
                        const t = types[type] || {};
                        (t.profiles || []).forEach(function(p) {
                            names[p.uuid] = String(p.name || p.uuid);
                            profiles[p.uuid] = {available: p.available !== false, reason: String(p.reason || '')};
                        });
                        entry[type] = {page: String(t.page || ''), label: String(t.label || ''), state: String(t.state || 'allowed'),
                            reason: String(t.reason || ''), available: t.available !== false, unavailable: String(t.unavailable_reason || ''),
                            names: names, profiles: profiles};
                    });
                    profileCache[mode] = entry;
                })));
        }

        /*
         * Is the profile in effect for the policy's inspection mode? Not when its type is not offered for the mode
         * (e.g. after a mode change), its engine is off or missing, or the profile itself is disabled / meant for
         * the other mode. Unknown when the options could not be read (no privilege): then nothing is greyed out.
         * @return object {active, hint}, hint: why not in effect, or what a limited type covers
         */
        function profileEffect(row, type, uuid) {
            const mode = profileMode(row);
            const entries = profileCache[mode];
            const modeName = mode === 'proxy' ? tr.proxyTitle : tr.flowTitle;
            if (!entries) {
                return {active: true, hint: ''};
            }
            const info = entries[type];
            if (!info || info.state === 'hidden') {
                return {active: false, hint: (info && info.reason) || OSPolicy.fmt(tr.typeOtherMode, modeName.toLowerCase())};
            }
            if (!info.available) {
                return {active: false, hint: info.unavailable || tr.profileOff};
            }
            const profile = info.profiles[uuid];
            if (!profile) {
                const other = (profileCache[mode === 'flow' ? 'proxy' : 'flow'] || {})[type];
                /* known in the other mode only (proxy-only profile, deep inspection on a flow policy) */
                return other && other.names[uuid] ? {active: false, hint: OSPolicy.fmt(tr.otherMode, modeName.toLowerCase())} : {active: true, hint: ''};
            }
            if (!profile.available) {
                return {active: false, hint: profile.reason || tr.profileOff};
            }
            return {active: true, hint: info.state === 'limited' ? (profile.reason || info.reason) : ''};
        }

        /* the profiles of a row, in display order: [{type, tag, uuid, name, url, known, active, hint}] */
        function profilesOf(row) {
            if (row._pinned || row.action !== 'accept') {
                return [];
            }
            const mode = profileMode(row);
            return PROFILE_TYPES.filter((p) => String(row[p.field] || '') !== '').map(function(p) {
                const uuid = String(row[p.field]);
                const info = (profileCache[mode] || {})[p.type] || null;
                /* a profile of the other mode (e.g. after a mode change) still gets its name */
                const other = (profileCache[mode === 'flow' ? 'proxy' : 'flow'] || {})[p.type] || null;
                const name = (info && info.names[uuid]) || (other && other.names[uuid]) || '';
                let page = info ? info.page : '';
                if (!page && other) {
                    page = other.page;
                }
                const effect = name ? profileEffect(row, p.type, uuid) : {active: true, hint: ''};
                return {
                    type: p.type, tag: p.tag, uuid: uuid, name: name || uuid.substring(0, 8) + '…', known: !!name,
                    active: effect.active, hint: effect.hint,
                    url: page && uuidRe.test(uuid) ? page + '#edit=' + encodeURIComponent(uuid) : '',
                    list: page && uuidRe.test(uuid) ? L.listUrl(page, uuid) : ''
                };
            });
        }

        function noteText(code) {
            const idx = code.indexOf(':');
            const key = idx === -1 ? code : code.substring(0, idx);
            const detail = idx === -1 ? '' : code.substring(idx + 1);
            if (key === 'shadowed_web' || key === 'shadowed_dns') {
                const other = list && list.byUuid[detail];
                return OSPolicy.fmt(tr.notes[key], other ? policyLabel(other) : detail);
            }
            if (key.indexOf('no_target_') === 0) {
                return OSPolicy.fmt(tr.notes.no_target, key === 'no_target_inet6' ? 'IPv6' : 'IPv4');
            }
            return tr.notes[key] || OSPolicy.fmt(tr.notes.other, code);
        }

        function profilesCell(row) {
            const items = profilesOf(row);
            const notes = row._pinned ? [] : (inspectionNotes[row.uuid] || []);
            if (!items.length && !notes.length) {
                return '';
            }
            const modeTitle = row.inspection_mode === 'proxy' ? tr.proxyTitle : tr.flowTitle;
            const nodes = items.map(function(p) {
                /* tooltip (and the reference card's details): type and name, inspection mode, why not in effect / coverage */
                const label = [
                    (tr.profileTypes[p.type] || p.tag) + ': ' + p.name,
                    p.known ? modeTitle : tr.unknownProfile,
                    p.hint ? (p.active ? p.hint : OSPolicy.fmt(tr.notInEffect, p.hint)) : ''
                ].filter(Boolean).join('\n');
                const body = [
                    el('span', {class: ['ospl-ptag', 'ospl-ptag--' + p.type], 'aria-hidden': 'true', text: p.tag}),
                    el('span', {class: 'ospl-chip-label', text: p.name}),
                    p.active ? null : util.icon('fa-pause-circle-o ospl-profile-off')
                ];
                const attrs = {class: ['ospl-chip', 'ospl-profile', p.known ? '' : 'ospl-profile--unknown', p.active ? '' : 'ospl-profile--inactive',
                    p.url ? 'ospl-ref' : ''], title: label, 'aria-label': label, dataset: {value: p.name}};
                return p.url
                    ? el('a', Object.assign(attrs, {href: p.url, dataset: {value: p.name, refKind: tr.profileTypes[p.type] || p.tag,
                        refName: p.name, refEdit: p.url, refList: p.list}}), body)
                    : el('span', attrs, body);
            });
            if (items.length) {
                /* inspection mode of the profiles */
                const proxy = row.inspection_mode === 'proxy';
                nodes.push(el('span', {class: 'ospl-chip ospl-proxy-chip', title: modeTitle, dataset: {value: proxy ? tr.proxy : tr.flow}}, [
                    util.icon((proxy ? 'fa-exchange' : 'fa-long-arrow-right') + ' ospl-chip-icon'), el('span', {class: 'ospl-chip-label', text: proxy ? tr.proxy : tr.flow})
                ]));
            }
            if (notes.length) {
                const shadow = notes.map((n) => /^shadowed_(web|dns):(.+)$/.exec(n)).filter(Boolean).map((m) => m[2])
                    .find((uuid) => list && list.byUuid[uuid]);
                const text = [tr.notesTitle].concat(notes.map(noteText))
                    .concat(shadow ? [OSPolicy.fmt(tr.notesClick, policyLabel(list.byUuid[shadow]))] : []).join('\n');
                nodes.push(el(shadow ? 'button' : 'span', {
                    type: shadow ? 'button' : undefined,
                    class: 'ospl-profile-note', title: text, 'aria-label': text,
                    on: shadow ? {click: (e) => {
                        e.stopPropagation();
                        list.highlight(shadow);
                    }} : undefined
                }, util.icon('fa-exclamation-triangle')));
            }
            return L.chipList(nodes);
        }

        const profilesText = (row) => profilesOf(row).map((p) => p.tag + ' ' + p.name + (p.active ? '' : ' (' + tr.notInEffectShort + ')'))
            .concat(hasProfiles(row) && !row._pinned ? [row.inspection_mode === 'proxy' ? tr.proxy : tr.flow] : []).join(', ');

        function load() {
            return Promise.all([
                L.api.search(endpoint + 'search_policy').then(function(rows) {
                    const modes = [];
                    (rows || []).forEach(function(row) {
                        if (hasProfiles(row) && modes.indexOf(profileMode(row)) === -1) {
                            modes.push(profileMode(row));
                        }
                    });
                    /* optional (needs the security profiles privilege): without it the badges show short ids */
                    return Promise.all([
                        /* both modes: a profile of the other mode (proxy-only, deep inspection) still gets its name */
                        loadProfileOptions(modes.length ? ['flow', 'proxy'] : []),
                        modes.length ? L.api.get(endpoint + 'inspection_notes', {}, true).then(function(res) {
                            inspectionNotes = res.ok && res.data && res.data.notes && typeof res.data.notes === 'object' && !Array.isArray(res.data.notes)
                                ? res.data.notes : {};
                        }) : Promise.resolve(inspectionNotes = {})
                    ]).then(() => rows);
                }),
                L.api.get(endpoint + 'stats', {}, true),
                L.api.get(endpoint + 'get', {}, true),
                /* optional, needs the Central SNAT privilege */
                L.api.search('/api/policy/central_snat/search_rule', true),
                /* optional, provided by the interfaces module */
                ifNames === null ? L.api.get('/api/policy_net/interfaces/names', {}, true) : Promise.resolve(null)
            ]).then(function(res) {
                statsFailed = !(res[1].ok && res[1].data && typeof res[1].data.stats === 'object');
                if (!statsFailed) {
                    stats = res[1].data.stats || {};
                }
                const settings = res[2].ok && res[2].data && res[2].data.policy ? res[2].data.policy.general : null;
                generalFailed = !settings;
                if (settings) {
                    general = settings;
                }
                snatRules = res[3] || [];
                if (res[4] !== null) {
                    ifNames = res[4].ok && res[4].data && typeof res[4].data === 'object' && !Array.isArray(res[4].data) ? res[4].data : {};
                }
                paintEngineState();
                return (res[0] || []).map(function(row) {
                    relabel(row, 'srcintf');
                    relabel(row, 'dstintf');
                    /* "nat" of the row becomes the matching Central SNAT rules, the policy's own switch is kept as policyNat */
                    return Object.assign(row, {
                        hits: hitsFor(row.uuid),
                        policyNat: String(row.nat) === '1',
                        nat: NAT_MODE === 'central' ? natFor(row) : []
                    });
                });
            });
        }

        /* counters of a row: object, null (no traffic yet) or undefined (statistics unavailable) */
        function hitsFor(uuid) {
            return stats ? (stats[uuid] || null) : undefined;
        }

        function implicitRow() {
            return {
                uuid: IMPLICIT_ID,
                sequence: '',
                name: tr.implicitDeny,
                srcintf: '',
                dstintf: '',
                source: 'any',
                destination: 'any',
                services: '',
                services_meta: [],
                action: 'deny',
                /* unknown ('') when the settings were never read, never a made-up "off" */
                log: general ? (general.implicit_deny_log === '1' || general.implicit_deny_log6 === '1' ? '1' : '0') : '',
                hits: hitsFor(IMPLICIT_ID),
                nat: []
            };
        }

        /* ---------- columns ---------- */

        const policyOnly = (fn) => (row) => (row._pinned ? '' : fn(row));
        const counterLabels = {packets: tr.packets, bytes: tr.bytes, states: tr.states, evaluations: tr.evaluations};
        const afLabel = (row) => ({nat46: tr.nat46, nat64: tr.nat64}[afOf(row)] || '');
        const natText = (row) => (row.nat || []).map((n) => n.rule.name).join(', ');
        /* DENY policies (and the implicit deny) log violation traffic, ACCEPT policies all sessions */
        const logLabel = (row) => (row.action === 'deny' ? tr.logViolation : tr.logAll);
        const logTitle = (row) => (row.action === 'deny' ? tr.logViolationTitle : tr.logOn);
        /* IP pool names of a policy (relation field: display names in %ippools, else the raw value) */
        const poolNames = (row) => L.splitList(row['%ippools'] !== undefined ? row['%ippools'] : row.ippools);
        const addressItems = function(row, field) {
            const meta = row['alias_meta_' + field];
            return Array.isArray(meta) && meta.length ? meta : L.splitList(row[field] || 'any').map((v) => ({value: v, '%value': v}));
        };
        const addressValues = (row, field) => addressItems(row, field).map((i) => (i.value === 'any' ? tr.all : L.plainText(i['%value'] || i.value)));
        const interfaceValues = function(row, field) {
            const items = L.pairs(row, field);
            return items.length ? items.map((it) => it.label) : [tr.all];
        };
        const serviceValues = function(row) {
            const meta = row.services_meta || [];
            return meta.length ? meta.map((m) => m.name) : [tr.allServices];
        };
        /* internet services (Internet Service Database) instead of addresses / services */
        const isdbMeta = (row, field) => {
            const meta = row['isdb_meta_internet_service_' + ({source: 'src', destination: 'dst'}[field] || field)];
            return Array.isArray(meta) && meta.length ? meta : null;
        };
        function isdbChip(m) {
            const state = tr.isdbStatus[m.status] || '';
            const group = m.kind === 'group';
            const hash = group ? '#groups' : (m.kind === 'custom' ? '#custom' : '');
            const title = [
                (group ? tr.internetServiceGroup : tr.internetService) + ': ' + m.name,
                m.vendor || '',
                (m.protocols || []).join(' '),
                m.v4 || m.v6 ? tr.isdbRanges.replace('%s', String(m.v4 || 0)).replace('%s', String(m.v6 || 0)) : '',
                state
            ].filter(Boolean).join('\n');
            const node = L.chip(m.name, group ? 'fa-folder-o' : (m.kind === 'custom' ? 'fa-cube' : 'fa-cloud'), {
                cls: state ? 'ospl-chip--partial' : '',
                title: title,
                ref: {kind: group ? tr.internetServiceGroup : tr.internetService, name: m.name,
                    list: '/ui/policy_isdb/database?' + new URLSearchParams({highlight: m.name}).toString() + hash}
            });
            if (state) {
                node.insertBefore(util.icon('fa-exclamation-triangle ospl-chip-icon'), node.firstChild);
            }
            return node;
        }
        const sideChips = (row, field) => (isdbMeta(row, field) ? L.chipList(isdbMeta(row, field).map(isdbChip)) : L.addressChips(row, field));
        const sideText = (row, field) => (isdbMeta(row, field) ? isdbMeta(row, field).map((m) => m.name).join(', ') : L.addressText(row, field));
        const sideValues = (row, field) => (isdbMeta(row, field) ? isdbMeta(row, field).map((m) => m.name) : addressValues(row, field));
        const isdbServiceChip = (row) => L.chipList([L.chip(tr.byIsdb, 'fa-cloud', {
            cls: 'ospl-chip--any',
            title: [tr.byIsdbTitle].concat(isdbMeta(row, 'dst').map((m) => m.name + ((m.protocols || []).length ? ': ' + m.protocols.join(' ') : ''))).join('\n')
        })]);
        const policyLabel = (r) => String(r.name || '') + (r._pinned || r.sequence === '' ? '' : ' (' + r.sequence + ')');
        const columns = [
            {id: 'sequence', title: tr.id, visible: false, minWidth: 54, width: 64, grow: 0, priority: 7,
                text: policyOnly((r) => String(r.sequence))},
            {
                id: 'name', title: tr.policy, minWidth: 160, grow: 2.6, fixed: true, priority: 0,
                render: (r) => el('span', {class: ['ospl-policy-name', r._pinned ? 'ospl-policy-name--implicit' : '']}, [
                    el('span', {class: 'ospl-policy-name-text', text: String(r.name || '')}),
                    r._pinned || r.sequence === '' ? null : el('span', {class: 'ospl-policy-id', text: ' (' + r.sequence + ')'})
                ]),
                text: policyLabel,
                values: (r) => [String(r.name || '')],
                /* the "name (sequence)" box stays on one line, the name gives up space first (ellipsis) */
                shrink: true
            },
            {id: 'srcintf', title: tr.from, minWidth: 80, priority: 3, render: (r) => L.interfaceChips(r, 'srcintf', tr.all),
                text: (r) => L.interfaceText(r, 'srcintf', tr.all), values: (r) => interfaceValues(r, 'srcintf')},
            {id: 'dstintf', title: tr.to, minWidth: 80, priority: 3, render: (r) => L.interfaceChips(r, 'dstintf', tr.all),
                text: (r) => L.interfaceText(r, 'dstintf', tr.all), values: (r) => interfaceValues(r, 'dstintf')},
            {id: 'source', title: tr.source, minWidth: 90, grow: 2, priority: 1, shrink: true, fitMin: 8, render: (r) => sideChips(r, 'source'),
                text: (r) => sideText(r, 'source'), values: (r) => sideValues(r, 'source')},
            {id: 'destination', title: tr.destination, minWidth: 90, grow: 2, priority: 1, shrink: true, fitMin: 8, render: (r) => sideChips(r, 'destination'),
                text: (r) => sideText(r, 'destination'), values: (r) => sideValues(r, 'destination')},
            {
                id: 'schedule', title: tr.schedule, minWidth: 60, grow: 1, priority: 6,
                render: (r) => L.chipList([L.chip(r.schedule ? L.plainText(r['%schedule'] || r.schedule) : tr.always, 'fa-clock-o')]),
                text: (r) => (r.schedule ? L.plainText(r['%schedule'] || r.schedule) : tr.always)
            },
            {id: 'services', title: tr.service, minWidth: 60, grow: 1.5, priority: 1,
                render: (r) => (isdbMeta(r, 'dst') ? isdbServiceChip(r) : L.serviceChips(r, 'services', tr.allServices)),
                text: (r) => (isdbMeta(r, 'dst') ? tr.byIsdb : L.serviceText(r, 'services', tr.allServices)),
                values: (r) => (isdbMeta(r, 'dst') ? [tr.byIsdb] : serviceValues(r))},
            {id: 'action', title: tr.action, minWidth: 70, grow: 0.5, priority: 0, render: (r) => L.actionBadge(r.action),
                text: (r) => (r.action === 'accept' ? 'ACCEPT' : 'DENY')},
            NAT_MODE === 'policy' ? {
                /* policy-based NAT: the IP pools of the policy (empty: outgoing interface address or no NAT) */
                id: 'ippools', title: tr.ipPool, minWidth: 70, grow: 1, priority: 4,
                render: (r) => (r._pinned || r.action !== 'accept' || !r.policyNat || r.nat_pool !== 'pool' ? '' :
                    L.chipList(poolNames(r).map((n) => L.chip(n, 'fa-tint', {ref: {kind: tr.ipPool, name: n, list: L.listUrl('/ui/policy/ip_pool', n)}})))),
                text: (r) => (r.policyNat && r.nat_pool === 'pool' ? poolNames(r).join(', ') : ''),
                values: (r) => (r.policyNat && r.nat_pool === 'pool' ? poolNames(r) : [])
            } : null,
            NAT_MODE === 'policy' ? {
                /* policy-based NAT: the policy's NAT switch */
                id: 'nat', title: tr.nat, minWidth: 60, grow: 0.6, priority: 4,
                render: (r) => (r._pinned || r.action !== 'accept' ? '' : (r.policyNat
                    ? el('span', {class: 'ospl-log is-on', title: r.nat_pool === 'pool' ? tr.ipPool : tr.outgoingIf}, [util.icon('fa-check-circle'), el('span', {text: afLabel(r) || tr.natOn})])
                    : el('span', {class: 'ospl-log is-off'}, [util.icon('fa-times-circle'), el('span', {text: tr.natOff})]))),
                text: (r) => (r._pinned || r.action !== 'accept' ? '' : (r.policyNat ? (afLabel(r) || tr.natOn) : tr.natOff))
            } : {
                /* central SNAT: the matching rules, hidden by default (column chooser) */
                id: 'nat', title: tr.nat, visible: false, minWidth: 60, grow: 1.5, priority: 4,
                render: function(r) {
                    const af = r._pinned ? '' : afLabel(r);
                    if (!r.nat || !r.nat.length) {
                        return af ? L.chipList([L.chip(af, 'fa-exchange')]) : el('span', {class: 'ospl-muted', text: '—'});
                    }
                    return L.chipList((af ? [L.chip(af, 'fa-exchange')] : []).concat(r.nat.map((n) => L.chip(n.rule.name + (n.rule.mode === 'none' ? ' (' + tr.noNat + ')' : ''), 'fa-random', {
                        cls: n.full ? '' : 'ospl-chip--partial',
                        ref: {kind: tr.snatRule, name: n.rule.name, edit: '/ui/policy/central_snat#edit=' + encodeURIComponent(n.rule.uuid),
                            list: L.listUrl('/ui/policy/central_snat', n.rule.uuid)},
                        title: [n.rule.name, (n.family === 'inet6' ? 'IPv6' : 'IPv4') + ' · ' + L.plainText(n.rule['%mode'] || n.rule.mode),
                            n.full ? tr.natFull : tr.natPartial].join('\n')
                    }))));
                },
                text: (r) => [afLabel(r), natText(r)].filter(Boolean).join(' '),
                values: (r) => (r.nat || []).map((n) => n.rule.name)
            },
            /*
             * one type tag + name per profile (an empty field is no profile) and the inspection mode; a profile not in
             * effect for the policy is greyed out. Search: profile:"name" (or a type tag, e.g. profile:av)
             */
            {id: 'profiles', title: tr.profiles, minWidth: 90, grow: 1.4, priority: 4, shrink: true, fitMin: 7, searchKeys: ['profile', 'profiles'],
                render: profilesCell, text: profilesText,
                values: (r) => profilesOf(r).map((p) => p.name).concat(hasProfiles(r) && !r._pinned ? [r.inspection_mode === 'proxy' ? tr.proxy : tr.flow] : [])},
            {
                id: 'log', title: tr.log, minWidth: 50, grow: 0.4, priority: 4,
                render: (r) => (r.log !== '1' && r.log !== '0' && r._pinned
                    ? el('span', {class: 'ospl-muted', title: tr.settingsUnavailable, text: '—'})
                    : el('span', {class: ['ospl-log', r.log === '1' ? 'is-on' : 'is-off'], title: r.log === '1' ? logTitle(r) : tr.logOff}, [
                        util.icon(r.log === '1' ? 'fa-check-circle' : 'fa-times-circle'),
                        el('span', {text: r.log === '1' ? logLabel(r) : tr.logDisabled})
                    ])),
                text: (r) => (r.log === '1' ? logLabel(r) : (r.log === '0' || !r._pinned ? tr.logDisabled : tr.unknown))
            },
            {
                id: 'hits', title: tr.counters, minWidth: 70, grow: 0.6, align: 'right', headerAlign: 'right', priority: 5,
                filterable: false,
                render: (r) => (r.hits === undefined
                    ? el('span', {class: 'ospl-counters ospl-muted', title: tr.statsUnavailable, text: '—'})
                    : L.counters(r.hits, counterLabels)),
                text: (r) => (r.hits === undefined ? '' : L.countersText(r.hits))
            }
        ].filter(Boolean);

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
                /* below the last policy: a new policy is appended anyway */
                go(before ? editorUrl + query({before: before.uuid}) : editorUrl);
            },
            /* every change is applied by the API (one reload for a multi row change), autoApply shows the result */
            remove: (rows) => autoApply.batch(rows, (row, defer) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_policy/' + encodeURIComponent(row.uuid), defer))),
            toggle: (rows, enable) => autoApply.batch(rows,
                (row, defer) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'toggle_policy/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'), defer))),
            move: (uuids, before) => autoApply.wrap(L.api.post(endpoint + 'move_policy_before/' + uuids.join(',') + '/' + encodeURIComponent(before))),
            moveEnd: (uuids) => autoApply.wrap(L.api.post(endpoint + 'move_policy_end/' + uuids.join(','))),
            /* "Copy" / "Paste": a disabled copy, placed before the target (or at the end) */
            paste: (sourceUuid, beforeUuid) => autoApply.wrap(L.api.post(endpoint + 'paste_policy/' + encodeURIComponent(sourceUuid) + '/' +
                (beforeUuid ? encodeURIComponent(beforeUuid) : 'end')))
        };

        const pairKey = (row) => L.splitList(row.srcintf).join(',') + '→' + L.splitList(row.dstintf).join(',');
        const pairLabel = (row) => [
            util.icon('fa-exchange ospl-group-if'),
            el('span', {text: L.interfaceText(row, 'srcintf', tr.all)}),
            el('span', {class: 'ospl-group-arrow', 'aria-hidden': 'true', text: '→'}),
            util.icon('fa-exchange ospl-group-if'),
            el('span', {text: L.interfaceText(row, 'dstintf', tr.all)})
        ];

        /* ---------- policy match ---------- */

        let ifOptions = null;
        function matchInterfaces() {
            if (ifOptions) {
                return Promise.resolve(ifOptions);
            }
            /* interfaces only (zone members included): the tool resolves the zones of the policies itself */
            return L.api.get(endpoint + 'match_interfaces', {}, true).then(function(res) {
                const rows = res.ok && res.data && Array.isArray(res.data.interfaces) ? res.data.interfaces : [];
                ifOptions = rows.map((o) => {
                    const name = ifName(o.value, o.label);
                    const zones = Array.isArray(o.zones) ? o.zones : [];
                    return {value: o.value, label: zones.length ? name + ' (' + trMatch.zone + ' ' + zones.join(', ') + ')' : name, name: name};
                });
                return ifOptions;
            });
        }

        function openMatch() {
            OSPolicy.PolicyMatch.open({
                url: endpoint + 'match_policy',
                interfaces: matchInterfaces,
                list: list,
                implicitId: IMPLICIT_ID,
                tr: trMatch
            });
        }

        list = new L('#policy_list', {
            id: 'policy',
            load: load,
            columns: columns,
            views: [
                {id: 'pair', label: tr.pairView, groupBy: pairKey, groupLabel: (key, rows) => (rows.length ? pairLabel(rows[0]) : key),
                    hiddenColumns: ['srcintf', 'dstintf'], movable: true},
                {id: 'sequence', label: tr.sequenceView, movable: true}
            ],
            defaultView: 'pair',
            pinned: implicitRow,
            pinnedGroupLabel: tr.implicit,
            groupCountBadge: true,
            label: (row) => (row.sequence ? row.sequence + ' ' : '') + row.name,
            actions: actions,
            logsUrl: (row) => '/ui/policy_report/forward#' + new URLSearchParams({q: 'policyid:' + row.uuid, t: '24h'}).toString(),
            leftTools: [{icon: 'fa-search', label: tr.policyMatch, title: tr.policyMatch, onClick: openMatch}],
            /* the pinned Implicit Deny row has its own editor (logging per IP version) */
            pinnedEdit: () => go(editorUrl + '/' + IMPLICIT_ID),
            selectionToolbar: false,
            inlineActions: true,
            viewSwitch: 'dropdown',
            exportFormats: ['csv', 'json'],
            filterBuilder: true,
            headerMenu: true,
            menuStyle: 'grouped',
            statusBar: true,
            responsive: true,
            /* no "pending" banner: changes are applied on save (OSPolicy.AutoApply) */
            empty: {text: tr.emptyText, createLabel: tr.createFirst}
        });

        function paintEngineState() {
            if (general && general.enabled === '0') {
                /* on in normal operation (factory default, takeover of the stock rules); off only after a removal of
                   the package or a failed takeover: switched on again here */
                const enable = el('button', {type: 'button', class: 'btn btn-primary btn-xs', on: {click: function () {
                    enable.disabled = true;
                    autoApply.wrap(L.api.post(endpoint + 'set', {policy: {general: {enabled: '1'}}})).then(function (res) {
                        if (!(res && res.ok && res.data && res.data.result === 'saved')) {
                            enable.disabled = false;
                            BootstrapDialog.show({type: BootstrapDialog.TYPE_WARNING, title: tr.engineOff, message: tr.engineOnFailed});
                            return;
                        }
                        general.enabled = '1';
                        list.reload();
                    });
                }}}, el('span', {text: tr.engineOn}));
                list.setNotice([
                    util.icon('fa-exclamation-triangle'),
                    el('span', {text: ' ' + tr.engineOff + ' '}),
                    enable
                ], 'warning');
            } else if (statsFailed || generalFailed) {
                const parts = [];
                if (statsFailed) {
                    parts.push(stats ? tr.statsStale : tr.statsMissing);
                }
                if (generalFailed) {
                    parts.push(tr.settingsUnavailable);
                }
                list.setNotice([util.icon('fa-info-circle'), el('span', {text: ' ' + parts.join(' ')})], 'info');
            } else {
                list.setNotice(null);
            }
        }

        list.reload();
    });
</script>

<div id="sdwan_conflicts"></div>
<div class="content-box ospl-page">
    <div id="policy_list"></div>
</div>
{# SD-WAN: direct references of member interfaces (module PolicySdwan, absent: nothing shown) #}
<script src="{{ asset.url('/ui/js/policy_sdwan/conflicts.js') }}"></script>
<script>
    $(document).ready(function() {
        if (window.OSPolicy && OSPolicy.SdwanConflicts) {
            OSPolicy.SdwanConflicts.attach('#sdwan_conflicts', {onChanged: () => window.location.reload()});
        }
    });
</script>
