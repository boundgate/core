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
 # Policy & Objects: Addresses, over the stock firewall alias model (/api/firewall/alias) plus the display
 # name / colour / interface layer of /api/policy/address (AddressMeta, see library AddressNames).
 # One URL for the list and the full page editor: #new, #new-group, #edit[-group]=<uuid>, #clone[-group]=<uuid>.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_address.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_country.js') }}"></script>

<script>
    $(document).ready(function() {
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const A = OSPolicy.Addresses;
        const util = OSPolicy.util;
        const el = util.el;
        /* stock alias API for listing, toggling, deleting and applying; our wrapper for get / add / set (display names) */
        const endpoint = '/api/firewall/alias/';
        const addressApi = '/api/policy/address/';
        const pageUrl = '/ui/policy/address';
        /*
         * The stock alias API only saves: the page reconfigures the aliases right after every change (no
         * separate "Apply" step), the policy pages apply on the server.
         */
        const flashKey = 'ospolicy.flash.alias';
        sessionStorage.removeItem('ospolicy.pending.alias');
        const decode = (obj) => { Object.keys(obj).forEach((k) => { obj[k] = util.decodeEntities(String(obj[k])); }); return obj; };

        /* editor layout of the Firewall Policy editor: strings of the (i) help, Info tab, docked picker and info panel */
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            category: "{{ lang._('Category') }}",
            other: "{{ lang._('Other') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}"
        });

        OSPolicy.setI18n({
            refTitle: "{{ lang._('References of “%s”') }}",
            refNone: "{{ lang._('Not used by any policy, rule or group.') }}",
            refCount: "{{ lang._('Used by %s object(s), click for details') }}",
            refPolicy: "{{ lang._('Firewall Policy') }}",
            refSnat: "{{ lang._('Central SNAT') }}",
            refGroup: "{{ lang._('Address group') }}",
            refServiceGroup: "{{ lang._('Service group') }}",
            refUnavailable: "{{ lang._('References could not be determined.') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested address does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}",
            groupCount: "%s",
            /* country picker and colour (ospolicy_country.js) */
            countrySearch: "{{ lang._('Search') }}",
            countryPlaceholder: "{{ lang._('Select a country/region') }}",
            countryAdd: "{{ lang._('Add another country/region') }}",
            countryAll: "{{ lang._('Select all of %s (%s)') }}",
            countryNone: "{{ lang._('No matching countries') }}",
            colorChange: "{{ lang._('Change') }}",
            colorNone: "{{ lang._('None') }}",
            colorTitle: "{{ lang._('Color') }}",
            regionAmerica: "{{ lang._('Americas') }}",
            regionEurope: "{{ lang._('Europe') }}",
            regionAfrica: "{{ lang._('Africa') }}",
            regionAsia: "{{ lang._('Asia') }}",
            regionOceania: "{{ lang._('Oceania') }}",
            regionIndian: "{{ lang._('Indian Ocean') }}",
            regionAtlantic: "{{ lang._('Atlantic Ocean') }}",
            regionOther: "{{ lang._('Other territories') }}"
        });

        const tr = decode({
            name: "{{ lang._('Name') }}",
            type: "{{ lang._('Type') }}",
            iface: "{{ lang._('Interface') }}",
            prefixIface: "{{ lang._('Prefix interface') }}",
            details: "{{ lang._('Details') }}",
            comments: "{{ lang._('Comments') }}",
            color: "{{ lang._('Color') }}",
            ref: "{{ lang._('Ref.') }}",
            byType: "{{ lang._('By Type') }}",
            byName: "{{ lang._('By Name') }}",
            managed: "{{ lang._('managed') }}",
            managedTitle: "{{ lang._('Maintained automatically by another page (threat feeds, geography, devices or hostname destinations).') }}",
            empty: "{{ lang._('No addresses yet.') }}",
            emptyGroups: "{{ lang._('No address groups yet.') }}",
            createFirst: "{{ lang._('Create New Address') }}",
            createFirstGroup: "{{ lang._('Create New Address Group') }}",
            tabAddress: "{{ lang._('Address') }}",
            tabGroup: "{{ lang._('Address Group') }}",
            kSubnet: "{{ lang._('Subnet') }}",
            kRange: "{{ lang._('IP Range') }}",
            kFqdn: "{{ lang._('FQDN') }}",
            kGeo: "{{ lang._('Geography') }}",
            kMac: "{{ lang._('MAC Address') }}",
            kDyn: "{{ lang._('Dynamic IPv6 Host') }}",
            kAsn: "{{ lang._('ASN') }}",
            kFeed: "{{ lang._('Feed (URL)') }}",
            kGroup: "{{ lang._('Address Group') }}",
            kInterface: "{{ lang._('Interface Subnet') }}",
            kReservation: "{{ lang._('DHCP Reservation') }}",
            reservationDesc: "{{ lang._('DHCP reservation %s') }}",
            reservationMatch: "{{ lang._('every IPv4 and IPv6 address of this MAC (incl. temporary IPv6)') }}",
            reservationTitle: "{{ lang._('Address from a DHCP reservation') }}",
            reservationText: "{{ lang._('This address object is created by a DHCP reservation (client address rule) and is removed with it. It matches the MAC address, i.e. every IPv4 and IPv6 address the device uses, including temporary IPv6 addresses. Edit or delete it in the client address rules of the interface.') }}",
            reservationOpen: "{{ lang._('Open assignment rules') }}",
            kSystem: "{{ lang._('System Table') }}",
            kGenerated: "{{ lang._('Generated List') }}",
            predefined: "{{ lang._('Predefined') }}",
            predefinedTitle: "{{ lang._('Predefined address') }}",
            predefinedText: "{{ lang._('This address object is predefined by the firewall: it can not be changed or deleted and is available in every address selection. Clone it for an editable copy.') }}",
            predefinedPublic: "{{ lang._('Its prefixes are generated from the bogon list (System: Firmware & Updates) and the special-purpose ranges, and follow the bogon list updates. It can not be changed, cloned or deleted.') }}",
            publicDetails: "{{ lang._('All IPv4 addresses except bogons') }}",
            cloneCopy: "{{ lang._('Clone') }}",
            kOther: "{{ lang._('Other') }}",
            fUrl: "{{ lang._('URL (IPs)') }}",
            fUrlTable: "{{ lang._('URL table') }}",
            fUrlJson: "{{ lang._('URL table (JSON)') }}",
            readonlyTitle: "{{ lang._('Read only address') }}",
            readonlyText: "{{ lang._('Interface subnets and system tables are maintained by the firewall and cannot be edited here.') }}",
            classicText: "{{ lang._('Port and user group aliases are edited on the classic Firewall: Aliases page. Open it now?') }}",
            deleteFailed: "{{ lang._('Not all addresses could be deleted, addresses that are still in use cannot be removed.') }}",
            titleNew: "{{ lang._('New Address') }}",
            titleNewGroup: "{{ lang._('New Address Group') }}",
            titleEdit: "{{ lang._('Edit Address') }}",
            titleEditGroup: "{{ lang._('Edit Address Group') }}",
            titleClone: "{{ lang._('Clone Address') }}",
            sectionAddress: "{{ lang._('Address') }}",
            sectionOptions: "{{ lang._('Options') }}",
            feedType: "{{ lang._('Feed format') }}",
            ipNetmask: "{{ lang._('IP/Netmask') }}",
            ipRange: "{{ lang._('IP Range') }}",
            fqdn: "{{ lang._('FQDN') }}",
            countries: "{{ lang._('Country/Region') }}",
            macs: "{{ lang._('MAC Address') }}",
            dynIds: "{{ lang._('Interface ID') }}",
            asns: "{{ lang._('AS Number') }}",
            urls: "{{ lang._('URL') }}",
            members: "{{ lang._('Members') }}",
            ipVersion: "{{ lang._('IP version') }}",
            both: "{{ lang._('Both') }}",
            any: "{{ lang._('any') }}",
            pathExpression: "{{ lang._('JSON path') }}",
            refresh: "{{ lang._('Refresh (days)') }}",
            statistics: "{{ lang._('Statistics') }}",
            statisticsOn: "{{ lang._('Count matches') }}",
            statisticsOff: "{{ lang._('Off') }}",
            enable: "{{ lang._('Status') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            internalName: "{{ lang._('Internal name') }}",
            internalHelp: "{{ lang._('Generated from the name when the address is created and never changed: policies, rules and groups reference it, so renaming is always safe. Shown in pf tables and logs.') }}",
            nameHelp: "{{ lang._('Up to 79 letters, digits, spaces and - _ . characters. Renaming never breaks policies, rules or groups that use the address.') }}",
            colorHelp: "{{ lang._('Shown as a dot next to the name in lists and selections.') }}",
            ifaceHelp: "{{ lang._('When set, the address is only offered for policies whose matching side (incoming interface for sources, outgoing interface for destinations) includes this interface.') }}",
            subnetHelp: "{{ lang._('Addresses or networks, IPv4 and IPv6, one per line: 192.0.2.0/24 or 192.0.2.0 255.255.255.0 (stored as 192.0.2.0/24), 2001:db8::/64.') }}",
            rangeHelp: "{{ lang._('First and last address, e.g. 192.0.2.10-192.0.2.20, one range per line.') }}",
            fqdnHelp: "{{ lang._('Hostnames are resolved periodically, e.g. www.example.com, one per line.') }}",
            geoHelp: "{{ lang._('Requires a GeoIP database (System: Firmware & Updates: Update Settings). Type to filter by name or ISO code; pick a continent heading to add all of its countries.') }}",
            macHelp: "{{ lang._('Full or partial MAC addresses, e.g. 00:11:22:33:44:55 or 00:11:22, one per line.') }}",
            dynHelp: "{{ lang._('Host part of an IPv6 address, combined with the dynamic prefix of the interface, e.g. ::1:2:3:4.') }}",
            asnHelp: "{{ lang._('Autonomous system numbers, e.g. 13335, one per line.') }}",
            urlHelp: "{{ lang._('Lists with one address or network per line, downloaded periodically.') }}",
            addUrl: "{{ lang._('Add URL') }}",
            badUrl: "{{ lang._('Enter an http or https URL.') }}",
            addEntry: "{{ lang._('Add entry') }}",
            badDyn: "{{ lang._('Enter the host part of an IPv6 address, e.g. ::1:2:3:4.') }}",
            membersHelp: "{{ lang._('Addresses and groups of any IP version; a policy limited to IPv4 or IPv6 ignores the members of the other version.') }}",
            managedNote: "{{ lang._('This address is maintained automatically, changes may be overwritten.') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            centralSnat: "{{ lang._('Central SNAT') }}",
            threatFeeds: "{{ lang._('Threat Feeds') }}",
            ipPoolsPage: "{{ lang._('IP Pools') }}",
            servicesPage: "{{ lang._('Services') }}",
            addressesPage: "{{ lang._('Addresses') }}",
            documentation: "{{ lang._('Documentation') }}",
            whereUsed: "{{ lang._('References') }}",
            entries: "{{ lang._('Entries') }}",
            loadedEntries: "{{ lang._('Loaded entries') }}",
            lastUpdated: "{{ lang._('Last updated') }}",
            addresses: "{{ lang._('Addresses') }}",
            familyV4: "{{ lang._('IPv4 only') }}",
            familyV6: "{{ lang._('IPv6 only') }}",
            familyBoth: "{{ lang._('IPv4 and IPv6') }}",
            groupFamily: "{{ lang._('Members with IPv4: %s, with IPv6: %s') }}"
        });

        /* ---------------------------------------------------------------------------- */
        /* address kinds: reference firewall types on top of the alias types         */
        /* ---------------------------------------------------------------------------- */

        const KINDS = {
            subnet: {label: tr.kSubnet, icon: 'fa-sitemap'},
            /* predefined Public_IPv4_Ranges: pf table generated from the bogon list (scripts/policy/public_ranges.py) */
            generated: {label: tr.kGenerated, icon: 'fa-globe', readonly: true},
            range: {label: tr.kRange, icon: 'fa-arrows-h'},
            fqdn: {label: tr.kFqdn, icon: 'fa-globe'},
            geography: {label: tr.kGeo, icon: 'fa-flag'},
            mac: {label: tr.kMac, icon: 'fa-laptop'},
            dynipv6: {label: tr.kDyn, icon: 'fa-random'},
            asn: {label: tr.kAsn, icon: 'fa-cloud'},
            feed: {label: tr.kFeed, icon: 'fa-rss'},
            group: {label: tr.kGroup, icon: 'fa-folder-o'},
            reservation: {label: tr.kReservation, icon: 'fa-thumb-tack', readonly: true, reservation: true},
            interface: {label: tr.kInterface, icon: 'fa-plug', readonly: true},
            system: {label: tr.kSystem, icon: 'fa-database', readonly: true},
            other: {label: tr.kOther, icon: 'fa-list-alt', classic: true}
        };
        const KIND_ORDER = Object.keys(KINDS);
        /* the predefined Public_IPv4_Ranges is built as a generated table, but to the user it is a subnet list like
           Private_IPv4_Ranges (the reference shows its predefined objects as plain subnets) */
        const shownKind = (r) => (r._kind === 'generated' && r._predefined ? 'subnet' : r._kind);
        /* IP versions (System > Settings): no new dynamic IPv6 hosts while IPv6 is turned off */
        const CREATABLE = ['subnet', 'range', 'fqdn', 'geography', 'mac', 'dynipv6', 'asn', 'feed']
            .filter((k) => k !== 'dynipv6' || !window.OSPolicyIpVersions || window.OSPolicyIpVersions.inet6 !== false);
        const FEED_TYPES = ['url', 'urltable', 'urljson'];

        const lines = (text) => String(text || '').split(/[\n,]+/).map((s) => s.trim()).filter((s) => s !== '');
        const isRange = (entry) => {
            const parts = String(entry).split('-');
            return parts.length === 2 && util.addressFamily(parts[0]) !== '' && util.addressFamily(parts[1]) !== '';
        };
        const isHostname = (entry) => util.addressFamily(entry) === '' && !isRange(entry) && entry.indexOf('!') !== 0;

        function kindOf(type, entries) {
            switch (type) {
                case 'network':
                    return 'subnet';
                case 'host':
                    if (entries.length && entries.every(isRange)) {
                        return 'range';
                    }
                    return entries.some(isHostname) ? 'fqdn' : 'subnet';
                case 'geoip':
                    return 'geography';
                case 'mac':
                    return 'mac';
                case 'dynipv6host':
                    return 'dynipv6';
                case 'asn':
                    return 'asn';
                case 'url':
                case 'urltable':
                case 'urljson':
                    return 'feed';
                case 'networkgroup':
                    return 'group';
                case 'internal':
                    return 'interface';
                case 'external':
                    return 'system';
                default:
                    return 'other';
            }
        }

        /* address objects of DHCP reservations (Network > Interfaces > DHCP Server), see DhcpSync::syncAliases() */
        const isReservation = (row) => row.type === 'mac' && /^\[policynet\] device /.test(String(row.description || ''));
        let reservations = {};
        const isManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || '')) ||
            /^\[policynet\]/.test(String(row.description || ''));

        /* family badge: IPv4 / IPv6 / Both, groups "IPv4 3 · IPv6 2" */
        function familyBadge(entry) {
            if (!entry || !entry.family) {
                return null;
            }
            const group = entry.type === 'networkgroup';
            const title = group ? OSPolicy.fmt(OSPolicy.fmt(tr.groupFamily, entry.v4 || 0), entry.v6 || 0)
                : {inet: tr.familyV4, inet6: tr.familyV6, both: tr.familyBoth}[entry.family];
            const text = group ? A.familySummary(entry) : (entry.family === 'both' ? tr.both : A.familyText(entry.family));
            return el('span', {class: 'ospa-family ospa-family--' + entry.family, title: title, text: text});
        }
        const familyText = (entry) => (!entry || !entry.family ? '' : (entry.type === 'networkgroup' ? A.familySummary(entry)
            : (entry.family === 'both' ? tr.both : A.familyText(entry.family))));

        const route = O.watchRoute();
        O.page('#address_page');
        if (route.mode === 'list') {
            document.getElementById('address_editor').hidden = true;
            buildList();
        } else {
            document.getElementById('address_list').hidden = true;
            buildEditor(route);
        }

        /* ---------------------------------------------------------------------------- */
        /* list: "Address" and "Address Group" as on the reference firewall         */
        /* ---------------------------------------------------------------------------- */

        function buildList() {
            let names = {};
            let refs = {};
            let countryNames = {};
            let addressMap = {};
            let loading = null;

            const display = (name) => A.label(addressMap, name);
            const metaOf = (row) => addressMap[row.name] || null;

            /* one request set for both lists */
            function loadAll(force) {
                if (!loading || force) {
                    loading = Promise.all([
                        L.api.search(endpoint + 'search_item'),
                        O.interfaceNames(),
                        OSPolicy.Refs.counts('address'),
                        A.names(true),
                        OSPolicy.Country.load(),
                        L.api.search('/api/policy_net/devices/search_device', true)
                    ]).then(function(res) {
                        reservations = {};
                        (res[5] || []).forEach((d) => { if (d.alias) { reservations[d.alias] = d; } });
                        names = res[1] || {};
                        refs = (res[2] && res[2].address) || {};
                        addressMap = res[3] || {};
                        countryNames = {};
                        (res[4] || []).forEach((c) => { countryNames[c.code] = c.name; });
                        const rows = (res[0] || []).filter((row) => row.type !== 'port').map(function(row) {
                            const entries = lines(row.content);
                            const reservation = isReservation(row);
                            if (reservation) {
                                const dev = reservations[row.name] || {};
                                row._reservation = dev;
                                row.description = OSPolicy.fmt(tr.reservationDesc, [dev.ipv4, dev['%interface'] || dev.interface, dev.description]
                                    .filter((x) => x).join(' · '));
                            }
                            const predefined = !!(addressMap[row.name] && addressMap[row.name].predefined);
                            return Object.assign(row, {
                                _entries: entries,
                                _kind: reservation ? 'reservation' : (predefined && row.type === 'external' ? 'generated' : kindOf(row.type, entries)),
                                _managed: isManaged(row), _display: display(row.name), _predefined: predefined
                            });
                        });
                        const extra = [];
                        /* interface subnets: the current networks of the interface */
                        rows.filter((r) => r._kind === 'interface').forEach(function(row) {
                            extra.push(L.api.get('/api/firewall/alias_util/list/' + encodeURIComponent(row.name), {}, true).then(function(r) {
                                row._networks = r.ok && Array.isArray(r.data.rows) ? r.data.rows.map((x) => String(x.ip)) : [];
                            }));
                        });
                        return Promise.all(extra).then(() => rows.sort((x, y) =>
                            (KIND_ORDER.indexOf(x._kind) - KIND_ORDER.indexOf(y._kind)) ||
                            String(x._display).localeCompare(String(y._display), undefined, {sensitivity: 'base'})));
                    });
                }
                return loading;
            }

            function details(row) {
                const entries = row._entries;
                switch (row._kind) {
                    case 'geography':
                        return entries.map((code) => (countryNames[code] ? countryNames[code] + ' (' + code + ')' : code));
                    case 'interface':
                        return row._networks || [];
                    case 'system':
                        return row.current_items !== '' ? [OSPolicy.fmt(tr.loadedEntries + ': %s', row.current_items)] : [];
                    case 'generated':
                        return [tr.publicDetails].concat(row.current_items !== '' ? [OSPolicy.fmt(tr.loadedEntries + ': %s', row.current_items)] : []);
                    case 'group':
                        return entries.map(display);
                    case 'reservation':
                        return entries.concat([tr.reservationMatch]);
                    default:
                        return entries;
                }
            }

            function detailsCell(row) {
                if (row._kind === 'geography' || row._kind === 'group') {
                    /* flags / member colours, one per line, at most 4 */
                    const node = el('div', {class: 'ospo-lines ospo-lines--clip ospa-members'});
                    row._entries.slice(0, 4).forEach(function(entry) {
                        const meta = addressMap[entry];
                        const text = row._kind === 'group' ? display(entry) : (countryNames[entry] ? countryNames[entry] + ' (' + entry + ')' : entry);
                        node.appendChild(el('div', {class: 'ospo-line', title: row._kind === 'group' && text !== entry ? text + ' (' + entry + ')' : text}, [
                            row._kind === 'geography' ? OSPolicy.Country.flag(entry) : (meta ? A.dot(meta.color) : null),
                            el('span', {text: text})
                        ]));
                    });
                    if (row._entries.length > 4) {
                        node.appendChild(el('div', {class: 'ospo-line ospl-muted', text: '+' + (row._entries.length - 4)}));
                    }
                    return node;
                }
                const node = O.lines(details(row), 4);
                node.classList.add('ospo-lines--clip');
                node.querySelectorAll('.ospo-line').forEach((line) => { line.title = line.textContent; });
                return node;
            }

            function interfaceOf(row) {
                const meta = metaOf(row);
                if (meta && meta.interface) {
                    return O.ifLabel(names, meta.interface, meta.interface);
                }
                if (row._kind === 'interface') {
                    const key = String(row.name).replace(/^__/, '').replace(/_network$/, '');
                    return O.ifLabel(names, key, String(row.description || key).replace(/ net$/, '').toUpperCase());
                }
                if (row._kind === 'dynipv6' && row.interface) {
                    return O.ifLabel(names, row.interface, row.interface);
                }
                return '';
            }

            const nameColumn = {
                id: 'name', title: tr.name, minWidth: 170, grow: 2, fixed: true,
                /* colour dot + display name; the "managed" badge wraps below the name instead of squeezing it */
                render: (r) => {
                    const meta = metaOf(r);
                    const cell = O.nameCell(r._display, r._predefined ? 'fa-lock' : KINDS[r._kind].icon, [
                        r._display !== r.name ? tr.internalName + ': ' + r.name : '', KINDS[shownKind(r)].label, r.description
                    ].filter(Boolean).join('\n'));
                    if (meta && meta.color) {
                        cell.insertBefore(A.dot(meta.color), cell.querySelector('.ospo-name-text'));
                    }
                    return el('span', {class: 'ospo-namecell'}, [
                        cell,
                        r._managed ? el('span', {class: 'ospo-tag', title: tr.managedTitle, text: tr.managed}) : null,
                        r._predefined ? el('span', {class: 'ospo-tag', title: r._kind === 'generated' ? tr.predefinedPublic : tr.predefinedText, text: tr.predefined}) : null
                    ]);
                },
                text: (r) => r._display
            };
            const familyColumn = {
                id: 'family', title: tr.ipVersion, minWidth: 90, grow: 0.8, priority: 2,
                render: (r) => familyBadge(metaOf(r)), text: (r) => familyText(metaOf(r))
            };
            const commentsColumn = {
                /* collapses first: least important when the table gets narrow, at most two lines */
                id: 'description', title: tr.comments, minWidth: 150, grow: 2, priority: 4,
                render: (r) => {
                    const text = L.plainText(r.description || '');
                    return el('span', {class: 'ospo-clamp', title: text, text: text});
                },
                text: (r) => L.plainText(r.description || '')
            };
            const refColumn = {
                id: 'ref', title: tr.ref, minWidth: 64, grow: 0.3, priority: 2,
                render: (r) => OSPolicy.Refs.cell('address', r.uuid, refs[r.uuid] || 0, r._display),
                text: (r) => String(refs[r.uuid] || 0)
            };
            const internalColumn = {
                id: 'internal', title: tr.internalName, minWidth: 130, grow: 1, priority: 5, visible: false,
                text: (r) => String(r.name)
            };

            function predefinedInfo(row, onClosed) {
                const generated = row._kind === 'generated';
                const buttons = [{label: OSPolicy.i18n.close, cssClass: 'btn-primary', action: (d) => d.close()}];
                if (!generated) {
                    buttons.unshift({label: tr.cloneCopy, action: (d) => { d.close(); O.go('clone', '', row.uuid); }});
                }
                BootstrapDialog.show({
                    title: tr.predefinedTitle + ': ' + row._display, type: BootstrapDialog.TYPE_INFO, buttons: buttons,
                    onhidden: () => { if (onClosed) { onClosed(); } },
                    message: $(el('div', {}, [
                        el('p', {text: generated ? tr.predefinedPublic : tr.predefinedText}),
                        el('p', {}, el('strong', {text: details(row).join(' · ')})),
                        row.description ? el('p', {class: 'text-muted', text: L.plainText(row.description)}) : null
                    ]))
                });
            }

            function edit(row, mode) {
                const kind = KINDS[row._kind];
                if (row._predefined && (mode === 'edit' || row._kind === 'generated')) {
                    predefinedInfo(row);
                    return;
                }
                if (kind.reservation) {
                    const ifkey = (row._reservation || {}).interface || '';
                    BootstrapDialog.show({
                        title: tr.reservationTitle, message: $(el('p', {text: tr.reservationText})), type: BootstrapDialog.TYPE_INFO,
                        buttons: [
                            {label: tr.reservationOpen, cssClass: 'btn-primary', action: () => {
                                window.location.href = ifkey ? '/ui/policy_net/interfaces/edit/' + encodeURIComponent(ifkey) + '#dhcp'
                                    : '/ui/policy_net/interfaces';
                            }},
                            {label: OSPolicy.i18n.close, action: (d) => d.close()}
                        ]
                    });
                    return;
                }
                if (kind.readonly) {
                    BootstrapDialog.show({
                        title: tr.readonlyTitle, message: $(el('p', {text: tr.readonlyText})), type: BootstrapDialog.TYPE_INFO,
                        buttons: [{label: OSPolicy.i18n.close, action: (d) => d.close()}]
                    });
                    return;
                }
                if (kind.classic) {
                    BootstrapDialog.confirm({
                        title: tr.readonlyTitle, message: $(el('p', {text: tr.classicText})), type: BootstrapDialog.TYPE_INFO,
                        callback: (ok) => { if (ok) { window.location.href = '/ui/firewall/alias'; } }
                    });
                    return;
                }
                O.go(mode, row._kind === 'group' ? 'group' : '', row.uuid);
            }

            const host = document.getElementById('address_list');
            const switchBar = el('div', {class: 'ospa-switch', role: 'tablist', 'aria-label': tr.addresses});
            const panes = {
                address: el('div', {id: 'address_list_address', role: 'tabpanel'}),
                group: el('div', {id: 'address_list_group', role: 'tabpanel'})
            };
            host.appendChild(switchBar);
            host.appendChild(panes.address);
            host.appendChild(panes.group);

            const autoApply = OSPolicy.AutoApply.attach('#address_list', {
                retryUrl: endpoint + 'reconfigure',
                flashKey: flashKey,
                onApplied: () => reloadAll()
            });
            const actions = {
                edit: (row) => edit(row, 'edit'),
                clone: (row) => edit(row, 'clone'),
                remove: (rows) => autoApply.afterSave(L.api.sequential(rows.filter((r) => !KINDS[r._kind].readonly && !r._predefined),
                    (row) => L.api.post(addressApi + 'del_item/' + encodeURIComponent(row.uuid)))).then(function(results) {
                    const failed = results.length < rows.length || results.some((r) => !r.ok || (r.data.result && r.data.result !== 'deleted'));
                    if (failed) {
                        BootstrapDialog.alert({title: OSPolicy.i18n.deleteTitle, message: tr.deleteFailed, type: BootstrapDialog.TYPE_WARNING});
                    }
                }),
                /* predefined objects stay enabled: the dialog explains why instead of a silent no-op */
                toggle: (rows, enable) => (rows.length && rows.every((r) => r._predefined) ? new Promise((resolve) => predefinedInfo(rows[0], resolve)) :
                    autoApply.afterSave(L.api.sequential(rows.filter((r) => !KINDS[r._kind].readonly && !r._predefined),
                    (row) => L.api.post(endpoint + 'toggle_item/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0')))))
            };

            const lists = {};
            const counts = {address: 0, group: 0};
            function makeList(tab) {
                const group = tab === 'group';
                lists[tab] = new O.List(panes[tab], {
                    id: group ? 'address_group' : 'address',
                    load: () => loadAll(false).then(function(rows) {
                        loading = null;     /* the next reload fetches again */
                        const shown = rows.filter((r) => (r._kind === 'group') === group);
                        counts[tab] = shown.length;
                        counts[group ? 'address' : 'group'] = rows.length - shown.length;
                        paintSwitch();
                        return shown;
                    }),
                    columns: group ? [
                        nameColumn,
                        {
                            id: 'details', title: tr.members, minWidth: 180, grow: 3, priority: 1,
                            render: detailsCell, text: (r) => details(r).join(', ')
                        },
                        familyColumn, commentsColumn, refColumn, internalColumn
                    ] : [
                        nameColumn,
                        {id: 'type', title: tr.type, minWidth: 110, grow: 1, priority: 2, text: (r) => KINDS[shownKind(r)].label},
                        {id: 'interface', title: tr.iface, minWidth: 110, grow: 1, priority: 3, text: interfaceOf},
                        familyColumn,
                        {
                            /* one entry per line, long entries (feed URLs) cut with an ellipsis, full text as tooltip */
                            id: 'details', title: tr.details, minWidth: 180, grow: 3, priority: 1,
                            render: detailsCell, text: (r) => details(r).join(', ')
                        },
                        commentsColumn, refColumn, internalColumn
                    ],
                    views: group ? [{id: 'name', label: tr.byName}] : [
                        {id: 'type', label: tr.byType, groupBy: (r) => shownKind(r), groupLabel: (key) => (KINDS[key] || KINDS.other).label},
                        {id: 'name', label: tr.byName}
                    ],
                    defaultView: group ? 'name' : 'type',
                    isDisabled: (r) => String(r.enabled) === '0',
                    label: (r) => r._display,
                    /* predefined objects can not be deleted */
                    canRemove: (r) => !r._predefined,
                    /* referenced addresses: Delete greyed out, a click shows where they are used */
                    removeBlocked: (rows) => {
                        const used = rows.filter((r) => refs[r.uuid]);
                        return used.length ? used.map((r) => OSPolicy.fmt(OSPolicy.i18n.refsInUse, refs[r.uuid])).join('\n') : null;
                    },
                    onRemoveBlocked: (rows) => {
                        const r = rows.find((x) => refs[x.uuid]);
                        OSPolicy.Refs.open('address', r.uuid, r._display, OSPolicy.fmt(OSPolicy.i18n.refsInUseTitle, r._display) + '. ' + OSPolicy.i18n.refsInUseText);
                    },
                    actions: Object.assign({create: () => O.go('new', group ? 'group' : '')}, actions),
                    empty: {text: group ? tr.emptyGroups : tr.empty, createLabel: group ? tr.createFirstGroup : tr.createFirst}
                });
                lists[tab].reload();
            }

            const tabKey = 'ospolicy.address.tab';
            let current = sessionStorage.getItem(tabKey) === 'group' ? 'group' : 'address';
            const tabButtons = {};
            ['address', 'group'].forEach(function(tab) {
                tabButtons[tab] = el('button', {
                    type: 'button', class: 'ospa-switch-btn', role: 'tab',
                    on: {click: () => select(tab)}
                });
                switchBar.appendChild(tabButtons[tab]);
            });
            function paintSwitch() {
                ['address', 'group'].forEach(function(tab) {
                    const btn = tabButtons[tab];
                    util.clear(btn);
                    btn.appendChild(el('span', {text: tab === 'group' ? tr.tabGroup : tr.tabAddress}));
                    btn.appendChild(el('span', {class: 'ospa-switch-count', text: String(counts[tab])}));
                    btn.classList.toggle('is-active', tab === current);
                    btn.setAttribute('aria-selected', tab === current ? 'true' : 'false');
                    panes[tab].hidden = tab !== current;
                });
            }
            function select(tab) {
                current = tab;
                sessionStorage.setItem(tabKey, tab);
                paintSwitch();
                if (!lists[tab]) {
                    makeList(tab);
                }
            }
            function reloadAll() {
                loading = null;
                Object.keys(lists).forEach((tab) => lists[tab].reload());
            }
            paintSwitch();
            makeList(current);
        }

        /* ---------------------------------------------------------------------------- */
        /* full page editor ("New Address": Name, Color, Interface, Type, ...)  */
        /* ---------------------------------------------------------------------------- */

        function buildEditor(rt) {
            O.formUi();
            let originalType = '';
            let names = {};
            const groupRoute = rt.kind === 'group';

            /* current kind and entries of the loaded record */
            const recordEntries = (fs) => {
                const raw = fs.record.content;
                return (OSPolicy.model.isOptionMap(raw) ? OSPolicy.model.selected(raw) : lines(raw)).filter((v) => v !== '');
            };
            const recordType = (fs) => (OSPolicy.model.isOptionMap(fs.record.type) ? (OSPolicy.model.selected(fs.record.type)[0] || '') : String(fs.record.type || ''));
            const recordKind = (fs) => {
                const type = recordType(fs);
                return type && fs.record.name ? kindOf(type, recordEntries(fs)) : (groupRoute ? 'group' : 'subnet');
            };
            /* content field per kind, only the visible one is submitted (as "content") */
            const CONTENT = {
                subnet: 'content_subnet', range: 'content_range', fqdn: 'content_fqdn', geography: 'content_geo',
                mac: 'content_mac', dynipv6: 'content_dyn', asn: 'content_asn', feed: 'content_url', group: 'content_members'
            };
            const contentDefault = (kind, asList) => (fs) => {
                if (recordKind(fs) !== kind) {
                    return asList ? [] : '';
                }
                const entries = recordEntries(fs);
                return asList ? entries : entries.join('\n');
            };
            const textContent = (id, kind, label, hint, help, rows) => ({
                id: id, type: 'textarea', label: label, hint: hint, help: help, rows: rows || 3, local: true, required: true,
                /* "10.0.0.0 255.0.0.0" => 10.0.0.0/8 per line, shown after leaving the box (OSPolicy.ip) */
                ip: kind === 'subnet' || kind === 'range' ? 'network' : undefined,
                default: contentDefault(kind, false), visibleWhen: {field: 'kind', is: kind}
            });

            /* short lists (feed URLs, IPv6 host parts): one value per row (shared multitext field) */
            const rowContent = (id, kind, label, hint, help, addLabel, validateItem) => ({
                id: id, type: 'multitext', label: label, hint: hint, help: help, local: true, required: true, separator: '\n',
                addLabel: addLabel, validateItem: validateItem, default: contentDefault(kind, true), visibleWhen: {field: 'kind', is: kind}
            });

            const sections = [
                {
                    id: 'address', title: groupRoute ? tr.kGroup : tr.sectionAddress, fields: [
                        {id: 'display_name', type: 'text', label: tr.name, required: true, maxlength: 79, help: tr.nameHelp},
                        {id: 'color', type: 'color', label: tr.color, help: tr.colorHelp},
                        {
                            id: 'bind_interface', type: 'select', label: tr.iface, help: tr.ifaceHelp, clearWhenHidden: true,
                            /* address groups have no interface (as on the reference firewall) */
                            visibleWhen: (values) => values.kind !== 'group',
                            options: (fs) => {
                                const keys = Object.keys(names).filter((k) => k !== 'lo0');
                                const current = fs.get('bind_interface');
                                if (current && keys.indexOf(current) === -1) {
                                    keys.push(current);
                                }
                                return [{value: '', label: tr.any}].concat(keys.map((k) => ({value: k, label: O.ifLabel(names, k, k)})));
                            }
                        },
                        {
                            id: 'kind', type: 'select', label: tr.type, local: true, required: true,
                            default: recordKind,
                            visibleWhen: (values) => values.kind !== 'group',
                            options: (fs) => {
                                const current = recordKind(fs);
                                const keys = CREATABLE.indexOf(current) === -1 ? CREATABLE.concat([current]) : CREATABLE;
                                return keys.map((k) => ({value: k, label: KINDS[k].label}));
                            }
                        },
                        {
                            id: 'feedtype', type: 'toggle', label: tr.feedType, local: true,
                            default: (fs) => (FEED_TYPES.indexOf(recordType(fs)) !== -1 ? recordType(fs) : 'urltable'),
                            options: [{value: 'url', label: tr.fUrl}, {value: 'urltable', label: tr.fUrlTable}, {value: 'urljson', label: tr.fUrlJson}],
                            visibleWhen: {field: 'kind', is: 'feed'}
                        },
                        textContent('content_subnet', 'subnet', tr.ipNetmask, '192.0.2.0/24', tr.subnetHelp),
                        textContent('content_range', 'range', tr.ipRange, '192.0.2.10-192.0.2.20', tr.rangeHelp),
                        textContent('content_fqdn', 'fqdn', tr.fqdn, 'www.example.com', tr.fqdnHelp),
                        {
                            id: 'content_geo', type: 'country', multiple: true, label: tr.countries, local: true, required: true,
                            help: tr.geoHelp, default: contentDefault('geography', true), visibleWhen: {field: 'kind', is: 'geography'}
                        },
                        textContent('content_mac', 'mac', tr.macs, '00:11:22:33:44:55', tr.macHelp),
                        rowContent('content_dyn', 'dynipv6', tr.dynIds, '::1:2:3:4', tr.dynHelp, tr.addEntry,
                            (v) => (OSPolicy.util.isIPv6(v) ? '' : tr.badDyn)),
                        textContent('content_asn', 'asn', tr.asns, '13335', tr.asnHelp),
                        rowContent('content_url', 'feed', tr.urls, 'https://', tr.urlHelp, tr.addUrl,
                            (v) => (/^https?:\/\/\S+$/i.test(v) ? '' : tr.badUrl)),
                        {
                            id: 'content_members', type: 'picker', label: tr.members, local: true, required: true, help: tr.membersHelp,
                            default: contentDefault('group', true), visibleWhen: {field: 'kind', is: 'group'},
                            picker: {
                                sources: [OSPolicy.Picker.presets.addresses({
                                    label: tr.addresses,
                                    /* no self reference, no feeds: networkgroup members are host / network / group aliases */
                                    exclude: (row) => (form && row.name === String(form.record.name || '')) || /^pol_(fqdn|rep|geo)_/.test(String(row.name || '')),
                                    freeEntry: null
                                })]
                            }
                        },
                        {
                            id: 'interface', type: 'select', label: tr.prefixIface, clearWhenHidden: true,
                            visibleWhen: {field: 'kind', is: 'dynipv6'},
                            options: (fs, modelOptions) => modelOptions.filter((o) => o.value !== '').map((o) =>
                                Object.assign({}, o, {label: O.ifLabel(names, o.value, o.label)}))
                        },
                        {
                            id: 'proto', type: 'toggle', label: tr.ipVersion, clearWhenHidden: true,
                            visibleWhen: {field: 'kind', is: ['geography', 'asn']},
                            fromModel: (raw) => OSPolicy.model.selected(raw).join(',') || 'IPv4,IPv6',
                            default: 'IPv4,IPv6',
                            options: [{value: 'IPv4', label: 'IPv4'}, {value: 'IPv6', label: 'IPv6'}, {value: 'IPv4,IPv6', label: tr.both}]
                        },
                        {
                            id: 'path_expression', type: 'text', label: tr.pathExpression, hint: '.[].prefix', clearWhenHidden: true,
                            visibleWhen: [{field: 'kind', is: 'feed'}, {field: 'feedtype', is: 'urljson'}]
                        },
                        {
                            id: 'updatefreq', type: 'text', label: tr.refresh, hint: '1', clearWhenHidden: true,
                            visibleWhen: [{field: 'kind', is: 'feed'}, {field: 'feedtype', is: ['urltable', 'urljson']}]
                        },
                        {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                    ]
                },
                {
                    id: 'options', title: tr.sectionOptions, fields: [
                        {id: 'enabled', type: 'switch', label: tr.enable, onLabel: tr.enabled, offLabel: tr.disabled},
                        {id: 'counters', type: 'switch', label: tr.statistics, onLabel: tr.statisticsOn, offLabel: tr.statisticsOff, advanced: true},
                        {
                            id: 'internal_name', type: 'static', label: tr.internalName, help: tr.internalHelp, advanced: true,
                            visibleWhen: () => !!(form && !form.isNew && form.record.name),
                            render: () => el('code', {text: form ? String(form.record.name || '') : ''})
                        }
                    ]
                }
            ];

            function typeFor(kind, values) {
                switch (kind) {
                    case 'subnet': {
                        const entries = lines(values.content_subnet);
                        return originalType === 'host' && entries.every((e) => e.indexOf('/') === -1) ? 'host' : 'network';
                    }
                    case 'range':
                    case 'fqdn':
                        return 'host';
                    case 'geography':
                        return 'geoip';
                    case 'mac':
                        return 'mac';
                    case 'dynipv6':
                        return 'dynipv6host';
                    case 'asn':
                        return 'asn';
                    case 'feed':
                        return values.feedtype || 'urltable';
                    case 'group':
                        return 'networkgroup';
                    default:
                        return originalType;
                }
            }

            function aliasBeforeSave(record, f) {
                const values = f.fieldset.values;
                const kind = values.kind;
                const field = CONTENT[kind];
                const raw = field ? values[field] : '';
                record.type = typeFor(kind, values);
                record.content = (Array.isArray(raw) ? raw : lines(raw)).join('\n');
                record.display_name = String(record.display_name || '').trim();
                return record;
            }

            function renderAside(frm, node) {
                const name = String(frm.record.name || '');
                return O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? addressApi + 'add_item' : addressApi + 'set_item/' + f.uuid),
                    beforeSave: aliasBeforeSave,
                    blocks: [frm.isNew ? null : OSPolicy.Refs.block('address', frm.uuid)],
                    links: [
                        {href: '/ui/policy/policy', icon: 'fa-shield', text: tr.policies},
                        {href: '/ui/policy/central_snat', icon: 'fa-exchange', text: tr.centralSnat},
                        {href: '/ui/policy/service', icon: 'fa-plug', text: tr.servicesPage}
                    ]
                });
            }

            let form = null;
            Promise.all([O.interfaceNames(), OSPolicy.Country.load()]).then(function(res) {
                names = res[0] || {};
                form = new OSPolicy.Form('#address_editor', {
                    modelKey: 'alias',
                    getUrl: addressApi + 'get_item/',
                    addUrl: addressApi + 'add_item',
                    setUrl: addressApi + 'set_item/',
                    uuid: rt.mode === 'edit' ? rt.uuid : '',
                    clone: rt.mode === 'clone' ? rt.uuid : '',
                    sections: sections,
                    returnUrl: pageUrl,
                    onSaved: (data, f) => OSPolicy.AutoApply.run(endpoint + 'reconfigure').then((result) => {
                        OSPolicy.AutoApply.flash(flashKey, result);
                        sessionStorage.setItem('ospolicy.address.tab', f.fieldset.values.kind === 'group' ? 'group' : 'address');
                        f.leave();
                    }),
                    title: (f) => {
                        const group = recordKind(f.fieldset) === 'group';
                        if (f.clone) {
                            return tr.titleClone;
                        }
                        return f.isNew ? (group ? tr.titleNewGroup : tr.titleNew) : (group ? tr.titleEditGroup : tr.titleEdit);
                    },
                    subtitle: (f) => (!f.isNew && f.record ? String(f.record.display_name || f.record.name || '') : ''),
                    aside: renderAside,
                    onLoaded: function(f) {
                        O.compactHelp(f);
                        originalType = f.clone ? '' : recordType(f.fieldset);
                        if (f.clone) {
                            /* the server generates a new internal name from the display name */
                            f.set('display_name', String(f.record.display_name || f.record.name || '').substring(0, 74) + ' copy');
                        }
                        if (!f.isNew && isManaged({name: f.record.name, description: f.record.description})) {
                            f.formNode.insertBefore(el('div', {class: 'osp-notice-box', role: 'note'}, [
                                util.icon('fa-info-circle'), el('span', {text: tr.managedNote})
                            ]), f.formNode.firstChild);
                        }
                    },
                    beforeSave: aliasBeforeSave
                });
                /* "content" and "type" validations belong to the visible content field / the type select */
                const fs = form.fieldset;
                const showErrors = fs.showErrors.bind(fs);
                fs.showErrors = function(validations, prefix) {
                    const mapped = {};
                    Object.keys(validations || {}).forEach(function(key) {
                        let target = key;
                        if (key === 'alias.content' && CONTENT[fs.values.kind]) {
                            target = 'alias.' + CONTENT[fs.values.kind];
                        } else if (key === 'alias.type') {
                            target = 'alias.kind';
                        } else if (key === 'alias.name') {
                            target = 'alias.display_name';
                        }
                        mapped[target] = validations[key];
                    });
                    return showErrors(mapped, prefix);
                };
                form.load();
            });
        }
    });
</script>

<div class="content-box ospl-page" id="address_page">
    <div id="address_list"></div>
    <div id="address_editor"></div>
</div>
