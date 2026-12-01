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

<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/policy_security/profiles.js') }}"></script>
<style>
    /* Security Profiles rows (switch, profile, edit link) */
    .osp-secp-line { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .osp-secp-line .osp-secp-select { flex: 1 1 220px; max-width: 360px; min-width: 160px; }
    .osp-secp-line .osp-secp-select[hidden], .osp-secp-link[hidden] { display: none; }
    .osp-secp-link { white-space: nowrap; }
    .osp-secp.is-disabled .osp-secp-line { opacity: .55; }
    .osp-secp-hint { margin-top: 4px; }
    .osp-ui2 .osp-secp-hint.osp-help { display: block; }
    .osp-secp-notes { display: flex; flex-direction: column; gap: 6px; }
    .osp-secp-notes .osp-note--warn > .fa { color: #c48a00; }
    .osp-secp-hidden { font-size: 90%; opacity: .8; }
</style>
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_autoapply.js') }}"></script>

<script>
    $(document).ready(function() {
        /* uuids are validated (hex and dashes only) by PolicyEditController */
        const policyUuid = '{{ policyUuid }}';
        const cloneUuid = '{{ cloneUuid }}';
        const endpoint = '/api/policy/policy/';
        const listUrl = '/ui/policy/policy';
        const formXml = {{ formPolicyJson }};
        const util = OSPolicy.util;
        const presets = OSPolicy.Picker.presets;
        /* NAT mode (System: Settings): policy-based NAT shows the NAT rows and virtual IPs as destination */
        const NAT_MODE = '{{ natMode }}';
        const policyNat = NAT_MODE === 'policy';
        const trNat = {
            nat: "{{ lang._('NAT') }}",
            poolConfig: "{{ lang._('IP pool configuration') }}",
            pools: "{{ lang._('IP pools') }}",
            poolsHelp: "{{ lang._('One IPv4 and / or one IPv6 pool, per IP version the policy matches.') }}",
            portTranslation: "{{ lang._('Source port translation') }}",
            portHelp: "{{ lang._('Always: a random source port. When port conflicts: keep the source port when it is free (the packet filter of this firewall picks a random port, like Always). Never: keep the source port (connections clash when it is taken).') }}",
            ipPools: "{{ lang._('IP Pools') }}",
            vips: "{{ lang._('Virtual IPs') }}",
            natType: "{{ lang._('NAT type') }}",
            natPlain: "{{ lang._('NAT') }}",
            nat46: "{{ lang._('NAT46') }}",
            nat64: "{{ lang._('NAT64') }}",
            natAf: "{{ lang._('NAT46 / NAT64') }}",
            natAfOff: "{{ lang._('Off') }}",
            natAfHelp: "{{ lang._('NAT64: IPv6 clients reach IPv4 servers through the NAT64 prefix. NAT46: IPv4 clients reach IPv6 servers through a virtual IP mapping to IPv6. The source address comes from the Central SNAT rules with NAT46 / NAT64 (else the outgoing interface address).') }}",
            natAfHelpPolicy: "{{ lang._('NAT: translate the source address in the same IP version (NAT44 / NAT66). NAT64: IPv6 clients reach IPv4 servers through the NAT64 prefix. NAT46: IPv4 clients reach IPv6 servers through a virtual IP mapping to IPv6.') }}",
            nat64Note: "{{ lang._('IPv6 clients reach IPv4 servers through the NAT64 prefix, the DNS64 prefix of the DNS service (default 64:ff9b::/96). Turn on DNS64 there so the clients get synthesized IPv6 addresses. IPv4 destinations of this policy limit the servers, all: every IPv4 server.') }}",
            nat46Note: "{{ lang._('The destination must be a virtual IP that maps to an IPv6 address (IPv4 virtual IP with Map to IPv6).') }}",
            dnsPage: "{{ lang._('DNS') }}",
            pools64Help: "{{ lang._('An IPv4 pool with NAT64 enabled (one per associated interface).') }}",
            pools46Help: "{{ lang._('An IPv6 pool with NAT46 enabled; a /96 range embeds the IPv4 address of the client.') }}",
            logViolation: "{{ lang._('Log Violation Traffic') }}",
            logViolationHelp: "{{ lang._('Log the traffic this policy blocks.') }}"
        };
        Object.keys(trNat).forEach((k) => { trNat[k] = util.decodeEntities(trNat[k]); });

        OSPolicy.setI18n({
            save: "{{ lang._('Save') }}",
            saving: "{{ lang._('Saving...') }}",
            cancel: "{{ lang._('Cancel') }}",
            close: "{{ lang._('Close') }}",
            done: "{{ lang._('Done') }}",
            loading: "{{ lang._('Loading...') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            validationFailed: "{{ lang._('Please correct the highlighted fields.') }}",
            saveFailed: "{{ lang._('The policy could not be saved.') }}",
            loadFailed: "{{ lang._('The policy could not be loaded.') }}",
            notFound: "{{ lang._('The requested policy does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            required: "{{ lang._('required') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            search: "{{ lang._('Search') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            hiddenIncompatible: "{{ lang._('%s hidden: not compatible with the selected IP version') }}",
            incompatible: "{{ lang._('Not compatible with the selected IP version') }}",
            use: "{{ lang._('Use %s') }}",
            selected: "{{ lang._('%s selected') }}",
            newAddress: "{{ lang._('New Address') }}",
            newCountries: "{{ lang._('New Country Address') }}",
            newService: "{{ lang._('New Service') }}",
            name: "{{ lang._('Name') }}",
            type: "{{ lang._('Type') }}",
            content: "{{ lang._('Content') }}",
            description: "{{ lang._('Description') }}",
            countries: "{{ lang._('Countries') }}",
            protocol: "{{ lang._('Protocol') }}",
            dstPorts: "{{ lang._('Destination ports') }}",
            srcPorts: "{{ lang._('Source ports') }}",
            icmpType: "{{ lang._('ICMP type') }}",
            ipProto: "{{ lang._('IP protocol number') }}",
            hosts: "{{ lang._('Host(s)') }}",
            networks: "{{ lang._('Network(s)') }}",
            kSubnet: "{{ lang._('Subnet') }}",
            kRange: "{{ lang._('IP Range') }}",
            kFqdn: "{{ lang._('FQDN') }}",
            ipNetmask: "{{ lang._('IP/Netmask') }}",
            ipRange: "{{ lang._('IP Range') }}",
            subnetHelp: "{{ lang._('Addresses or networks in CIDR notation, IPv4 and IPv6, one per line.') }}",
            rangeHelp: "{{ lang._('First and last address, e.g. 192.0.2.10-192.0.2.20, one range per line.') }}",
            fqdnHelp: "{{ lang._('Hostnames are resolved periodically, e.g. www.example.com, one per line.') }}",
            comments: "{{ lang._('Comments') }}",
            aliasNameHelp: "{{ lang._('Letters, digits and underscores, up to 32 characters.') }}",
            aliasContentHelp: "{{ lang._('One address or network per line (or comma separated).') }}",
            geoipHelp: "{{ lang._('Country addresses require the GeoIP source in Firewall: Aliases to be configured.') }}",
            portsHelp: "{{ lang._('One port or range per row, e.g. 443 or 8000-8080. Empty matches any port.') }}",
            addPort: "{{ lang._('Add port') }}",
            badPort: "{{ lang._('Enter a port (1-65535) or a range, e.g. 8000-8080.') }}",
            any: "{{ lang._('any') }}",
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            category: "{{ lang._('Category') }}",
            other: "{{ lang._('Other') }}"
        });
        /* help behind (i) buttons, Settings / Info tabs when narrow, docked "Select Entries" panel */
        OSPolicy.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
        const t = OSPolicy.i18n;
        const tr = {
            all: "{{ lang._('all') }}",
            always: "{{ lang._('always') }}",
            allServices: "{{ lang._('ALL') }}",
            titleNew: "{{ lang._('Create New Policy') }}",
            titleClone: "{{ lang._('Clone Policy') }}",
            titleEdit: "{{ lang._('Edit Policy') }}",
            sourceDestination: "{{ lang._('Source & Destination') }}",
            networkOptions: "{{ lang._('Firewall/Network Options') }}",
            loggingOptions: "{{ lang._('Logging Options') }}",
            nat: "{{ lang._('NAT') }}",
            natNote: "{{ lang._('Policies carry no NAT settings: source NAT from the matching Central SNAT rules is applied.') }}",
            natLink: "{{ lang._('Central SNAT') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            documentation: "{{ lang._('Documentation') }}",
            ipVersion: "{{ lang._('IP version') }}",
            ipVersionLocal: "{{ lang._('Only filters the address and service selections; this policy model has no IP version field, the policy matches IPv4 and IPv6.') }}",
            ipVersionHelp: "{{ lang._('Address family matched by this policy.') }}",
            both: "{{ lang._('Both') }}",
            inspection: "{{ lang._('Inspection mode') }}",
            profiles: "{{ lang._('Security Profiles') }}",
            profilesNone: "{{ lang._('No security profiles are available on this firewall yet. Accepted traffic is passed without inspection.') }}",
            profilesLoadFailed: "{{ lang._('The security profiles could not be loaded.') }}",
            flowBased: "{{ lang._('Flow-based') }}",
            proxyBased: "{{ lang._('Proxy-based') }}",
            inspectionHelp: "{{ lang._('Flow-based inspects packets as they pass; proxy-based terminates web connections on the firewall to inspect their content. Options that do not apply to the selected mode are not shown.') }}",
            pAntivirus: "{{ lang._('AntiVirus') }}",
            pWebfilter: "{{ lang._('Web Filter') }}",
            pDnsfilter: "{{ lang._('DNS Filter') }}",
            pAppcontrol: "{{ lang._('Application Control') }}",
            pIps: "{{ lang._('IPS') }}",
            pFilefilter: "{{ lang._('File Filter') }}",
            pGeoip: "{{ lang._('Geo Blocking') }}",
            pSsl: "{{ lang._('SSL Inspection') }}",
            noInspection: "{{ lang._('no-inspection') }}",
            editProfile: "{{ lang._('Edit') }}",
            createProfile: "{{ lang._('Create') }}",
            notOffered: "{{ lang._('Not available with %s inspection:') }}",
            installHint: "{{ lang._('Install: %s') }}",
            logging: "{{ lang._('Log traffic') }}",
            logOff: "{{ lang._('Off') }}",
            logHelp: "{{ lang._('Records the sessions this policy allows in the traffic log. The security profiles attached to this policy log their events (blocks, alerts, detected applications) by their own settings, also when this is off.') }}",
            logAll: "{{ lang._('All sessions') }}",
            comments: "{{ lang._('Comments') }}",
            enable: "{{ lang._('Enable this policy') }}",
            enabled: "{{ lang._('Enabled') }}",
            disabled: "{{ lang._('Disabled') }}",
            negate: "{{ lang._('Negate') }}",
            negateSourceHelp: "{{ lang._('Match everything except the selected source.') }}",
            negateDestinationHelp: "{{ lang._('Match everything except the selected destination.') }}",
            selectInterfaces: "{{ lang._('Select interfaces') }}",
            interfaces: "{{ lang._('Interfaces') }}",
            addresses: "{{ lang._('Addresses') }}",
            networks: "{{ lang._('Networks') }}",
            devices: "{{ lang._('Devices') }}",
            hostnames: "{{ lang._('Hostnames') }}",
            hostnamesEmpty: "{{ lang._('Type a hostname in the search box, e.g. example.com') }}",
            threatFeeds: "{{ lang._('Threat feeds') }}",
            countries: "{{ lang._('Countries') }}",
            services: "{{ lang._('Services') }}",
            groups: "{{ lang._('Groups') }}",
            policy: "{{ lang._('Policy') }}",
            policyId: "{{ lang._('ID') }}",
            uuid: "{{ lang._('UUID') }}",
            statistics: "{{ lang._('Statistics') }}",
            hits: "{{ lang._('Hits (packets)') }}",
            bytes: "{{ lang._('Bytes') }}",
            states: "{{ lang._('Active sessions') }}",
            evaluations: "{{ lang._('Evaluations') }}",
            lastHit: "{{ lang._('Last hit') }}",
            countersNote: "{{ lang._('Counters since the last filter reload or counter reset.') }}",
            statsUnavailable: "{{ lang._('Counters are not available.') }}",
            viewLogs: "{{ lang._('View matching logs') }}",
            insertHint: "{{ lang._('Inserted at the position chosen in the policy list') }}",
            internetService: "{{ lang._('Internet Service') }}",
            userTab: "{{ lang._('User') }}",
            userGroupType: "{{ lang._('User group') }}",
            userType: "{{ lang._('User') }}",
            isdbPage: "{{ lang._('Internet Service Database') }}",
            service: "{{ lang._('Service') }}",
            definedByIsdb: "{{ lang._('Defined by internet service') }}",
            definedByIsdbHelp: "{{ lang._('An internet service as destination brings its own protocols and ports, the Service field is not used. Select addresses as destination to set services again.') }}",
            isdbProtocol: "{{ lang._('Protocol') }}",
            isdbPorts: "{{ lang._('Ports') }}",
            isdbFamily: "{{ lang._('IP version') }}",
            isdbOrigin: "{{ lang._('Source') }}",
            isdbRanges: "{{ lang._('Ranges') }}",
            isdbServices: "{{ lang._('Internet service') }}",
            isdbAnyProto: "{{ lang._('any (address only)') }}",
            isdbAllPorts: "{{ lang._('all') }}",
            originVendor: "{{ lang._('Vendor') }}",
            originCurated: "{{ lang._('Curated') }}",
            originCustom: "{{ lang._('Custom') }}",
            originVendorTitle: "{{ lang._('Published by the vendor, downloaded by this firewall') }}",
            originCuratedTitle: "{{ lang._('Maintained in the catalogue (documented addresses, AS numbers or default ports)') }}",
            originCustomTitle: "{{ lang._('Custom internet service of this firewall') }}",
            statusPartial: "{{ lang._('Partial data: some of its sources have not been downloaded') }}",
            statusNodata: "{{ lang._('No data downloaded yet: the policy matches nothing until it is available') }}",
            statusDisabled: "{{ lang._('Its source is disabled: the policy matches nothing') }}",
            statusEmpty: "{{ lang._('The source lists no addresses: the policy matches nothing') }}",
            statusUnknown: "{{ lang._('Unknown internet service') }}",
            badgePartial: "{{ lang._('partial') }}",
            badgeNodata: "{{ lang._('no data') }}",
            badgeDisabled: "{{ lang._('disabled') }}",
            badgeEmpty: "{{ lang._('empty') }}",
            isdbUnavailable: "{{ lang._('The internet service details could not be loaded.') }}",
            isdbVersionHint: "{{ lang._('Only the %s addresses of the internet service are used (IP version of this policy).') }}",
            prefilled: "{{ lang._('Prefilled from a log entry: review the fields, enter a name and choose ACCEPT or DENY.') }}",
            prefillService: "{{ lang._('Service: %s matches %s.') }}",
            prefillNoService: "{{ lang._('No service object matches %s yet: create one with Create in the Service picker, otherwise the policy matches all services.') }}"
        };

        Object.keys(tr).forEach((key) => { tr[key] = util.decodeEntities(tr[key]); });

        let form = null;

        /* "Insert above / below" on the list: /ui/policy/policy_edit?before=<uuid>, moved there after the add */
        const insertBefore = (function() {
            const value = new URLSearchParams(window.location.search).get('before') || '';
            return !policyUuid && !cloneUuid && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value) ? value : '';
        })();

        /* compatibility hook: hide IPv4 only entries for IPv6 policies and vice versa */
        function familyFilter(row) {
            /* IP versions (System > Settings): objects of a turned off version only for NAT64 (embedded IPv4 destinations) */
            const ipv = window.OSPolicyIpVersions;
            if (ipv && (row.family === 'inet' || row.family === 'inet6') && ipv[row.family] === false && afMode() !== 'nat64') {
                return false;
            }
            return util.familyCompatible(row.family, form ? form.get('ipprotocol') : '');
        }

        /*
         * IP versions (System > Settings): NAT46 needs IPv4 and IPv6, NAT64 needs IPv6; a stored choice stays selectable.
         * In single version mode the IP version choice of the policy is hidden (it can only be that version).
         */
        function afChoices(options, fs) {
            const ipv = window.OSPolicyIpVersions;
            const raw = fs.record.nat_af;
            const stored = OSPolicy.model.isOptionMap(raw) ? (OSPolicy.model.selected(raw)[0] || '') : String(raw || '');
            return options.filter((o) => !ipv || o.value === stored || (o.value === 'nat64' ? ipv.inet6 !== false :
                (o.value === 'nat46' ? ipv.inet !== false && ipv.inet6 !== false : true)));
        }
        const dualStack = () => !window.OSPolicyIpVersions || window.OSPolicyIpVersions.mode === 'dual';

        /* NAT46 / NAT64 in effect (policy-based NAT: under the NAT switch) */
        function afMode(values) {
            const v = values || (form ? form.fieldset.values : {});
            if (v.action !== 'accept' || (policyNat && v.nat !== '1')) {
                return '';
            }
            return v.nat_af === 'nat46' || v.nat_af === 'nat64' ? v.nat_af : '';
        }

        /* destinations: NAT64 also takes IPv4 addresses (embedded in the NAT64 prefix), NAT46 only IPv4 virtual IPs */
        function destinationFilter(row) {
            const af = afMode();
            if (af === 'nat64') {
                return true;
            }
            if (af === 'nat46') {
                return row.type !== 'vip' || (row.family === 'inet' && !!row.altFamily);
            }
            return familyFilter(row);
        }

        /* threat feeds and geography sets (Threat Feeds module), the alias name is the stored value */
        const threatObjectsUrl = '/api/policy_threat/objects/list';
        function threatRows(resp, type) {
            if (!resp || !Array.isArray(resp.rows)) {
                return null;
            }
            return resp.rows.filter((row) => row.type === type).map((row) => ({
                value: row.name,
                label: row.label || row.name,
                type: type === 'feed' ? 'feed' : 'country',
                description: [row.description, row.enabled === '0' ? tr.disabled : ''].filter(Boolean).join(' · '),
                family: ''
            }));
        }
        /* GeoIP aliases plus the geography sets of the Threat Feeds module (when installed) */
        const countriesBase = presets.countries({label: tr.countries});
        const countriesTab = Object.assign({}, countriesBase, {
            transform: function(resp, ctx) {
                const aliases = countriesBase.transform(resp, ctx) || [];
                return new Promise(function(resolve) {
                    $.ajax({
                        type: 'GET', url: threatObjectsUrl, dataType: 'json', global: false,
                        complete: function(xhr, status) {
                            const geo = status === 'success' ? (threatRows(xhr.responseJSON, 'geo') || []) : [];
                            const seen = {};
                            geo.forEach((row) => { seen[row.value] = true; });
                            resolve(geo.concat(aliases.filter((row) => !seen[row.value])));
                        }
                    });
                });
            }
        });

        /* the managed FQDN host aliases are an implementation detail of hostname destinations */
        /* threat feed and geography aliases are offered on their own tabs */
        const notManaged = (row) => /^pol_(fqdn|rep|geo)_/.test(String(row.name || ''));
        const addressTabs = [
            /* "all" is listed first and highlighted while selected, as on the policy list */
            presets.addresses({label: tr.addresses, exclude: notManaged, special: [{value: 'any', label: tr.all, icon: 'fa-sitemap'}]}),
            presets.networks({label: tr.networks, endpoint: endpoint + 'list_network_select_options'}),
            presets.devices({label: tr.devices}),
            /* managed aliases of the Threat Feeds module, the tab stays hidden without it (404 / 403) */
            presets.endpoint({
                id: 'threat_feeds', label: tr.threatFeeds, icon: 'fa-shield', url: threatObjectsUrl,
                transform: (resp) => threatRows(resp, 'feed')
            }),
            countriesTab
        ];
        const destinationTabs = addressTabs.slice(0, 3).concat([
            presets.hostnames({label: tr.hostnames, emptyText: tr.hostnamesEmpty})
        ], addressTabs.slice(3));
        /*
         * virtual IPs as destination: policy-based NAT all of them, central NAT only those mapping to the other IP
         * version (used by NAT46 / NAT64 policies in both modes; the others apply on their own)
         */
        destinationTabs.splice(1, 0, presets.endpoint({
            id: 'vips', label: trNat.vips, icon: 'fa-random', url: '/api/policy/vip/search_vip',
            /* "+ Create": the virtual IP editor, the new one is selected by name (policy destinations hold names) */
            create: {title: trNat.vips, value: 'name', editor: '/ui/policy/vip#new'},
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.filter((row) => policyNat || !!row.alt_family).map((row) => ({
                value: row.name, label: row.name, type: 'vip', family: row.family || null, altFamily: row.alt_family || null,
                description: String(row.extip || '') + ' → ' + [row.mappedip, row.mappedip_alt].filter(Boolean).join(', ') +
                    (String(row.portforward) === '1' ? ' (' + String(row.protocol || '').toUpperCase() + ' ' + String(row.extport || '') + ')' : '')
            })) : null)
        }));
        /*
         * virtual servers (load balancing module): policy destination in policy-based NAT mode only, like the
         * reference (central NAT: they apply on their own); the tab stays hidden without the module (404 / 403)
         */
        destinationTabs.splice(2, 0, ...(policyNat ? [presets.endpoint({
            id: 'vservers', label: "{{ lang._('Virtual Servers') }}", icon: 'fa-server', url: '/api/policy_lb/virtual_server/search_vserver',
            create: {title: "{{ lang._('Virtual Servers') }}", value: 'name', editor: '/ui/policy_lb/virtual_server#new'},
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => ({
                value: row.name, label: row.name, type: 'vserver',
                family: String(row.family || '').indexOf(',') === -1 ? (row.family || null) : null,
                description: String(row.type || '') + ' ' + (row.address_list || []).map((a) => (a.indexOf(':') !== -1 ? '[' + a + ']' : a) + ':' + row.port).join(', ') +
                    (String(row.enabled) === '1' ? '' : ' (' + tr.disabled + ')')
            })) : null)
        })] : []));
        /*
         * Internet services (Internet Service Database module): an extra tab of the source and destination
         * pickers, stored in internet_service_src / internet_service_dst (values "isdb:<name>" in the form).
         * Addresses and internet services are never combined on one side; as destination the internet service
         * also replaces the Service field. Without the module the tab stays hidden (endpoint 404 / 403).
         */
        const ISDB_PREFIX = 'isdb:';
        const isIsdb = (value) => String(value).indexOf(ISDB_PREFIX) === 0;
        const isdbNames = (values) => (values || []).filter(isIsdb).map((value) => String(value).substring(ISDB_PREFIX.length));
        const isdbStatus = {
            partial: {badge: tr.badgePartial, text: tr.statusPartial},
            nodata: {badge: tr.badgeNodata, text: tr.statusNodata},
            disabled: {badge: tr.badgeDisabled, text: tr.statusDisabled},
            empty: {badge: tr.badgeEmpty, text: tr.statusEmpty},
            unknown: {badge: tr.badgeNodata, text: tr.statusUnknown}
        };
        const familyText = {inet: 'IPv4', inet6: 'IPv6', both: 'IPv4/IPv6'};
        const originBadge = {
            vendor: {text: tr.originVendor, title: tr.originVendorTitle, kind: 'vendor'},
            curated: {text: tr.originCurated, title: tr.originCuratedTitle, kind: 'curated'},
            mixed: {text: tr.originVendor + ' + ' + tr.originCurated, title: tr.originVendorTitle + ' / ' + tr.originCuratedTitle, kind: 'vendor'},
            custom: {text: tr.originCustom, title: tr.originCustomTitle, kind: 'custom'}
        };
        function isdbTab(direction) {
            return presets.endpoint({
                id: 'isdb_' + direction, label: tr.internetService, icon: 'fa-cloud',
                url: '/api/policy_isdb/catalog/picker', data: {direction: direction},
                hideWhenEmpty: true,
                transform: function(resp) {
                    if (!resp || !Array.isArray(resp.rows)) {
                        return null;
                    }
                    return resp.rows.map(function(row) {
                        const state = isdbStatus[row.status] || null;
                        return {
                            value: ISDB_PREFIX + row.value,
                            label: row.label || row.value,
                            /* grouped by vendor in the docked picker, groups and custom services on their own */
                            type: row.type || '',
                            icon: row.kind === 'group' ? 'fa-folder-o' : (row.kind === 'custom' ? 'fa-cube' : 'fa-cloud'),
                            description: row.description || '',
                            family: row.family || '',
                            badges: [
                                familyText[row.family] ? {text: familyText[row.family], kind: 'family'} : null,
                                originBadge[row.origin] || null,
                                state ? {text: state.badge, title: state.text, kind: 'warn'} : null
                            ].filter(Boolean),
                            warn: state ? state.text : ''
                        };
                    });
                }
            });
        }
        /*
         * Users and user groups of the source (User & Authentication, field source_users, values "group:<name>" /
         * "user:<name>"): combined with the source addresses, the policy matches only identified addresses of them
         * (Windows logon detection, web filter sign-in). Shown as a tab of the source picker, like the reference.
         */
        const isUser = (value) => /^(group|user):/.test(String(value));
        const userTab = presets.endpoint({
            id: 'users', label: tr.userTab, icon: 'fa-user', url: '/api/policy/policy_users/picker', hideWhenEmpty: true,
            transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => ({
                value: row.value, label: row.label, type: row.kind === 'group' ? tr.userGroupType : tr.userType,
                icon: row.kind === 'group' ? 'fa-users' : 'fa-user', description: row.description || '', family: null
            })) : null)
        });
        /* form value of source / destination: the internet services when set, the addresses otherwise (+ users) */
        const sideFromModel = (isdbField) => function(raw, record) {
            const names = OSPolicy.model.toList(String((record && record[isdbField]) || ''));
            const users = isdbField === 'internet_service_src' ? OSPolicy.model.toList(String((record && record.source_users) || '')) : [];
            if (names.length) {
                return names.map((name) => ISDB_PREFIX + name).concat(users);
            }
            const plain = OSPolicy.model.isOptionMap(raw) ? OSPolicy.model.selected(raw) : OSPolicy.model.toList(raw);
            /* addresses "all" plus users: the users alone are shown */
            return (users.length ? plain.filter((v) => v !== 'any') : plain).concat(users);
        };
        const sideToModel = (value) => {
            const plain = (value || []).filter((v) => !isIsdb(v) && !isUser(v));
            return (plain.length ? plain : ['any']).join(',');
        };
        /* the save request: internet services into their own fields, a destination one clears the services */
        function isdbPayload(record, frm) {
            record.internet_service_dst = isdbNames(frm.get('destination')).join(',');
            record.internet_service_src = isdbNames(frm.get('source')).join(',');
            record.source_users = (frm.get('source') || []).filter(isUser).join(',');
            if (record.source_users !== '') {
                record.source_not = '0';
            }
            if (record.internet_service_dst !== '') {
                record.services = '';
                record.destination_not = '0';
            }
            if (record.internet_service_src !== '') {
                record.source_not = '0';
            }
            return record;
        }

        /* Service row while an internet service is the destination: its protocol / port tuples, read only */
        const isdbService = {
            node: null,
            key: null,
            render: function() {
                if (!this.node) {
                    this.node = util.el('div', {class: 'osp-isdb-defined'});
                }
                this.key = null;
                this.update();
                return this.node;
            },
            update: function() {
                const names = isdbNames(form ? form.get('destination') : []);
                const key = names.join(',');
                if (!this.node || key === this.key) {
                    return;
                }
                this.key = key;
                const el = util.el;
                util.clear(this.node);
                if (!names.length) {
                    return;
                }
                const head = el('div', {class: 'osp-isdb-defined-head'}, [util.icon('fa-cloud'), el('span', {text: tr.definedByIsdb})]);
                const body = el('div', {class: 'osp-help', text: t.loading});
                util.append(this.node, [head, body, el('div', {class: 'osp-help', text: tr.definedByIsdbHelp})]);
                ajaxGet('/api/policy/policy/internet_services', {names: key}, (data, status) => {
                    if (this.key !== key) {
                        return;
                    }
                    util.clear(body);
                    body.className = '';
                    if (status !== 'success' || !data || !data.available) {
                        util.append(body, el('div', {class: 'osp-isdb-warn', text: tr.isdbUnavailable}));
                        return;
                    }
                    const rows = data.tuples || [];
                    const multi = names.length > 1 || (data.services || []).some((svc) => svc.kind === 'group');
                    const wanted = form.get('ipprotocol');
                    const table = el('table', {class: 'osp-isdb-tuples'}, [
                        el('thead', {}, el('tr', {}, [tr.isdbProtocol, tr.isdbPorts, tr.isdbFamily, tr.isdbOrigin, tr.isdbRanges]
                            .concat(multi ? [tr.isdbServices] : []).map((h) => el('th', {text: h}))))
                    ]);
                    const tbody = el('tbody');
                    rows.forEach(function(tup) {
                        const proto = tup.proto === '' ? tr.isdbAnyProto : (tup.proto === 'ipv6-icmp' ? 'ICMPv6' : tup.proto.toUpperCase());
                        const origin = (tup.origin || []).map((o) => (originBadge[o] || {text: o}).text).join(', ');
                        const portsOrigin = (tup.ports_origin || []).map((o) => (originBadge[o] || {text: o}).text).join(', ');
                        tbody.appendChild(el('tr', {}, [
                            el('td', {text: proto}),
                            el('td', {class: 'osp-isdb-ports', text: tup.ports !== '' ? tup.ports.split(',').join(', ') : (['tcp', 'udp'].indexOf(tup.proto) !== -1 ? tr.isdbAllPorts : '—'),
                                title: portsOrigin ? tr.isdbPorts + ': ' + portsOrigin : undefined}),
                            el('td', {text: (tup.families || []).map((f) => familyText[f] || f).join(', ')}),
                            el('td', {text: origin}),
                            el('td', {text: String(tup.count || 0)})
                        ].concat(multi ? [el('td', {text: (tup.services || []).join(', ')})] : [])));
                    });
                    table.appendChild(tbody);
                    if (rows.length) {
                        body.appendChild(table);
                    }
                    (data.services || []).forEach(function(svc) {
                        const state = isdbStatus[svc.status];
                        if (state) {
                            body.appendChild(el('div', {class: 'osp-note osp-note--warn'}, [
                                util.icon('fa-exclamation-triangle osp-isdb-warn'),
                                el('span', {text: svc.name + ': ' + state.text})
                            ]));
                        }
                    });
                    if (wanted === 'inet' || wanted === 'inet6') {
                        body.appendChild(el('div', {class: 'osp-help', text: OSPolicy.fmt(tr.isdbVersionHint, wanted === 'inet' ? 'IPv4' : 'IPv6')}));
                    }
                });
            }
        };

        const serviceTabs = [
            presets.services({label: tr.services, type: 'service'}),
            presets.services({label: tr.groups, type: 'group'})
        ];

        const addressPicker = (tabs, filter) => ({
            sources: tabs,
            exclusive: ['any'],
            emptyValue: ['any'],
            labels: {any: tr.all},
            filter: filter || familyFilter,
            /* addresses or internet services, never both */
            partition: (value) => (isIsdb(value) ? 'isdb' : 'address')
        });
        /* "any" (every interface) stands alone, the model refuses it combined with others */
        const interfacePicker = {
            title: tr.selectInterfaces,
            icon: 'fa-exchange',
            interfaces: true,
            exclusive: ['any'],
            labels: {any: tr.any}
        };
        /* negation is only valid for a single, specific entry */
        const singleEntry = (id) => (values) => (values[id] || []).length === 1 && values[id][0] !== 'any' && !isIsdb(values[id][0]) && !isUser(values[id][0]);

        /*
         * Security Profiles section: the offer comes from the PolicySecurity framework (compatibility matrix,
         * engine status, profiles), per inspection mode. Types hidden in the mode are not rendered (their
         * reason is listed below the rows), missing engines are greyed out with the install hint.
         */
        const security = {
            /* display order of the reference firewall */
            TYPES: [
                {type: 'antivirus', field: 'av_profile', label: tr.pAntivirus},
                {type: 'webfilter', field: 'webfilter_profile', label: tr.pWebfilter},
                {type: 'dnsfilter', field: 'dnsfilter_profile', label: tr.pDnsfilter},
                {type: 'appcontrol', field: 'appcontrol_profile', label: tr.pAppcontrol},
                {type: 'geoip', field: 'geoip_profile', label: tr.pGeoip},
                {type: 'ips', field: 'ips_profile', label: tr.pIps},
                {type: 'filefilter', field: 'filefilter_profile', label: tr.pFilefilter},
                {type: 'ssl', field: 'ssl_profile', label: tr.pSsl}
            ],
            ready: false,
            failed: false,
            options: {},
            warnings: [],
            mode: function() {
                const mode = form ? form.get('inspection_mode') : '';
                return mode === 'proxy' ? 'proxy' : 'flow';
            },
            current: function() {
                return this.options[this.mode()] || null;
            },
            visible: function(type) {
                const opts = this.current();
                const t = opts && opts.types && opts.types[type];
                return !!t && t.state !== 'hidden';
            },
            state: function(type) {
                const opts = this.current();
                const info = opts && opts.types && opts.types[type];
                if (!info) {
                    return {options: [], disabled: true};
                }
                const states = window.PolicySecurity.fieldStates(opts)[type] || {};
                let hint = states.hint || '';
                /* a type refined by the selected SSL/SSH profile (IPS in proxy mode: deep inspection) */
                if (info.with_ssl && states.visible && !states.disabled) {
                    const sslUuid = form ? form.get('ssl_profile') : '';
                    const sslInfo = opts.types.ssl || {};
                    const sslRow = (sslInfo.profiles || []).find((p) => p.uuid === sslUuid);
                    const refined = sslRow && info.with_ssl[sslRow.variant || ''];
                    if (refined) {
                        hint = refined.reason || '';
                    }
                }
                if (states.disabled && info.install && hint.indexOf(info.install) === -1) {
                    hint = [hint, tr.installHint.replace('%s', info.install)].filter(Boolean).join(' ');
                }
                return {
                    options: (info.profiles || []).map((p) => ({value: p.uuid, label: p.name, disabled: !p.available,
                        title: p.reason || p.description || ''})),
                    disabled: states.disabled,
                    hint: hint,
                    page: info.page || '',
                    noSwitch: type === 'ssl',
                    noneLabel: tr.noInspection
                };
            },
            load: function(refresh) {
                if (!window.PolicySecurity) {
                    this.failed = true;
                    this.ready = false;
                    return Promise.resolve();
                }
                return Promise.all(['flow', 'proxy'].map((mode) => window.PolicySecurity.options(mode, 'accept', refresh)
                    .then((data) => { this.options[mode] = data; })))
                    .then(() => { this.ready = true; this.failed = false; })
                    .catch(() => { this.failed = true; });
            },
            /* repaint rows and visibility after the offer or the mode changed */
            refresh: function() {
                if (!form || !form.fieldset) {
                    return;
                }
                this.TYPES.forEach((spec) => {
                    const widget = form.fieldset.widgets[spec.field];
                    if (widget && widget.refresh) {
                        widget.refresh();
                        form.fieldset.values[spec.field] = widget.get();
                    }
                });
                const notes = form.fieldset.widgets.profiles_notes;
                if (notes && notes.refresh) {
                    notes.refresh();
                }
                form.fieldset.updateVisibility();
            },
            selections: function() {
                const result = {};
                this.TYPES.forEach((spec) => {
                    if (this.visible(spec.type)) {
                        result[spec.type] = form.get(spec.field) || '';
                    }
                });
                return result;
            },
            /* non blocking warnings of the matrix (e.g. web filter without deep inspection) */
            validate: function() {
                clearTimeout(this._timer);
                this._timer = setTimeout(() => {
                    if (!this.ready || form.get('action') !== 'accept') {
                        return;
                    }
                    window.PolicySecurity.validate(this.mode(), 'accept', this.selections()).then((data) => {
                        this.warnings = (data && Array.isArray(data.warnings)) ? data.warnings : [];
                        const notes = form.fieldset.widgets.profiles_notes;
                        if (notes && notes.refresh) {
                            notes.refresh();
                        }
                    }, () => {});
                }, 250);
            },
            renderNotes: function() {
                const el = util.el;
                if (this.failed) {
                    return el('div', {class: 'osp-placeholder-box', text: window.PolicySecurity ? tr.profilesLoadFailed : tr.profilesNone});
                }
                const opts = this.current();
                if (!this.ready || !opts) {
                    return el('div', {class: 'osp-help', text: t.loading});
                }
                const items = [];
                (opts.notes || []).filter((n) => /fall back|flow-based inspection/i.test(n) && this.mode() === 'proxy')
                    .forEach((n) => items.push(el('div', {class: 'osp-note'}, [util.icon('fa-info-circle'), el('span', {text: n})])));
                this.warnings.filter((w) => (opts.notes || []).indexOf(w) === -1).forEach((w) => items.push(el('div', {class: 'osp-note osp-note--warn'},
                    [util.icon('fa-exclamation-triangle'), el('span', {text: String(w)})])));
                const hidden = this.TYPES.filter((spec) => opts.types && opts.types[spec.type] && opts.types[spec.type].state === 'hidden');
                if (hidden.length) {
                    const modeLabel = this.mode() === 'proxy' ? tr.proxyBased : tr.flowBased;
                    items.push(el('div', {class: 'osp-help osp-secp-hidden'}, [
                        el('div', {text: tr.notOffered.replace('%s', modeLabel.toLowerCase())}),
                        el('ul', {}, hidden.map((spec) => el('li', {}, [
                            el('strong', {text: spec.label + ': '}), opts.types[spec.type].reason || ''
                        ])))
                    ]));
                }
                return el('div', {class: 'osp-secp-notes'}, items);
            }
        };

        /* field order and sections follow the usual policy dialog: identity and interfaces first */
        const sections = [
            {
                id: 'general',
                fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 64},
                    /* no schedule means the policy is always active, the list shows "always" too */
                    {id: 'schedule', type: 'select', advanced: false, labels: {'': tr.always}},
                    {
                        /* required: a prefilled policy (log entry) leaves the choice to the user */
                        id: 'action', type: 'toggle', required: true,
                        variants: {accept: 'accept', deny: 'deny'},
                        icons: {accept: 'fa-check', deny: 'fa-ban'}
                    },
                    {id: 'srcintf', type: 'picker', required: true, picker: interfacePicker},
                    {id: 'dstintf', type: 'picker', required: true, picker: interfacePicker}
                ]
            },
            {
                id: 'match',
                title: tr.sourceDestination,
                fields: [
                    {
                        /* not in the model (yet): rendered as a local filter for the pickers */
                        id: 'ipprotocol', type: 'toggle', label: tr.ipVersion,
                        optional: true, localFallback: true, default: 'inet46',
                        help: (fs, field) => (field._local ? tr.ipVersionLocal : tr.ipVersionHelp),
                        options: (fs, modelOptions) => (modelOptions.length ? modelOptions : [
                            {value: 'inet', label: 'IPv4'},
                            {value: 'inet6', label: 'IPv6'},
                            {value: 'inet46', label: tr.both}
                        ]),
                        visibleWhen: () => dualStack()
                    },
                    {
                        id: 'source', type: 'picker', required: true, picker: addressPicker(addressTabs.concat([userTab, isdbTab('source')])),
                        fromModel: sideFromModel('internet_service_src'), toModel: sideToModel
                    },
                    {
                        id: 'source_not', type: 'switch', label: '', noLabel: true, compact: true,
                        onLabel: tr.negate, offLabel: tr.negate, help: tr.negateSourceHelp,
                        visibleWhen: singleEntry('source'), clearWhenHidden: true, emptyValue: '0'
                    },
                    {
                        id: 'destination', type: 'picker', required: true, picker: addressPicker(destinationTabs.concat([isdbTab('destination')]), destinationFilter),
                        fromModel: sideFromModel('internet_service_dst'), toModel: sideToModel
                    },
                    {
                        id: 'destination_not', type: 'switch', label: '', noLabel: true, compact: true,
                        onLabel: tr.negate, offLabel: tr.negate, help: tr.negateDestinationHelp,
                        visibleWhen: singleEntry('destination'), clearWhenHidden: true, emptyValue: '0'
                    },
                    {
                        /* kept while hidden: switching the destination back to addresses restores it */
                        id: 'services', type: 'picker',
                        picker: {sources: serviceTabs, emptyLabel: tr.allServices, filter: familyFilter},
                        visibleWhen: (values) => isdbNames(values.destination).length === 0
                    },
                    {
                        id: 'services_isdb', type: 'static', local: true, label: tr.service,
                        render: () => isdbService.render(),
                        visibleWhen: (values) => isdbNames(values.destination).length > 0
                    }
                ]
            },
            {
                id: 'network',
                title: tr.networkOptions,
                fields: [
                    {
                        /* "Inspection mode", only offered when the model provides it */
                        id: 'inspection_mode', type: 'toggle', label: tr.inspection, optional: true,
                        help: tr.inspectionHelp, labels: {flow: tr.flowBased, proxy: tr.proxyBased},
                        visibleWhen: (values) => values.action === 'accept' && security.ready,
                        icons: {flow: 'fa-tachometer', proxy: 'fa-exchange'}
                    },
                    {
                        id: 'nat_note', type: 'static', local: true, label: tr.nat,
                        render: () => util.el('div', {class: 'osp-note'}, [
                            util.icon('fa-info-circle'),
                            util.el('span', {}, [
                                tr.natNote + ' ',
                                util.el('a', {href: '/ui/policy/central_snat', text: tr.natLink})
                            ])
                        ]),
                        visibleWhen: (values) => !policyNat && values.action === 'accept'
                    },
                    {
                        /* central NAT: NAT46 / NAT64 is the policy's only NAT option (reference layout) */
                        id: 'nat_af_central', type: 'toggle', label: trNat.natAf, help: trNat.natAfHelp, local: true,
                        default: (fs) => {
                            const raw = fs.record.nat_af;
                            const sel = OSPolicy.model.isOptionMap(raw) ? (OSPolicy.model.selected(raw)[0] || '') : String(raw || '');
                            return sel === 'nat46' || sel === 'nat64' ? sel : '';
                        },
                        options: (fs) => afChoices([{value: '', label: trNat.natAfOff}, {value: 'nat46', label: trNat.nat46},
                            {value: 'nat64', label: trNat.nat64}], fs),
                        onChange: (value, fs) => fs.set('nat_af', value, true),
                        visibleWhen: (values) => !policyNat && values.action === 'accept'
                    },
                    /* policy-based NAT (reference: NAT switch, IP pool configuration, source port translation) */
                    {
                        id: 'nat', type: 'switch', label: trNat.nat, optional: true,
                        visibleWhen: (values) => policyNat && values.action === 'accept'
                    },
                    {
                        /* policy-based NAT: NAT | NAT46 | NAT64 under the NAT switch (reference layout) */
                        id: 'nat_type', type: 'toggle', label: trNat.natType, help: trNat.natAfHelpPolicy, local: true,
                        default: (fs) => {
                            const raw = fs.record.nat_af;
                            const sel = OSPolicy.model.isOptionMap(raw) ? (OSPolicy.model.selected(raw)[0] || '') : String(raw || '');
                            return sel === 'nat46' || sel === 'nat64' ? sel : 'nat';
                        },
                        options: (fs) => afChoices([{value: 'nat', label: trNat.natPlain}, {value: 'nat46', label: trNat.nat46},
                            {value: 'nat64', label: trNat.nat64}], fs),
                        onChange: (value, fs) => fs.set('nat_af', value === 'nat' ? '' : value, true),
                        visibleWhen: (values) => policyNat && values.action === 'accept' && values.nat === '1'
                    },
                    {
                        /* stored value of both choices above; empty while NAT46 / NAT64 is not in effect */
                        id: 'nat_af', type: 'hidden', optional: true,
                        toModel: (value, fs) => (afMode(fs.values) || '')
                    },
                    {
                        id: 'nat_af_note', type: 'static', local: true, label: '', noLabel: true,
                        render: () => util.el('div', {class: 'osp-note'}, [
                            util.icon('fa-info-circle'),
                            util.el('span', {}, afMode() === 'nat46' ? [trNat.nat46Note] : [
                                trNat.nat64Note + ' ',
                                util.el('a', {href: '/ui/policy_net/dns', text: trNat.dnsPage})
                            ])
                        ]),
                        visibleWhen: (values) => afMode(values) !== ''
                    },
                    {
                        id: 'nat_pool', type: 'toggle', label: trNat.poolConfig, optional: true,
                        visibleWhen: (values) => policyNat && values.action === 'accept' && values.nat === '1'
                    },
                    {
                        id: 'ippools', type: 'picker', label: trNat.pools, optional: true, clearWhenHidden: true,
                        help: (fs) => ({nat64: trNat.pools64Help, nat46: trNat.pools46Help}[afMode(fs.values)] || trNat.poolsHelp),
                        picker: {
                            sources: [presets.endpoint({
                                id: 'ip_pools', label: trNat.ipPools, icon: 'fa-tint', url: '/api/policy/ip_pool/search_pool',
                                /* "+ Create": the IP pool editor (NAT64: IPv4 pool with NAT64, NAT46: IPv6 pool with NAT46) */
                                create: {title: trNat.ipPools, editor: () => {
                                    const af = afMode();
                                    const fam = af === 'nat64' ? 'inet' : (af === 'nat46' || (form && form.get('ipprotocol') === 'inet6') ? 'inet6' : 'inet');
                                    return '/ui/policy/ip_pool?family=' + fam + (af ? '&' + af + '=1' : '') + '#new';
                                }},
                                transform: (resp) => (resp && Array.isArray(resp.rows) ? resp.rows.map((row) => ({
                                    value: row.uuid, label: row.name, type: 'pool', family: row.family || null,
                                    nat64: String(row.nat64) === '1', nat46: String(row.nat46) === '1',
                                    description: [row.type === 'nptv6' ? row.internal_prefix + ' -> ' + row.external_prefix
                                        : (row.startip === row.endip ? row.startip : row.startip + ' - ' + row.endip), row['%type'] || row.type].join(' · ')
                                })) : null)
                            })],
                            /* NAT64: IPv4 pools with NAT64, NAT46: IPv6 pools with NAT46, NAT: the policy's IP versions */
                            filter: (row) => {
                                const af = afMode();
                                if (af === 'nat64') {
                                    return row.family === 'inet' && row.nat64;
                                }
                                if (af === 'nat46') {
                                    return row.family === 'inet6' && row.nat46;
                                }
                                return familyFilter(row);
                            }
                        },
                        visibleWhen: (values) => policyNat && values.action === 'accept' && values.nat === '1' && values.nat_pool === 'pool'
                    },
                    {
                        id: 'port_translation', type: 'toggle', label: trNat.portTranslation, optional: true, help: trNat.portHelp,
                        /* NAT46 / NAT64: pf translates the ports as needed */
                        visibleWhen: (values) => policyNat && values.action === 'accept' && values.nat === '1' && afMode(values) === ''
                    }
                ]
            },
            {
                id: 'profiles',
                title: tr.profiles,
                fields: [].concat(security.TYPES.map((spec) => ({
                    id: spec.field, type: 'secprofile', label: spec.label, optional: true,
                    profileType: spec.type, linkLabel: tr.editProfile, createLabel: tr.createProfile,
                    state: () => security.state(spec.type),
                    /* NAT46 / NAT64 traffic is translated on the way in, no profile applies to it */
                    visibleWhen: (values) => values.action === 'accept' && !afMode(values) && security.visible(spec.type),
                    clearWhenHidden: true
                })), [
                    {
                        id: 'profiles_notes', type: 'static', local: true, label: '', noLabel: true,
                        render: () => security.renderNotes(),
                        visibleWhen: (values) => values.action === 'accept'
                    }
                ])
            },
            {
                id: 'logging',
                title: tr.loggingOptions,
                fields: [
                    {
                        /*
                         * BooleanField: off / all sessions. Security profile events are always recorded by the engines
                         * (security log, linked to the session), so there is no separate "security events" level.
                         */
                        id: 'log', type: 'toggle', label: tr.logging, help: tr.logHelp,
                        visibleWhen: (values) => values.action !== 'deny',
                        options: (fs, modelOptions) => (modelOptions.length ? modelOptions : [
                            {value: '0', label: tr.logOff},
                            {value: '1', label: tr.logAll}
                        ])
                    },
                    {
                        /* DENY: one switch like the reference, the same "log" field (1 / 0) */
                        id: 'log_violation', type: 'switch', label: trNat.logViolation, help: trNat.logViolationHelp, local: true,
                        default: (fs) => (String(fs.record.log) === '1' ? '1' : '0'),
                        onChange: (value, fs) => fs.set('log', value === '1' ? '1' : '0', true),
                        visibleWhen: {field: 'action', is: 'deny'}
                    },
                    {id: 'description', type: 'text', label: tr.comments, maxlength: 255},
                    {id: 'enabled', type: 'switch', label: tr.enable, onLabel: tr.enabled, offLabel: tr.disabled}
                ]
            }
        ];

        function statRow(label, value) {
            return [util.el('dt', {text: label}), util.el('dd', {text: value})];
        }

        /* the request a save sends, like the API preview of other firewall UIs */
        function openApiPreview(frm) {
            const el = util.el;
            const url = frm.isNew ? endpoint + 'add_policy' : endpoint + 'set_policy/' + frm.uuid;
            const text = JSON.stringify({policy: isdbPayload(frm.payload(), frm)}, null, 2);
            const copyBtn = el('button', {type: 'button', class: 'btn btn-default'}, [util.icon('fa-clipboard'), el('span', {text: tr.copy})]);
            copyBtn.addEventListener('click', function () {
                if (navigator.clipboard && navigator.clipboard.writeText) {
                    navigator.clipboard.writeText('POST ' + url + '\n' + text).then(function () {
                        copyBtn.querySelector('span').textContent = tr.copied;
                    }, function () {});
                }
            });
            const layer = OSPolicy.Slideout.open({
                title: tr.apiPreview,
                subtitle: tr.apiPreviewHelp,
                size: 'wide',
                body: [
                    el('div', {class: 'osp-api-line'}, [el('span', {class: 'osp-api-method', text: 'POST'}), el('span', {class: 'osp-mono', text: url})]),
                    el('pre', {class: 'osp-api-body', tabIndex: 0, text: text})
                ],
                footer: [
                    copyBtn,
                    el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: t.close}))
                ]
            });
        }

        /* right hand panel: statistics of existing policies, API preview and related pages */
        function renderAside(frm, node) {
            const el = util.el;
            const blocks = [];
            if (!frm.isNew) {
                const idRows = () => statRow(tr.policyId, frm.record.sequence || '');
                const statsList = el('dl', {class: 'osp-kv osp-kv--table'}, [...idRows(), ...statRow(tr.hits, '…')]);
                /* Log & Report forward traffic, filtered on this policy */
                const logsUrl = '/ui/policy_report/forward#' + new URLSearchParams({q: 'policyid:' + frm.uuid, t: '24h'}).toString();
                blocks.push(el('div', {class: 'osp-aside-block'}, [
                    el('h4', {class: 'osp-aside-title', text: tr.statistics}),
                    statsList,
                    el('div', {class: 'osp-help', text: tr.countersNote}),
                    el('a', {class: 'btn btn-default osp-aside-btn', href: logsUrl}, [util.icon('fa-search'), el('span', {text: tr.viewLogs})])
                ]));
                ajaxGet(endpoint + 'stats', {}, function(data, status) {
                    util.clear(statsList);
                    util.append(statsList, idRows());
                    if (status !== 'success' || !data || !data.stats) {
                        util.append(statsList, statRow(tr.hits, t.unavailable));
                        return;
                    }
                    const hit = data.stats[frm.uuid] || {};
                    const number = (value) => Number(value || 0).toLocaleString();
                    util.append(statsList, [
                        ...statRow(tr.hits, number(hit.packets)),
                        ...statRow(tr.bytes, byteFormat(hit.bytes || 0, 1)),
                        ...statRow(tr.states, number(hit.states)),
                        ...statRow(tr.evaluations, number(hit.evaluations))
                    ]);
                    /* the pf counters have no timestamp, shown once the stats action provides one */
                    const last = hit.last_hit || hit.last_used;
                    if (last) {
                        util.append(statsList, statRow(tr.lastHit, String(last)));
                    }
                });
            }
            const link = (href, iconCls, text) => el('a', {href: href}, [util.icon(iconCls), el('span', {text: text})]);
            blocks.push(el('div', {class: 'osp-aside-block'}, [
                el('h4', {class: 'osp-aside-title', text: tr.additionalInfo}),
                el('button', {type: 'button', class: 'btn btn-default osp-aside-btn', on: {click: () => openApiPreview(frm)}},
                    [util.icon('fa-eye'), el('span', {text: tr.apiPreview})])
            ]));
            blocks.push(el('div', {class: 'osp-aside-block osp-aside-links'}, [
                el('h4', {class: 'osp-aside-title', text: tr.related}),
                link('/ui/policy/address', 'fa-list-alt', tr.addresses),
                link('/ui/policy/service', 'fa-plug', tr.services),
                link('/ui/policy_isdb/database', 'fa-cloud', tr.isdbPage),
                policyNat ? link('/ui/policy/ip_pool', 'fa-tint', trNat.ipPools) : link('/ui/policy/central_snat', 'fa-exchange', tr.natLink),
                policyNat ? link('/ui/policy/vip', 'fa-random', trNat.vips) : null,
                el('a', {href: 'https://docs.boundgate.org/guides/firewall-policy/', target: '_blank', rel: 'noopener noreferrer'},
                    [util.icon('fa-book'), el('span', {text: tr.documentation}), util.icon('fa-external-link osp-ext')])
            ]));
            util.append(node, blocks);
            return true;
        }

        /*
         * "Create policy for this traffic" (Log & Report): /ui/policy/policy_edit?srcintf=&dstintf=&ipprotocol=
         * &source=&destination=&protocol=&destination_port= prefills a new policy. The action stays unset, the
         * user decides ACCEPT or DENY; the service is an existing service object matching protocol and port.
         */
        const prefill = (function() {
            if (policyUuid || cloneUuid) {
                return null;
            }
            const q = new URLSearchParams(window.location.search);
            const list = (key, re) => String(q.get(key) || '').split(',').map((v) => v.trim()).filter((v) => v !== '' && re.test(v));
            const result = {
                srcintf: list('srcintf', /^[A-Za-z0-9_]{1,32}$/),
                dstintf: list('dstintf', /^[A-Za-z0-9_]{1,32}$/),
                ipprotocol: ['inet', 'inet6', 'inet46'].indexOf(q.get('ipprotocol')) !== -1 ? q.get('ipprotocol') : '',
                source: list('source', /^[A-Za-z0-9_.:\/-]{1,128}$/),
                destination: list('destination', /^[A-Za-z0-9_.:\/-]{1,128}$/),
                protocol: /^[a-z0-9-]{1,16}$/i.test(q.get('protocol') || '') ? q.get('protocol').toLowerCase() : '',
                port: /^[0-9]{1,5}$/.test(q.get('destination_port') || '') && Number(q.get('destination_port')) <= 65535 ? q.get('destination_port') : ''
            };
            const used = result.srcintf.length || result.dstintf.length || result.source.length || result.destination.length || result.protocol;
            return used ? result : null;
        })();

        function applyPrefill(frm) {
            ['srcintf', 'dstintf', 'source', 'destination'].forEach(function(id) {
                if (prefill[id].length) {
                    frm.set(id, prefill[id], true);
                }
            });
            if (prefill.ipprotocol) {
                frm.set('ipprotocol', prefill.ipprotocol, true);
            }
            frm.set('action', '', true);
            const notes = [tr.prefilled];
            const banner = util.el('div', {class: 'osp-note osp-prefill-note', role: 'status'}, [util.icon('fa-info-circle'), util.el('span', {text: notes.join(' ')})]);
            const host = document.getElementById('policy_edit');
            host.parentNode.insertBefore(banner, host);
            const paint = () => { banner.querySelector('span').textContent = notes.join(' '); };
            if (!prefill.protocol) {
                frm.fieldset.updateVisibility();
                return;
            }
            /* an existing service object for exactly this protocol and destination port (no source ports) */
            const want = prefill.protocol.toUpperCase();
            const what = want + (prefill.port ? '/' + prefill.port : '');
            ajaxCall('/api/policy/service/search_service', {current: 1, rowCount: -1}, function(data, status) {
                const rows = status === 'success' && data && Array.isArray(data.rows) ? data.rows : [];
                const portOk = (row) => (prefill.port ? String(row.dst_ports || '') === prefill.port : String(row.dst_ports || '') === '') &&
                    String(row.src_ports || '') === '';
                const match = rows.find((row) => String(row.protocol).toUpperCase() === want && portOk(row)) ||
                    (['TCP', 'UDP'].indexOf(want) !== -1 ? rows.find((row) => String(row.protocol).toUpperCase() === 'TCP/UDP' && portOk(row)) : null);
                if (match) {
                    frm.set('services', [match.uuid], true);
                    notes.push(OSPolicy.fmt(OSPolicy.fmt(tr.prefillService, match.name), what));
                } else {
                    notes.push(OSPolicy.fmt(tr.prefillNoService, what));
                }
                paint();
            });
            frm.fieldset.updateVisibility();
        }

        form = new OSPolicy.Form('#policy_edit', {
            modelKey: 'policy',
            getUrl: endpoint + 'get_policy/',
            /* inserted before another policy: the move applies both changes at once */
            addUrl: endpoint + 'add_policy' + (insertBefore ? '?autoapply=0' : ''),
            setUrl: endpoint + 'set_policy/',
            uuid: policyUuid,
            clone: cloneUuid,
            formXml: formXml,
            sections: sections,
            passthrough: ['sequence'],
            returnUrl: listUrl,
            beforeSave: isdbPayload,
            title: (frm) => (frm.clone ? tr.titleClone : (frm.isNew ? tr.titleNew : tr.titleEdit)),
            subtitle: (frm) => (!frm.isNew && frm.record ? frm.record.name : (insertBefore ? tr.insertHint : '')),
            onSaved: function(data, frm) {
                /* applied by the API on save, the list page shows the result */
                if (!insertBefore || !data || !data.uuid) {
                    OSPolicy.AutoApply.flash('ospolicy.flash.policy', data);
                    frm.leave();
                    return;
                }
                ajaxCall(endpoint + 'move_policy_before/' + encodeURIComponent(data.uuid) + '/' + insertBefore, {}, function(moved) {
                    OSPolicy.AutoApply.flash('ospolicy.flash.policy', moved && moved.applied !== undefined ? moved : data);
                    frm.leave();
                });
            },
            aside: renderAside,
            onLoaded: function() {
                if (prefill) {
                    applyPrefill(form);
                }
                /* policy-based NAT: a new policy translates by default (reference behaviour) */
                if (policyNat && form.isNew && !cloneUuid && form.fieldset.isActive(form.fieldset.field('nat'))) {
                    form.set('nat', '1', true);
                    form.fieldset.updateVisibility();
                }
                security.load(false).then(() => {
                    security.refresh();
                    security.validate();
                });
                /* profiles created in the other tab (edit / create links) show up when coming back */
                window.addEventListener('focus', () => {
                    if (security.ready) {
                        security.load(true).then(() => security.refresh());
                    }
                });
            },
            onChange: function(id) {
                if (id === 'action') {
                    /* the DENY log switch and the ACCEPT log choice share the "log" field */
                    form.set('log_violation', String(form.get('log')) === '1' ? '1' : '0', true);
                }
                if (id === 'inspection_mode') {
                    /* the SSL/SSH field means another profile kind per mode (certificate / proxy profile) */
                    form.set('ssl_profile', '', true);
                    security.refresh();
                }
                if (id === 'ssl_profile') {
                    /* the IPS hint depends on the SSL/SSH inspection variant */
                    const widget = form.fieldset.widgets.ips_profile;
                    if (widget && widget.refresh) {
                        widget.refresh();
                        form.fieldset.values.ips_profile = widget.get();
                    }
                }
                if (id === 'action' || id === 'inspection_mode' || security.TYPES.some((spec) => spec.field === id)) {
                    security.validate();
                }
                if (id === 'destination' || id === 'ipprotocol') {
                    isdbService.key = null;
                    isdbService.update();
                }
                if (id === 'nat_type' || id === 'nat_af_central' || id === 'nat' || id === 'action') {
                    /* note text, pool and destination compatibility follow the NAT46 / NAT64 choice */
                    const note = form.fieldset.rows.nat_af_note;
                    if (note && form.fieldset.widgets.nat_af_note && form.fieldset.widgets.nat_af_note.refresh) {
                        form.fieldset.widgets.nat_af_note.refresh();
                    }
                    ['destination', 'ippools'].forEach(function(field) {
                        const widget = form.fieldset.widgets[field];
                        if (widget && widget.refresh) {
                            widget.refresh();
                        }
                    });
                }
                if (id === 'ipprotocol') {
                    /* re-evaluate the compatibility marks of the selected entries */
                    ['source', 'destination', 'services'].forEach(function(field) {
                        const widget = form.fieldset.widgets[field];
                        if (widget && widget.refresh) {
                            widget.refresh();
                        }
                    });
                }
            }
        });
        /* messages of the internet service fields belong to the source / destination rows */
        const showErrors = form.fieldset.showErrors.bind(form.fieldset);
        form.fieldset.showErrors = function(validations, prefix) {
            const mapped = {};
            Object.keys(validations || {}).forEach(function(key) {
                const target = key.replace(/(^|\.)internet_service_dst$/, '$1destination').replace(/(^|\.)internet_service_src$/, '$1source');
                mapped[target] = [].concat(mapped[target] || [], validations[key]);
            });
            return showErrors(mapped, prefix);
        };
        form.load();
    });
</script>

<div class="content-box">
    <div id="policy_edit"></div>
</div>
