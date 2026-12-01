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
 # Network: DNS. Upstream DNS servers of the firewall (root servers, ISP / WAN, or specified servers over any
 # combination of DNS, DNS over TLS and DNS over HTTPS, with the protocol in use selected by health checks), the
 # cache, the local domain and the certificate of the DNS over TLS / HTTPS service. The DNS service per interface
 # and the DNS database are on Network: DNS Servers. Saving applies.
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_dns.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const api = '/api/policy_net/dns/';
        const O = OSPolicy.Objects;
        const util = OSPolicy.util;
        const el = util.el;

        OSPolicy.setI18n({
            save: "{{ lang._('Apply') }}",
            saving: "{{ lang._('Applying...') }}",
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter applies') }}"
        });
        const tr = {};
        Object.entries({
            title: "{{ lang._('DNS Settings') }}",
            servers: "{{ lang._('DNS servers') }}",
            resolver: "{{ lang._('Root servers') }}",
            isp: "{{ lang._('ISP / WAN') }}",
            specify: "{{ lang._('Specify') }}",
            serversHelp: "{{ lang._('Root servers: the firewall resolves names itself (recursive resolver). ISP / WAN: forward to the DNS servers learned on the WAN connection and the system DNS servers. Specify: forward to the servers below.') }}",
            preset: "{{ lang._('Well-known servers') }}",
            presetHelp: "{{ lang._('Fills in the IPv4 and IPv6 addresses and the server hostnames of a public resolver.') }}",
            presetCustom: "{{ lang._('Custom') }}",
            primary: "{{ lang._('Primary DNS server') }}",
            secondary: "{{ lang._('Secondary DNS server') }}",
            localDomain: "{{ lang._('Local domain name') }}",
            localDomainHelp: "{{ lang._('Domain of the devices and DHCP clients, e.g. home.arpa. Empty: the system domain.') }}",
            protocols: "{{ lang._('DNS Protocols') }}",
            protoDns: "{{ lang._('DNS (UDP/53)') }}",
            protoTls: "{{ lang._('TLS (TCP/853)') }}",
            protoHttps: "{{ lang._('HTTPS (TCP/443)') }}",
            protoDnsHelp: "{{ lang._('Plain DNS on port 53 (UDP, TCP for large answers).') }}",
            protoTlsHelp: "{{ lang._('DNS over TLS: queries are encrypted, the server certificate is checked against the server hostname.') }}",
            protoHttpsHelp: "{{ lang._('DNS over HTTPS: queries are encrypted and look like web traffic. Sent through a local DNS over HTTPS proxy (package dnscrypt-proxy2).') }}",
            protoHttpsMissing: "{{ lang._('Not available: install the dnscrypt-proxy2 package (System > Firmware > Packages).') }}",
            protoNone: "{{ lang._('Select at least one protocol.') }}",
            protoMulti: "{{ lang._('With several protocols the firewall checks every server over each of them and uses one at a time: see Server selection. Use protocols all servers support.') }}",
            hostnames: "{{ lang._('Server hostname') }}",
            hostnamesHelp: "{{ lang._('Name in the certificate of the server, used to verify it (TLS) and as the web address (HTTPS), e.g. dns.quad9.net. Empty: encrypted, but the certificate is not verified.') }}",
            hostPrimary4: "{{ lang._('Primary server hostname') }}",
            hostSecondary4: "{{ lang._('Secondary server hostname') }}",
            hostPrimary6: "{{ lang._('Primary IPv6 server hostname') }}",
            hostSecondary6: "{{ lang._('Secondary IPv6 server hostname') }}",
            selection: "{{ lang._('Server selection') }}",
            selectionHelp: "{{ lang._('Least RTT: the server and protocol with the lowest round trip time, all answering servers of that protocol are used. Failover: in the configured order, per server DNS, then TLS, then HTTPS; the next one only when it stops answering.') }}",
            leastRtt: "{{ lang._('Least RTT') }}",
            failover: "{{ lang._('Failover') }}",
            timeout: "{{ lang._('Timeout (seconds)') }}",
            timeoutHelp: "{{ lang._('How long a health check waits for an answer, also the query timeout of DNS over HTTPS.') }}",
            retry: "{{ lang._('Retry') }}",
            retryHelp: "{{ lang._('Attempts per health check before a server / protocol counts as failed. The checks run every minute and after each change.') }}",
            ipv6: "{{ lang._('IPv6 DNS Settings') }}",
            status: "{{ lang._('Upstream DNS Status') }}",
            statusServer: "{{ lang._('Server') }}",
            statusHost: "{{ lang._('Hostname') }}",
            inUseMark: "{{ lang._('In use') }}",
            unreachable: "{{ lang._('Unreachable') }}",
            notChecked: "{{ lang._('Not checked yet') }}",
            applyFirst: "{{ lang._('The servers are checked once the specified servers are applied.') }}",
            notEnabled: "{{ lang._('Protocol not enabled') }}",
            checkedAgo: "{{ lang._('Checked %s ago') }}",
            checkNow: "{{ lang._('Check now') }}",
            checking: "{{ lang._('Checking...') }}",
            activeVia: "{{ lang._('Forwarding over %s to') }}",
            liveMismatch: "{{ lang._('Unbound does not use this selection yet, it is applied at the next check.') }}",
            proxyDown: "{{ lang._('The DNS over HTTPS proxy is not running.') }}",
            events: "{{ lang._('Recent changes') }}",
            failures: "{{ lang._('failed checks: %s') }}",
            lastOk: "{{ lang._('last answer: %s') }}",
            never: "{{ lang._('never') }}",
            unbound: "{{ lang._('Unbound is not running.') }}",
            cache: "{{ lang._('DNS Cache') }}",
            cacheSize: "{{ lang._('Cache size (MB)') }}",
            cacheSizeHelp: "{{ lang._('Memory for cached answers (messages; records get twice this). Empty: 4 MB.') }}",
            cacheTtl: "{{ lang._('Maximum cache TTL (seconds)') }}",
            cacheTtlHelp: "{{ lang._('Answers are kept at most this long, even when their TTL is longer. Empty: 86400 (one day).') }}",
            cacheNegative: "{{ lang._('Cache negative responses') }}",
            cacheNegativeHelp: "{{ lang._('Keep \"name does not exist\" answers (NXDOMAIN, no data) in the cache. Off: such names are asked again every time.') }}",
            service: "{{ lang._('DNS over TLS / HTTPS Service') }}",
            serviceDesc: "{{ lang._('Used by the interfaces that offer DNS over TLS or HTTPS on Network > DNS Servers.') }}",
            cert: "{{ lang._('SSL certificate') }}",
            certHelp: "{{ lang._('Server certificate presented to DNS over TLS / HTTPS clients, from System > Trust > Certificates. Renewed certificates are picked up automatically.') }}",
            none: "{{ lang._('None') }}",
            dohPort: "{{ lang._('DNS over HTTPS port') }}",
            dohPortHelp: "{{ lang._('TCP port of DNS over HTTPS (path /dns-query). Port 443 is only possible on interfaces without HTTPS administrative access, the web GUI listens there.') }}",
            dohPortBlocked: "{{ lang._('The web GUI listens on port %s of %s: DNS over HTTPS is not available there with this port.') }}",
            dohPortFree: "{{ lang._('Port %s is free on every interface.') }}",
            local: "{{ lang._('Local Network') }}",
            register: "{{ lang._('Register devices and DHCP leases') }}",
            registerHelp: "{{ lang._('Devices and DHCP clients resolve by name in the local domain, including reverse lookups. They show as dynamic entries in the DNS database.') }}",
            dns64: "{{ lang._('DNS64') }}",
            dns64Help: "{{ lang._('Synthesize AAAA records for IPv4 only destinations, for IPv6 only clients behind NAT64.') }}",
            dns64prefix: "{{ lang._('DNS64 prefix') }}",
            on: "{{ lang._('On') }}",
            off: "{{ lang._('Off') }}",
            inUse: "{{ lang._('Upstream in use') }}",
            inUseResolver: "{{ lang._('Recursive resolution from the root servers') }}",
            inUseNone: "{{ lang._('No servers known') }}",
            dnsServersPage: "{{ lang._('DNS Servers and DNS Database') }}",
            dnsFilter: "{{ lang._('DNS Filter') }}",
            certificates: "{{ lang._('Certificates') }}",
            generalSettings: "{{ lang._('System DNS servers (General settings)') }}",
            documentation: "{{ lang._('Documentation') }}"
        }).forEach(([k, v]) => { tr[k] = util.decodeEntities(v); });

        /* public resolvers: IPv4 / IPv6 primary and secondary with the certificate name (TLS and HTTPS) */
        const PRESETS = {
            cloudflare: {label: 'Cloudflare', host: 'one.one.one.one', v4: ['1.1.1.1', '1.0.0.1'], v6: ['2606:4700:4700::1111', '2606:4700:4700::1001']},
            google: {label: 'Google', host: 'dns.google', v4: ['8.8.8.8', '8.8.4.4'], v6: ['2001:4860:4860::8888', '2001:4860:4860::8844']},
            quad9: {label: 'Quad9', host: 'dns.quad9.net', v4: ['9.9.9.9', '149.112.112.112'], v6: ['2620:fe::fe', '2620:fe::9']}
        };
        const PROTOS = [['dns', 'DNS'], ['dot', 'TLS'], ['doh', 'HTTPS']];
        const SLOTS = [['p4', 'hp4'], ['s4', 'hs4'], ['p6', 'hp6'], ['s6', 'hs6']];

        const isV6 = (a) => String(a).indexOf(':') !== -1;
        /* list fields come as option maps ({address: {value, selected}}) from get, as text after a save */
        const listValue = (raw) => (OSPolicy.model.isOptionMap(raw) ? OSPolicy.model.selected(raw) : OSPolicy.model.toList(raw || ''))
            .filter((v) => v !== '');
        const serverList = (fs) => listValue(fs.record.servers);
        const family = (fs, v6) => serverList(fs).filter((a) => isV6(a) === v6);
        const namesOf = (fs) => {
            const map = {};
            String(fs.record.server_names || '').split(',').filter(Boolean).forEach((pair) => {
                const i = pair.indexOf('=');
                if (i > 0) {
                    map[pair.substring(0, i).toLowerCase()] = pair.substring(i + 1);
                }
            });
            return map;
        };
        const protocolsOf = (fs) => {
            const list = listValue(fs.record.protocols);
            return list.length ? list : ['dns'];
        };
        const upstreamOf = (fs) => {
            const raw = fs.record.upstream;
            const sel = raw && OSPolicy.model.isOptionMap(raw) ? OSPolicy.model.selected(raw)[0] : String(raw || 'resolver');
            return sel || 'resolver';
        };
        const slotDefault = (v6, idx) => (fs) => family(fs, v6)[idx] || '';
        const hostDefault = (v6, idx) => (fs) => namesOf(fs)[String(family(fs, v6)[idx] || '').toLowerCase()] || '';
        const presetOf = (fs) => {
            const v4 = family(fs, false);
            const found = Object.keys(PRESETS).find((k) => PRESETS[k].v4[0] === v4[0] && PRESETS[k].v4[1] === v4[1]);
            return found || 'custom';
        };
        const tlsUsed = (v) => v.proto_dot === '1' || v.proto_doh === '1';
        const autoApply = OSPolicy.AutoApply.attach('#dns_page', {retryUrl: api + 'apply'});
        let info = {};
        let upstream = null;

        O.formUi();
        const specify = {field: 'mode', is: 'specify'};
        const hostRow = (slot, host, label, v6, idx) => ({
            id: host, type: 'text', local: true, label: label, hint: 'dns.example.net',
            visibleWhen: (v) => v.mode === 'specify' && tlsUsed(v) && String(v[slot] || '').trim() !== '',
            default: hostDefault(v6, idx)
        });
        const sections = [
            {
                id: 'servers', title: '', fields: [
                    {
                        id: 'mode', type: 'toggle', local: true, label: tr.servers, help: tr.serversHelp,
                        options: [{value: 'resolver', label: tr.resolver}, {value: 'isp', label: tr.isp}, {value: 'specify', label: tr.specify}],
                        default: (fs) => (['custom', 'dot'].indexOf(upstreamOf(fs)) !== -1 ? 'specify' : upstreamOf(fs))
                    },
                    {
                        id: 'preset', type: 'select', local: true, label: tr.preset, help: tr.presetHelp, visibleWhen: specify,
                        options: [{value: 'custom', label: tr.presetCustom}].concat(Object.keys(PRESETS).map((k) => ({value: k, label: PRESETS[k].label}))),
                        default: presetOf
                    },
                    {id: 'p4', type: 'text', local: true, label: tr.primary, hint: '9.9.9.9', visibleWhen: specify, default: slotDefault(false, 0)},
                    {id: 's4', type: 'text', local: true, label: tr.secondary, hint: '149.112.112.112', visibleWhen: specify, default: slotDefault(false, 1)},
                    {id: 'domain', type: 'text', label: tr.localDomain, help: tr.localDomainHelp, hint: 'home.arpa'}
                ]
            },
            {
                id: 'protocols', title: tr.protocols, fields: [
                    {id: 'proto_dns', type: 'switch', local: true, label: tr.protoDns, help: tr.protoDnsHelp, visibleWhen: specify, default: (fs) => (protocolsOf(fs).indexOf('dns') !== -1 ? '1' : '0')},
                    {id: 'proto_dot', type: 'switch', local: true, label: tr.protoTls, help: tr.protoTlsHelp, visibleWhen: specify, default: (fs) => (protocolsOf(fs).indexOf('dot') !== -1 ? '1' : '0')},
                    {
                        id: 'proto_doh', type: 'switch', local: true, label: tr.protoHttps, help: tr.protoHttpsHelp, visibleWhen: specify,
                        default: (fs) => (protocolsOf(fs).indexOf('doh') !== -1 ? '1' : '0')
                    },
                    {
                        id: 'proto_note', type: 'static', local: true, label: '', noLabel: true,
                        visibleWhen: (v) => v.mode === 'specify' && (v.proto_dns !== '1' && !tlsUsed(v) ||
                            [v.proto_dns, v.proto_dot, v.proto_doh].filter((x) => x === '1').length > 1 ||
                            info.upstream_doh_available === false),
                        render: (fs) => {
                            const v = fs.values;
                            const count = [v.proto_dns, v.proto_dot, v.proto_doh].filter((x) => x === '1').length;
                            if (count === 0) {
                                return el('div', {class: 'alert alert-warning ospd-inline-alert', text: tr.protoNone});
                            }
                            if (info.upstream_doh_available === false) {
                                return el('div', {class: v.proto_doh === '1' ? 'alert alert-warning ospd-inline-alert' : 'osp-help ospd-note',
                                    text: tr.protoHttps + ': ' + tr.protoHttpsMissing});
                            }
                            return el('div', {class: 'osp-help ospd-note', text: tr.protoMulti});
                        }
                    },
                    hostRow('p4', 'hp4', tr.hostPrimary4, false, 0),
                    hostRow('s4', 'hs4', tr.hostSecondary4, false, 1),
                    hostRow('p6', 'hp6', tr.hostPrimary6, true, 0),
                    hostRow('s6', 'hs6', tr.hostSecondary6, true, 1),
                    {
                        id: 'select_method', type: 'toggle', label: tr.selection, help: tr.selectionHelp, visibleWhen: specify, advanced: true,
                        options: [{value: 'least_rtt', label: tr.leastRtt}, {value: 'failover', label: tr.failover}]
                    },
                    {id: 'timeout', type: 'number', label: tr.timeout, help: tr.timeoutHelp, hint: '5', visibleWhen: specify, advanced: true},
                    {id: 'retry', type: 'number', label: tr.retry, help: tr.retryHelp, hint: '2', visibleWhen: specify, advanced: true},
                    {id: 'inuse', type: 'static', local: true, label: tr.inUse, visibleWhen: {field: 'mode', not: 'specify'}, render: () => inUse()}
                ]
            },
            {
                id: 'ipv6', title: tr.ipv6, fields: [
                    {id: 'p6', type: 'text', local: true, label: tr.primary, hint: '2620:fe::fe', visibleWhen: specify, default: slotDefault(true, 0)},
                    {id: 's6', type: 'text', local: true, label: tr.secondary, hint: '2620:fe::9', visibleWhen: specify, default: slotDefault(true, 1)}
                ]
            },
            {
                id: 'upstream', title: tr.status, fields: [
                    {id: 'ustatus', type: 'static', local: true, label: '', noLabel: true, visibleWhen: specify, render: () => statusNode()}
                ]
            },
            {
                id: 'cache', title: tr.cache, fields: [
                    {id: 'cache_size', type: 'number', label: tr.cacheSize, help: tr.cacheSizeHelp, hint: '4', advanced: true},
                    {id: 'cache_ttl', type: 'number', label: tr.cacheTtl, help: tr.cacheTtlHelp, hint: '86400', advanced: true},
                    {id: 'cache_negative', type: 'switch', label: tr.cacheNegative, help: tr.cacheNegativeHelp, onLabel: tr.on, offLabel: tr.off}
                ]
            },
            {
                id: 'service', title: tr.service, description: tr.serviceDesc, fields: [
                    {
                        id: 'tls_cert', type: 'select', label: tr.cert, help: tr.certHelp,
                        options: (fs, opts) => [{value: '', label: tr.none}].concat(opts.filter((o) => o.value !== ''))
                    },
                    {id: 'doh_port', type: 'number', label: tr.dohPort, help: tr.dohPortHelp, hint: '443'},
                    {id: 'doh_port_note', type: 'static', local: true, label: '', noLabel: true, render: () => dohPortNote()}
                ]
            },
            {
                id: 'local', title: tr.local, fields: [
                    {id: 'register', type: 'switch', label: tr.register, help: tr.registerHelp, onLabel: tr.on, offLabel: tr.off},
                    {id: 'dns64', type: 'switch', label: tr.dns64, help: tr.dns64Help, onLabel: tr.on, offLabel: tr.off, advanced: true},
                    {id: 'dns64prefix', type: 'text', ip: 'cidr', label: tr.dns64prefix, hint: '64:ff9b::/96', advanced: true, visibleWhen: {field: 'dns64', is: '1'}}
                ]
            }
        ];

        /* servers in use when not specified: root servers, or the ISP / system servers */
        function inUse() {
            const mode = form && form.fieldset ? form.get('mode') : 'resolver';
            if (mode === 'resolver') {
                return el('span', {class: 'ospd-muted', text: tr.inUseResolver});
            }
            const list = (info.wan_servers || []).concat(info.system_servers || []).filter((a, i, all) => all.indexOf(a) === i);
            return list.length ? O.lines(list) : el('span', {class: 'ospd-muted', text: tr.inUseNone});
        }

        /* ---------- upstream status ---------- */

        const ago = (ts) => {
            const s = Math.max(0, Math.round(Date.now() / 1000 - Number(ts)));
            return s < 90 ? s + ' s' : (s < 5400 ? Math.round(s / 60) + ' min' : Math.round(s / 3600) + ' h');
        };
        const result = (addr, proto) => (upstream && upstream.results ? upstream.results[addr + '|' + proto] : null);
        const isActive = (addr, proto) => !!(upstream && upstream.active && upstream.active.proto === proto &&
            (upstream.active.servers || []).indexOf(addr) !== -1);

        /* latency badge: green with the time, red "Unreachable", like the reference DNS page */
        function rttBadge(res, active) {
            if (!res) {
                return el('span', {class: 'ospd-rtt ospd-rtt--none', text: '-', title: tr.notChecked});
            }
            const title = [res.ok ? res.rtt + ' ms' : res.error, OSPolicy.fmt(tr.failures, String(res.total_fails || 0)),
                OSPolicy.fmt(tr.lastOk, res.last_ok ? ago(res.last_ok) : tr.never)].join(' · ');
            return el('span', {
                class: ['ospd-rtt', res.ok ? 'ospd-rtt--ok' : 'ospd-rtt--fail', active ? 'ospd-rtt--active' : ''],
                title: title
            }, [active ? util.icon('fa-check') : null, el('span', {text: res.ok ? Math.round(res.rtt) + ' ms' : tr.unreachable})]);
        }

        /* the badge next to an address input: the protocol in use, else the best one */
        function serverBadge(addr) {
            if (!upstream || !addr) {
                return null;
            }
            const enabled = upstream.protocols || [];
            const results = enabled.map((p) => [p, result(addr, p)]).filter((x) => x[1]);
            if (!results.length) {
                return null;
            }
            const active = results.find((x) => isActive(addr, x[0]));
            const ok = results.filter((x) => x[1].ok).sort((a, b) => a[1].rtt - b[1].rtt);
            const pick = active || ok[0] || results[0];
            const badge = rttBadge(pick[1], !!active);
            badge.title = results.map((x) => PROTOS.find((p) => p[0] === x[0])[1] + ': ' +
                (x[1].ok ? x[1].rtt + ' ms' : x[1].error)).join('\n');
            return badge;
        }

        function paintInputBadges() {
            if (!form || !form.fieldset) {
                return;
            }
            const servers = upstream && upstream.enabled ? (form.record ? serverList(form.fieldset) : []) : [];
            SLOTS.forEach(([slot]) => {
                const row = form.fieldset.rows[slot];
                if (!row) {
                    return;
                }
                const control = row.querySelector('.osp-control');
                control.classList.add('ospd-with-badge');
                const old = control.querySelector('.ospd-rtt');
                if (old) {
                    old.remove();
                }
                const addr = String(form.get(slot) || '').trim();
                /* only for saved addresses, an edited one has no check yet */
                const badge = servers.indexOf(addr) !== -1 ? serverBadge(addr) : null;
                if (badge) {
                    const input = control.querySelector('input');
                    input.insertAdjacentElement('afterend', badge);
                }
            });
        }

        function statusNode() {
            const box = el('div', {class: 'ospd-ustatus'});
            if (!upstream || !upstream.enabled) {
                box.appendChild(el('span', {class: 'ospd-muted', text: upstream ? tr.applyFirst : tr.notChecked}));
                return box;
            }
            const names = {};
            const servers = [];
            Object.values(upstream.results || {}).forEach((r) => {
                if (servers.indexOf(r.addr) === -1) {
                    servers.push(r.addr);
                }
            });
            const configured = form && form.fieldset ? serverList(form.fieldset) : [];
            configured.forEach((a) => {
                if (servers.indexOf(a) === -1) {
                    servers.push(a);
                }
            });
            const nameMap = form && form.fieldset ? namesOf(form.fieldset) : names;
            const enabled = upstream.protocols || [];
            const table = el('table', {class: 'table table-condensed ospd-utable'}, [
                el('thead', {}, el('tr', {}, [
                    el('th', {text: tr.statusServer}), el('th', {text: tr.statusHost})
                ].concat(PROTOS.map((p) => el('th', {text: p[1]}))))),
                el('tbody', {}, servers.map((addr) => el('tr', {}, [
                    el('td', {class: 'ospd-mono', text: addr}),
                    el('td', {text: nameMap[addr.toLowerCase()] || '-'})
                ].concat(PROTOS.map(([p]) => el('td', {},
                    enabled.indexOf(p) === -1 ? el('span', {class: 'ospd-muted', title: tr.notEnabled, text: '-'}) :
                        rttBadge(result(addr, p), isActive(addr, p))))))))
            ]);
            box.appendChild(table);

            const lines = [];
            if (upstream.active) {
                const proto = PROTOS.find((p) => p[0] === upstream.active.proto);
                lines.push(el('div', {class: 'ospd-uactive'}, [
                    util.icon('fa-exchange'),
                    el('span', {text: ' ' + OSPolicy.fmt(tr.activeVia, proto ? proto[1] : upstream.active.proto) + ' '}),
                    el('strong', {text: (upstream.active.servers || []).join(', ')}),
                    upstream.checked ? el('span', {class: 'ospd-muted', text: ' · ' + OSPolicy.fmt(tr.checkedAgo, ago(upstream.checked))}) : null
                ]));
            }
            if (upstream.live === null) {
                lines.push(el('div', {class: 'ospd-warn-line', text: tr.unbound}));
            } else if (upstream.active && upstream.live && upstream.live.servers) {
                const want = upstream.active.proto === 'doh' ? ['127.0.0.1'] : (upstream.active.servers || []);
                const live = upstream.live.servers.slice().sort().join(' ');
                if (live !== want.slice().sort().join(' ') || upstream.live.tls !== (upstream.active.proto === 'dot')) {
                    lines.push(el('div', {class: 'ospd-warn-line', text: tr.liveMismatch}));
                }
            }
            if (upstream.proxy && upstream.proxy.needed && !upstream.proxy.running) {
                lines.push(el('div', {class: 'ospd-warn-line', text: tr.proxyDown}));
            }
            if (upstream.error) {
                lines.push(el('div', {class: 'ospd-warn-line', text: upstream.error}));
            }
            const btn = el('button', {type: 'button', class: 'btn btn-default btn-xs ospd-ucheck', 'data-osp-write': '1'}, [util.icon('fa-refresh'), el('span', {text: ' ' + tr.checkNow})]);
            btn.addEventListener('click', () => {
                btn.disabled = true;
                btn.lastChild.textContent = ' ' + tr.checking;
                $.post(api + 'upstream_check').always((data) => {
                    if (data && data.upstream) {
                        setUpstream(data.upstream);
                    } else {
                        loadUpstream();
                    }
                });
            });
            lines.push(btn);
            box.appendChild(el('div', {class: 'ospd-ufoot'}, lines));

            const events = (upstream.events || []).slice(-6).reverse();
            if (events.length) {
                box.appendChild(el('details', {class: 'ospd-uevents'}, [
                    el('summary', {text: tr.events}),
                    el('ul', {}, events.map((e) => el('li', {}, [
                        el('span', {class: 'ospd-muted', text: new Date(e.time * 1000).toLocaleString() + ' '}),
                        el('span', {text: e.text})
                    ])))
                ]));
            }
            return box;
        }

        function setUpstream(data) {
            upstream = data && typeof data === 'object' ? data : null;
            if (form && form.fieldset && form.fieldset.widgets.ustatus) {
                form.fieldset.widgets.ustatus.refresh();
            }
            paintInputBadges();
        }

        function loadUpstream() {
            return $.get(api + 'upstream_status').done(setUpstream);
        }

        /* ---------- DNS over HTTPS service port ---------- */

        let dohState = null;
        function dohPortNote() {
            if (!dohState) {
                return el('span');
            }
            const blocked = Object.keys(dohState).filter((k) => !dohState[k].doh_available);
            const port = String(form && form.fieldset ? form.get('doh_port') || '443' : '443');
            if (!blocked.length) {
                return el('div', {class: 'osp-help ospd-note', text: OSPolicy.fmt(tr.dohPortFree, port)});
            }
            const names = blocked.map((k) => dohState[k].description || k.toUpperCase());
            return el('div', {class: 'ospd-warn-line'}, [util.icon('fa-info-circle'),
                el('span', {text: ' ' + tr.dohPortBlocked.replace('%s', port).replace('%s', names.join(', '))})]);
        }

        let dohTimer = null;
        function refreshDohPort() {
            clearTimeout(dohTimer);
            dohTimer = setTimeout(() => {
                const port = String(form.get('doh_port') || '').trim();
                $.get(api + 'doh_availability', /^\d+$/.test(port) ? {port: port} : {}).done((data) => {
                    dohState = data && data.interfaces ? data.interfaces : null;
                    if (form.fieldset.widgets.doh_port_note) {
                        form.fieldset.widgets.doh_port_note.refresh();
                    }
                });
            }, 250);
        }

        /* ---------- save ---------- */

        function beforeSave(record, f) {
            const mode = f.get('mode');
            const names = {};
            const slots = SLOTS.map(([slot, host]) => {
                const addr = String(f.get(slot) || '').trim();
                const name = String(f.get(host) || '').trim().toLowerCase();
                if (addr && name) {
                    names[addr] = name;
                }
                return addr;
            });
            /* primary + secondary per family, like the reference firewall (no additional servers) */
            const v4 = [slots[0], slots[1]];
            const v6 = [slots[2], slots[3]];
            const servers = v4.concat(v6).map((a) => String(a || '').trim()).filter(Boolean);
            record.upstream = mode === 'specify' ? 'custom' : mode;
            if (mode === 'specify') {
                record.servers = servers.join(',');
                record.protocols = PROTOS.map(([p]) => p).filter((p) => f.get('proto_' + p) === '1').join(',');
                record.server_names = servers.filter((a) => names[a]).map((a) => a + '=' + names[a]).join(',');
            } else {
                record.servers = listValue(f.record.servers).join(',');
                record.protocols = protocolsOf(f).join(',');
                record.server_names = String(f.record.server_names || '');
            }
            return record;
        }

        const form = new OSPolicy.Form('#dns_editor', {
            modelKey: 'settings',
            getUrl: api + 'get_settings/',
            addUrl: api + 'set_settings',
            setUrl: api + 'set_settings',
            sections: sections,
            title: () => tr.title,
            beforeSave: beforeSave,
            onSaved: (data, f) => {
                autoApply.handle({ok: true, data: data});
                const saved = beforeSave({}, f);
                f.record.servers = saved.servers;
                f.record.server_names = saved.server_names;
                f.record.protocols = saved.protocols;
                upstream = null;
                setUpstream(null);
                /* the apply probes the new servers in the background */
                setTimeout(loadUpstream, 4000);
                setTimeout(loadUpstream, 12000);
            },
            onCancel: () => window.location.reload(),
            onLoaded: () => {
                paintInputBadges();
                refreshDohPort();
            },
            onChange: (id, value, f) => {
                if (id === 'mode' && f.fieldset.widgets.inuse) {
                    f.fieldset.widgets.inuse.refresh();
                }
                if (id === 'preset' && PRESETS[value]) {
                    const p = PRESETS[value];
                    [[p.v4[0], 'p4', 'hp4'], [p.v4[1], 's4', 'hs4'], [p.v6[0], 'p6', 'hp6'], [p.v6[1], 's6', 'hs6']]
                        .forEach(([addr, slot, host]) => { f.set(slot, addr); f.set(host, p.host); });
                }
                if (['p4', 's4', 'p6', 's6'].indexOf(id) !== -1) {
                    if (f.fieldset.widgets.preset && f.get('preset') !== 'custom') {
                        const p = PRESETS[f.get('preset')];
                        if (!p || [p.v4[0], p.v4[1], p.v6[0], p.v6[1]].indexOf(String(value).trim()) === -1) {
                            f.set('preset', 'custom', true);
                        }
                    }
                    paintInputBadges();
                }
                if (['proto_dns', 'proto_dot', 'proto_doh'].indexOf(id) !== -1 && f.fieldset.widgets.proto_note) {
                    f.fieldset.widgets.proto_note.refresh();
                }
                if (id === 'doh_port') {
                    refreshDohPort();
                }
            },
            aside: (f, node) => O.infoAside(f, node, {
                apiUrl: () => api + 'set_settings',
                beforeSave: beforeSave,
                links: [
                    {href: '/ui/policy_net/dns_servers', icon: 'fa-server', text: tr.dnsServersPage},
                    {href: '/ui/policy_dns/profile', icon: 'fa-filter', text: tr.dnsFilter},
                    {href: '/ui/trust/cert', icon: 'fa-certificate', text: tr.certificates},
                    {href: '/system_general.php', icon: 'fa-cog', text: tr.generalSettings}
                ]
            })
        });
        $.get(api + 'info').done(function(data) {
            info = data || {};
            if (form.fieldset.widgets.inuse) {
                form.fieldset.widgets.inuse.refresh();
            }
            if (form.fieldset.widgets.proto_doh && info.upstream_doh_available === false && form.get('proto_doh') !== '1') {
                form.fieldset.widgets.proto_doh.setDisabled(true);
                form.fieldset.rows.proto_doh.title = tr.protoHttpsMissing;
            }
            if (form.fieldset.widgets.proto_note) {
                form.fieldset.widgets.proto_note.refresh();
                form.fieldset.updateVisibility();
            }
        });
        form.load().then(() => {
            loadUpstream();
            setInterval(() => {
                if (!document.hidden && form.get('mode') === 'specify') {
                    loadUpstream();
                }
            }, 30000);
        });
    });
</script>

<div class="content-box ospl-page ospd-page" id="dns_page">
    <div id="dns_editor" class="ospd-settings"></div>
</div>
