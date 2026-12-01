/*
 * Copyright (C) 2026 Boundgate contributors
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice,
 *    this list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
 * INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 * AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 * OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/**
 * Asset Identity Center: the details drawer of one device (like the reference firewall's "Asset Details").
 *   identity       names, MAC, vendor, OS + confidence, device type, interface, first / last seen, status
 *   actions        reserve, address object, Security Diagnostics, logs, current sessions, delete
 *   tabs           Traffic (last 24 h of Log & Report: bytes, sessions, top applications / destinations, links),
 *                  Addresses (current + previous), Detection (evidence, fingerprints), Policies & objects,
 *                  Security (events per engine, latest events), DNS (top queried / blocked)
 * Data: GET /api/policy_assets/assets/detail?mac=..  (+ the policy matcher for "which policy applies")
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const PN = OSP.PolicyNet = OSP.PolicyNet || {};
    const api = () => OSP.List.api;
    const fmtBytes = (b) => OSP.List.fmtBytes(b || 0);
    const fmtNum = (n) => OSP.List.fmtNumber ? OSP.List.fmtNumber(n || 0) : String(n || 0);
    const fmtN = (template, ...args) => {
        let i = 0;
        return String(template).replace(/%s/g, () => String(args[i++] ?? ''));
    };
    const fmtTime = (iso) => (iso ? new Date(iso).toLocaleString() : '');
    const fmtEpoch = (s) => (s ? new Date(s * 1000).toLocaleString() : '');
    const ENGINE_COLORS = {ips: '#C0392B', av: '#8E44AD', webfilter: '#2E86C1', dnsfilter: '#16A085', dnsbl: '#138D75',
        app: '#D68910', ssl: '#7F8C8D', filefilter: '#AF601A'};
    let current = null;
    let chart = null;

    function reportUrl(page, query, range) {
        return '/ui/policy_report/' + page + '#' + new URLSearchParams({q: query, t: range || '24h'}).toString();
    }

    function link(text, href, iconCls, title) {
        return el('a', {href: href, title: title || null}, [iconCls ? icon(iconCls) : null, el('span', {text: (iconCls ? ' ' : '') + text})]);
    }

    function kv(rows) {
        return el('table', {class: 'pa-kv'}, el('tbody', {}, rows.filter((r) => r && r[1] !== null && r[1] !== undefined && r[1] !== '')
            .map((r) => el('tr', {}, [el('th', {text: r[0]}), el('td', {}, r[1])]))));
    }

    function section(title, body, extra) {
        return el('section', {class: 'pa-section'}, [el('div', {class: 'pa-section-head'}, [el('h4', {text: title}), extra || null]), body]);
    }

    /** horizontal bar list (the reference firewall's traffic view style top N) */
    function bars(rows, opts) {
        if (!rows || !rows.length) {
            return el('div', {class: 'pa-empty', text: opts.empty});
        }
        const max = Math.max.apply(null, rows.map(opts.value)) || 1;
        return el('ol', {class: 'pa-bars'}, rows.map((r) => el('li', {}, [
            el('div', {class: 'pa-bar-label'}, [opts.label(r)]),
            el('div', {class: 'pa-bar-track'}, el('span', {class: 'pa-bar-fill', style: {width: Math.max(2, 100 * opts.value(r) / max) + '%',
                background: opts.color ? opts.color(r) : null}})),
            el('div', {class: 'pa-bar-value', text: opts.text(r)})
        ])));
    }

    function tile(label, value, sub) {
        return el('div', {class: 'pa-tile'}, [el('div', {class: 'pa-tile-value', text: value}), el('div', {class: 'pa-tile-label', text: label}),
            sub ? el('div', {class: 'pa-tile-sub', text: sub}) : null]);
    }

    function close() {
        if (chart) {
            chart.destroy();
            chart = null;
        }
        if (current) {
            /* closing the drawer drops the #mac= of the page address (replaceState: no hashchange event) */
            if (/(^|&)mac=/.test(window.location.hash.replace(/^#/, ''))) {
                history.replaceState(null, '', window.location.pathname + window.location.search);
            }
            current.backdrop.remove();
            document.removeEventListener('keydown', current.onKey);
            document.body.classList.remove('pa-open');
            if (current.focus && current.focus.focus) {
                current.focus.focus();
            }
            current = null;
        }
    }

    /* ---------------------------------------------------------------------------------------- */

    function identity(d, det, t) {
        const dev = d.device;
        const names = [dev.hostname, dev.device].concat(dev.names || []).filter(Boolean)
            .filter((n, i, a) => a.findIndex((x) => x.toLowerCase() === n.toLowerCase()) === i);
        const osNode = dev.os ? el('span', {}, [PN.assetActions.osGlyph(dev), el('strong', {text: ' ' + PN.assetActions.osText(dev)}),
            el('span', {class: 'pn-muted', text: ' · ' + OSP.fmt(t.confidenceShort, dev.confidence + '%')})]) : el('span', {class: 'pn-muted', text: t.unknownOs});
        const status = dev.online ? el('span', {class: 'pn-status pn-status--online'}, [el('span', {class: 'pn-status-dot'}), el('span', {text: ' ' + t.online})])
            : el('span', {class: 'pn-status pn-status--offline'}, [el('span', {class: 'pn-status-dot'}), el('span', {text: ' ' + t.offline})]);
        return kv([
            [t.hostNames, names.length ? names.join(', ') : '—'],
            [t.mac, el('code', {text: dev.mac})],
            [t.vendor, dev.vendor || '—'],
            [t.os, osNode],
            [t.deviceType, dev.type_label ? el('span', {}, [window.OSPolicyOS.typeIcon(dev.device_type, dev.type_label), ' ' + dev.type_label]) : '—'],
            [t.interface, el('span', {'data-ospl-card': 'intf', 'data-value': dev.interface, tabindex: '0', text: dev.if_descr})],
            [t.ip, el('span', {}, (dev.current || []).slice(0, 4).map((a, i) => el('span', {}, [i ? ', ' : '',
                el('code', {'data-ospl-card': 'ip', 'data-value': a, tabindex: '0', text: a})])))],
            [t.status, status],
            [t.firstSeen, fmtTime(dev.first_seen)],
            [t.lastSeen, dev.last_seen ? fmtTime(dev.last_seen) + ' (' + PN.assetActions.ago(dev.last_seen, t) + ')' : '—']
        ]);
    }

    function dhcpInfo(d, t) {
        const dev = d.device;
        const fp = (d.observations || []).find((o) => o.source === 'dhcp');
        const fp6 = (d.observations || []).find((o) => o.source === 'dhcp6');
        const rows = [
            [t.reservation, dev.reserved ? el('a', {href: '/ui/policy_net/interfaces/edit/' + encodeURIComponent(dev.interface) + '#dhcp'},
                [icon('fa-thumb-tack'), ' ' + dev.reserved + (dev.device ? ' (' + dev.device + ')' : '')]) : t.none],
            [t.lease, dev.lease ? dev.lease.address + (dev.lease.expire ? ' · ' + OSP.fmt(t.expires, fmtEpoch(dev.lease.expire)) : '') : t.none],
            [t.lease6, (dev.leases6 || []).length ? dev.leases6.map((l) => l.address).join(', ') : null],
            [t.duid, (dev.leases6 || []).length ? el('code', {text: dev.leases6[0].duid}) : null]
        ];
        if (fp) {
            const v = fp.value || {};
            rows.push([t.fpOptions, el('code', {text: (v.prl || []).join(',')})]);
            rows.push([t.fpVendor, v.vendor ? el('code', {text: v.vendor}) : t.none]);
            rows.push([t.fpHostname, [v.hostname, v.fqdn].filter(Boolean).filter((x, i, a) => a.indexOf(x) === i).join(', ') || t.none]);
            rows.push([t.fpSeen, fmtTime(fp.last)]);
        }
        if (fp6) {
            const v = fp6.value || {};
            rows.push([t.fp6, el('code', {text: [v.oro ? 'ORO ' + v.oro.join(',') : '', v.pen !== undefined ? 'enterprise ' + v.pen : '',
                (v.vendor || []).join(' ')].filter(Boolean).join(' · ')})]);
        }
        if (!fp && !fp6) {
            rows.push([t.fpOptions, el('span', {class: 'pn-muted', text: t.noFingerprint})]);
        }
        return kv(rows);
    }

    /** what the device announces about itself: LLDP / CDP neighbour, discovery announcement, SNMP system group */
    function neighbourCard(d, t) {
        const obs = d.observations || [];
        const pick = (source) => obs.find((o) => o.source === source);
        const lldp = pick('lldp') || pick('cdp');
        const disc = pick('discovery');
        const snmp = pick('snmp');
        if (!lldp && !disc && !snmp) {
            return null;
        }
        const ourPort = (dev) => {
            const intf = (d.interfaces || {})[dev];
            return dev ? el('span', {'data-ospl-card': 'intf', 'data-value': intf ? intf.interface : dev, tabindex: '0',
                text: intf ? intf.descr + ' (' + dev + ')' : dev}) : null;
        };
        const caps = (mask) => t.capNames.filter((_, i) => mask & (1 << i)).join(', ');
        const rows = [];
        let title = t.neighbour;
        if (lldp) {
            const v = lldp.value || {};
            title = lldp.source === 'cdp' ? t.neighbourCdp : t.neighbourLldp;
            rows.push(
                [t.sysName, v.sysname || v.device_id],
                [t.sysDescr, v.sysdesc || [v.platform, v.software].filter(Boolean).join(' · ')],
                [t.chassis, v.chassis ? el('span', {}, [el('code', {text: v.chassis}), el('span', {class: 'pn-muted', text: ' (' + v.chassis_kind + ')'})]) : null],
                [t.port, v.port ? el('span', {}, [el('code', {text: v.port}), v.port_descr ? el('span', {class: 'pn-muted', text: ' · ' + v.port_descr}) : null]) : null],
                [t.vlan, v.vlan],
                [t.capabilities, v.caps !== undefined ? fmtN(t.capsLine, caps(v.enabled || 0) || t.none, caps(v.caps || 0) || t.none) : null],
                [t.mgmtAddress, (v.mgmt || []).length ? el('span', {}, v.mgmt.map((a, i) => el('span', {}, [i ? ', ' : '',
                    el('code', {'data-ospl-card': 'ip', 'data-value': a, tabindex: '0', text: a})]))) : null],
                [t.medClass, v.med_class ? (t.medClasses[v.med_class] || v.med_class) : null],
                [t.inventory, [v.manufacturer, v.model, v.hw_rev ? 'HW ' + v.hw_rev : '', v.fw_rev ? 'FW ' + v.fw_rev : '',
                    v.sw_rev ? 'SW ' + v.sw_rev : ''].filter(Boolean).join(' · ')],
                [t.ourPort, ourPort(v.intf)],
                [t.lastSeen, fmtTime(lldp.last)]
            );
        }
        if (disc) {
            const v = disc.value || {};
            rows.push([fmtN(t.discoveryOn, v.port), [v.identity || v.hostname, v.model || v.board, v.platform, v.firmware || v.version]
                .filter(Boolean).join(' · ')]);
            if (!lldp) {
                rows.push([t.ourPort, ourPort(v.intf)]);
            }
        }
        if (snmp) {
            const v = snmp.value || {};
            rows.push([t.snmpSystem, [v.sysname, v.sysdescr].filter(Boolean).join(' · ')], [t.snmpObject, v.sysobjectid ? el('code', {text: v.sysobjectid}) : null],
                [t.snmpSeen, fmtTime(snmp.last)]);
        }
        return el('div', {class: 'pa-card pa-card--wide'}, [el('h4', {text: title}), kv(rows)]);
    }

    /* ---------------------------------------------------------------------------------------- */
    /* tabs                                                                                       */
    /* ---------------------------------------------------------------------------------------- */

    function trafficTab(d, t) {
        const tr = d.traffic || {};
        if (tr.status === 'nodb') {
            return el('div', {class: 'pa-empty', text: t.noLogDb});
        }
        const tot = tr.totals || {};
        const mac = d.device.mac;
        const node = el('div', {}, [
            el('div', {class: 'pa-tiles'}, [
                tile(t.sent, fmtBytes(tot.up)), tile(t.received, fmtBytes(tot.down)), tile(t.sessions, fmtNum(tot.sessions)),
                tile(t.openSessions, fmtNum(tot.open)), tile(t.denied, fmtNum(tot.denied)), tile(t.destinations, fmtNum(tot.destinations))
            ])
        ]);
        const canvasHolder = el('div', {class: 'pa-chart'}, el('canvas', {'aria-label': t.trafficChart, role: 'img'}));
        node.appendChild(section(t.trafficChart, canvasHolder, link(t.viewLogs, reportUrl('forward', 'srcmac:' + mac), 'fa-list')));
        const grid = el('div', {class: 'pa-grid3'}, [
            section(t.topApps, bars(tr.applications, {empty: t.noData, value: (r) => r.bytes || r.sessions,
                label: (r) => el('a', {href: reportUrl('forward', 'srcmac:' + mac + ' ' + (r.is_app ? 'application:' : 'service:') + quote(r.name)),
                    text: r.name, title: r.category || ''}),
                text: (r) => fmtBytes(r.bytes) + ' · ' + fmtNum(r.sessions)})),
            section(t.topDestinations, bars(tr.destinations, {empty: t.noData, value: (r) => r.bytes || r.sessions,
                label: (r) => el('span', {}, [r.country ? el('span', {class: 'flag-icon flag-icon-' + String(r.country).toLowerCase(), title: r.country}) : null,
                    r.country ? ' ' : null,
                    el('span', {'data-ospl-card': r.name === r.dst_ip ? 'ip' : null, 'data-value': r.name === r.dst_ip ? r.dst_ip : null,
                        tabindex: r.name === r.dst_ip ? '0' : null, text: r.name})]),
                text: (r) => fmtBytes(r.bytes) + ' · ' + fmtNum(r.sessions)})),
            section(t.links, bars((tr.links || []).filter((r) => r.name), {empty: t.noData, value: (r) => r.bytes || r.sessions,
                label: (r) => el('span', {'data-ospl-card': 'intf', 'data-value': r.name, tabindex: '0', text: r.name}),
                text: (r) => fmtBytes(r.bytes) + ' · ' + fmtNum(r.sessions)}))
        ]);
        node.appendChild(grid);
        window.setTimeout(() => drawChart(canvasHolder.firstChild, tr, t), 0);
        return node;
    }

    function quote(value) {
        value = String(value);
        return value === '' || /[\s,"\\]/.test(value) ? '"' + value.replace(/(["\\])/g, '\\$1') + '"' : value;
    }

    function drawChart(canvas, tr, t) {
        if (!window.Chart || !canvas || !(tr.timeline || []).length) {
            return;
        }
        const style = getComputedStyle(document.querySelector('.pa-drawer') || document.body);
        const text = style.color;
        const labels = tr.timeline.map((b) => new Date(b.t * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}));
        chart = new window.Chart(canvas, {
            type: 'bar',
            data: {labels: labels, datasets: [
                {label: t.sent, data: tr.timeline.map((b) => b.up), backgroundColor: '#2E86C1', stack: 's'},
                {label: t.received, data: tr.timeline.map((b) => b.down), backgroundColor: '#48C9B0', stack: 's'}
            ]},
            options: {
                responsive: true, maintainAspectRatio: false, animation: false,
                plugins: {legend: {labels: {color: text, boxWidth: 12}},
                    tooltip: {callbacks: {label: (c) => c.dataset.label + ': ' + fmtBytes(c.raw)}}},
                scales: {x: {stacked: true, ticks: {color: text, maxTicksLimit: 12}, grid: {display: false}},
                    y: {stacked: true, ticks: {color: text, callback: (v) => fmtBytes(v)}, grid: {color: 'rgba(127,127,127,.18)'}}}
            }
        });
    }

    function addressesTab(d, t) {
        const info = d.device.address_info || [];
        const table = (rows) => el('table', {class: 'table table-condensed pa-table'}, [
            el('thead', {}, el('tr', {}, [t.ip, t.family, t.kind, t.state, t.firstSeen, t.lastSeen].map((h) => el('th', {text: h})))),
            el('tbody', {}, rows.map((a) => el('tr', {class: a.current ? '' : 'pn-addr--prev'}, [
                el('td', {}, el('code', {'data-ospl-card': 'ip', 'data-value': a.address, tabindex: '0', text: a.address})),
                el('td', {text: a.family === 'inet6' ? 'IPv6' : 'IPv4'}),
                el('td', {text: t.kinds[a.kind] || a.kind}),
                el('td', {text: a.current ? (t.states[a.state] || a.state) : t.previous}),
                el('td', {text: fmtTime(a.first_seen)}),
                el('td', {text: a.last_seen ? fmtTime(a.last_seen) + ' (' + PN.assetActions.ago(a.last_seen, t) + ')' : ''})
            ])))
        ]);
        const cur = info.filter((a) => a.current);
        const prev = info.filter((a) => !a.current);
        return el('div', {}, [
            section(t.currentAddresses, cur.length ? table(cur) : el('div', {class: 'pa-empty', text: t.noCurrent})),
            section(OSP.fmt(t.previousAddresses, prev.length), prev.length ? table(prev) : el('div', {class: 'pa-empty', text: t.none})),
            el('p', {class: 'pn-muted', text: t.historyNote})
        ]);
    }

    function detectionTab(d, t) {
        const det = d.detection || {};
        const evidence = det.evidence || [];
        const dev = d.device;
        const head = dev.os ? el('div', {class: 'pa-det-head'}, [
            el('span', {class: 'pa-det-icon'}, PN.assetActions.osGlyph(dev)),
            el('div', {}, [el('div', {class: 'pa-det-os', text: PN.assetActions.osText(dev)}),
                el('div', {class: 'pn-muted', text: [dev.type_label, OSP.fmt(t.confidenceShort, dev.confidence + '%')].filter(Boolean).join(' · ')})])
        ]) : el('div', {class: 'pa-empty', text: evidence.length ? t.lowConfidence : t.noEvidence});
        const table = el('table', {class: 'table table-condensed pa-table'}, [
            el('thead', {}, el('tr', {}, [t.source, t.observation, t.suggests, t.weight].map((h) => el('th', {text: h})))),
            el('tbody', {}, evidence.map((e) => el('tr', {class: e.weight > 0 ? '' : 'pn-muted'}, [
                el('td', {text: e.label}),
                el('td', {}, el('span', {class: 'pa-evidence', text: e.detail})),
                el('td', {text: [e.family ? (t.families[e.family] || e.family) : '', e.version, e.type ? (t.types[e.type] || e.type) : '', e.client]
                    .filter(Boolean).join(' · ') || '—'}),
                el('td', {}, e.weight > 0 ? el('span', {class: 'pn-conf'}, [el('span', {class: 'pn-conf-bar'},
                    el('span', {class: 'pn-conf-fill pn-conf--mid', style: {width: Math.round(e.weight * 100) + '%'}})),
                    el('span', {class: 'pn-conf-num', text: Math.round(e.weight * 100) + '%'})]) : el('span', {text: t.infoOnly}))
            ])))
        ]);
        const obs = (d.observations || []).map((o) => el('tr', {}, [
            el('td', {text: o.source}), el('td', {}, el('code', {class: 'pa-evidence', text: JSON.stringify(o.value)})),
            el('td', {text: fmtNum(o.count)}), el('td', {text: fmtTime(o.last)})]));
        const raw = el('details', {class: 'pa-raw'}, [el('summary', {text: OSP.fmt(t.rawObservations, obs.length)}),
            el('table', {class: 'table table-condensed pa-table'}, [
                el('thead', {}, el('tr', {}, [t.source, t.value, t.count, t.lastSeen].map((h) => el('th', {text: h})))), el('tbody', {}, obs)])]);
        return el('div', {}, [head, section(t.evidence, evidence.length ? table : el('div', {class: 'pa-empty', text: t.noEvidence})),
            obs.length ? raw : null, el('p', {class: 'pn-muted', text: t.detectionNote})]);
    }

    function policiesTab(d, t) {
        const tr = d.traffic || {};
        const refs = d.references || {};
        const dev = d.device;
        const policyLink = (uuid, name) => (/^[0-9a-f-]{36}$/i.test(uuid || '') ? el('a', {href: '/ui/policy/policy?' + new URLSearchParams({highlight: uuid}).toString(), text: name})
            : el('span', {text: name || t.implicit}));
        const observed = (tr.policies || []).length ? el('table', {class: 'table table-condensed pa-table'}, [
            el('thead', {}, el('tr', {}, [t.policy, t.action, t.sessions, t.bytes, ''].map((h) => el('th', {text: h})))),
            el('tbody', {}, tr.policies.map((p) => el('tr', {}, [
                el('td', {}, policyLink(p.policy_uuid, p.name)),
                el('td', {}, el('span', {class: 'pa-action pa-action--' + p.action, text: p.action === 'accept' ? t.accept : t.deny})),
                el('td', {text: fmtNum(p.sessions)}), el('td', {text: fmtBytes(p.bytes)}),
                el('td', {}, p.policy_uuid ? link(t.logs, reportUrl('forward', 'srcmac:' + dev.mac + ' policyid:' + p.policy_uuid), 'fa-list') : null)
            ])))
        ]) : el('div', {class: 'pa-empty', text: t.noData});
        const matchBox = el('div', {class: 'pa-match'}, el('span', {class: 'pn-muted', text: t.loading}));
        runMatch(dev, matchBox, t, (tr.policies || []).some((p) => p.action === 'accept' && p.policy_uuid));
        const objects = (refs.objects || []).length ? el('table', {class: 'table table-condensed pa-table'}, [
            el('thead', {}, el('tr', {}, [t.addressObject, t.matchedBy, t.usedBy].map((h) => el('th', {text: h})))),
            el('tbody', {}, refs.objects.map((o) => el('tr', {}, [
                el('td', {}, [el('a', {href: o.url, text: o.name}), o.reservation ? el('span', {class: 'pn-muted', text: ' · ' + t.ofReservation}) : null]),
                el('td', {}, el('code', {text: o.matched.join(', ')})),
                el('td', {}, o.used_by.length ? el('ul', {class: 'pa-list'}, o.used_by.map((u) => el('li', {}, [
                    el('span', {class: 'pn-muted', text: u.type + ': '}), u.url ? el('a', {href: u.url, text: u.name}) : el('span', {text: u.name}),
                    u.disabled ? el('span', {class: 'pn-muted', text: ' (' + t.disabled + ')'}) : null]))) : el('span', {class: 'pn-muted', text: t.unused}))
            ])))
        ]) : el('div', {class: 'pa-empty', text: t.noObjects});
        const deviceRefs = (refs.device || []).length ? el('ul', {class: 'pa-list'}, refs.device.map((u) => el('li', {}, [
            el('span', {class: 'pn-muted', text: u.type + ': '}), u.url ? el('a', {href: u.url, text: u.name}) : el('span', {text: u.name})]))) : null;
        return el('div', {}, [
            section(t.policyMatch, matchBox),
            section(t.observedPolicies, observed),
            section(t.objectsTitle, objects),
            deviceRefs ? section(t.reservationUsedBy, deviceRefs) : null
        ]);
    }

    /** which policy applies to the device's internet traffic (HTTPS), per address family */
    function runMatch(dev, box, t, observedAccept) {
        const sources = [];
        const v4 = (dev.current || []).find((a) => a.indexOf(':') === -1);
        const v6 = (dev.current || []).find((a) => a.indexOf(':') !== -1 && !/^f[cd]/i.test(a));
        if (v4) {
            sources.push({source: v4, destination: '1.1.1.1'});
        }
        if (v6) {
            sources.push({source: v6, destination: '2606:4700:4700::1111'});
        }
        if (!sources.length) {
            util.clear(box);
            box.appendChild(el('span', {class: 'pn-muted', text: t.noCurrent}));
            return;
        }
        Promise.all(sources.map((s) => api().post('/api/policy/policy/match_policy', {match: {srcintf: dev.interface, source: s.source,
            destination: s.destination, protocol: 'tcp', destination_port: '443', dstintf: ''}}))).then((results) => {
            util.clear(box);
            results.forEach((res, i) => {
                const r = res.data || {};
                const s = sources[i];
                let verdict;
                if (r.status !== 'ok') {
                    verdict = el('span', {class: 'pn-muted', text: Object.values(r.validations || {}).join(' ') || t.matchFailed});
                } else {
                    const hit = (r.trace || []).find((x) => x.uuid === r.match);
                    const name = r.match === 'implicit_deny' ? t.implicitDeny : (hit ? '#' + hit.sequence + ' ' + hit.name : r.match);
                    verdict = el('span', {}, [el('span', {class: 'pa-action pa-action--' + r.action, text: r.action === 'accept' ? t.accept : t.deny}), ' ',
                        r.match && r.match !== 'implicit_deny' ? el('a', {href: '/ui/policy/policy?' + new URLSearchParams({highlight: r.match}).toString(), text: name})
                            : el('strong', {text: name}),
                        el('span', {class: 'pn-muted', text: ' · ' + OSP.fmt(t.viaInterface, (r.packet || {}).dstintf || '?')})]);
                }
                box.appendChild(el('div', {class: 'pa-match-row'}, [el('span', {class: 'pa-match-q', text: fmtN(t.matchQuestion, s.source, s.destination)}), verdict]));
            });
            if (observedAccept && results.some((res) => (res.data || {}).action === 'deny')) {
                /* the simulation and the log disagree, e.g. destinations behind SD-WAN zones */
                box.appendChild(el('div', {class: 'pa-note'}, [icon('fa-info-circle'), ' ' + t.matchDiffers]));
            }
            box.appendChild(el('div', {}, link(t.openMatcher, '/ui/policy/policy#match', 'fa-search')));
        });
    }

    function securityTab(d, t) {
        const sec = (d.traffic || {}).security || {counts: [], latest: []};
        const addresses = (d.device.addresses || []).slice(0, 12);
        const srcQuery = 'src:' + addresses.map(quote).join(',');
        const byEngine = {};
        sec.counts.forEach((c) => {
            byEngine[c.category] = byEngine[c.category] || {category: c.category, count: 0, actions: {}};
            byEngine[c.category].count += c.count;
            byEngine[c.category].actions[c.action] = c.count;
        });
        const engines = Object.values(byEngine).sort((a, b) => b.count - a.count);
        const latest = sec.latest.length ? el('table', {class: 'table table-condensed pa-table'}, [
            el('thead', {}, el('tr', {}, [t.time, t.engine, t.action, t.event, t.destination].map((h) => el('th', {text: h})))),
            el('tbody', {}, sec.latest.map((e) => el('tr', {}, [
                el('td', {text: fmtEpoch(e.time)}),
                el('td', {text: t.engines[e.category] || e.category}),
                el('td', {}, el('span', {class: 'pa-action pa-action--' + (e.action === 'block' ? 'deny' : 'other'), text: e.action})),
                el('td', {}, el('a', {href: reportUrl('security', e.session_id ? 'session:' + e.session_id : srcQuery + ' category:' + e.category, e.session_id ? 'all' : '24h'),
                    text: e.signature || e.class || e.url || e.hostname || '—'})),
                el('td', {text: e.hostname || e.dst_ip || ''})
            ])))
        ]) : el('div', {class: 'pa-empty', text: t.noEvents});
        return el('div', {}, [
            section(t.eventsByEngine, bars(engines, {empty: t.noEvents, value: (r) => r.count, color: (r) => ENGINE_COLORS[r.category] || '#7F8C8D',
                label: (r) => el('a', {href: reportUrl('security', srcQuery + ' category:' + r.category), text: t.engines[r.category] || r.category}),
                text: (r) => fmtNum(r.count)}), link(t.viewEvents, reportUrl('security', srcQuery), 'fa-shield')),
            section(t.latestEvents, latest)
        ]);
    }

    function dnsTab(d, t) {
        const dns = (d.traffic || {}).dns || {top: [], blocked: []};
        const lookup = (name) => '/ui/policy_security/diagnostics#' + new URLSearchParams({target: String(name).replace(/\.$/, ''),
            source: (d.device.current || [])[0] || ''}).toString();
        return el('div', {class: 'pa-grid2'}, [
            section(OSP.fmt(t.topQueried, fmtNum(dns.total || 0)), bars(dns.top, {empty: t.noDns, value: (r) => r.count,
                label: (r) => el('a', {href: lookup(r.name), title: t.lookUp, text: r.name}), text: (r) => fmtNum(r.count)})),
            section(t.topBlocked, bars(dns.blocked, {empty: t.noBlocked, value: (r) => r.count, color: () => '#C0392B',
                label: (r) => el('a', {href: lookup(r.name), title: r.blocklist || t.lookUp, text: r.name}), text: (r) => fmtNum(r.count)}))
        ]);
    }

    /* ---------------------------------------------------------------------------------------- */

    function render(d, t, body, title, onChange) {
        const dev = d.device;
        util.clear(title);
        title.appendChild(PN.assetActions.osGlyph(dev));
        title.appendChild(document.createTextNode(' ' + OSP.fmt(t.detailTitle, dev.hostname || dev.device || (dev.names || [])[0] || dev.mac)));
        const v4 = (dev.current || []).find((a) => a.indexOf(':') === -1) || (dev.current || [])[0] || '';
        const actions = el('div', {class: 'pa-actions'}, [
            PN.mayWrite({area: 'network'}) ? el('button', {type: 'button', class: 'btn btn-default btn-sm', 'data-osp-write': '1',
                on: {click: () => PN.assetActions.reserve(dev, t)}, disabled: !!dev.reserved || !dev.ipv4.length}, [icon('fa-thumb-tack'), ' ' + t.reserve]) : null,
            PN.mayWrite({area: 'policy'}) ? el('button', {type: 'button', class: 'btn btn-default btn-sm', 'data-osp-write': '1',
                on: {click: () => PN.assetActions.addressObject(dev, t)}}, [icon('fa-list-alt'), ' ' + t.addressObject]) : null,
            el('a', {class: 'btn btn-default btn-sm', href: '/ui/policy_security/diagnostics#' + new URLSearchParams({source: v4}).toString()},
                [icon('fa-stethoscope'), ' ' + t.securityLookup]),
            el('a', {class: 'btn btn-default btn-sm', href: reportUrl('forward', 'srcmac:' + dev.mac)}, [icon('fa-list'), ' ' + t.viewLogs]),
            el('a', {class: 'btn btn-default btn-sm', href: '/ui/policy_diag#sessions&' + new URLSearchParams({src: v4}).toString()},
                [icon('fa-exchange'), ' ' + t.currentSessions]),
            /* a disabled button shows no tooltip: the reason sits on its wrapper */
            !PN.mayWrite({area: 'network'}) ? null : el('span', {class: 'pa-action-wrap', 'data-osp-write': '1', title: dev.reserved ? OSP.fmt(OSP.fmt(t.deleteReservedOne, dev.hostname || dev.device || dev.mac), dev.reserved) : t.deleteHelp},
                el('button', {type: 'button', class: 'btn btn-default btn-sm', disabled: !!dev.reserved,
                    on: {click: () => PN.assetActions.remove([dev], t, () => {
                        close();
                        if (typeof onChange === 'function') {
                            onChange();
                        }
                    })}}, [icon('fa-trash-o'), ' ' + t.deleteDevice]))
        ]);
        const summary = el('div', {class: 'pa-summary'}, [
            el('div', {class: 'pa-card'}, [el('h4', {text: t.identity}), identity(d, d.detection, t)]),
            el('div', {class: 'pa-card'}, [el('h4', {text: 'DHCP'}), dhcpInfo(d, t)]),
            neighbourCard(d, t)
        ]);
        const tabs = [
            ['traffic', t.tabTraffic, () => trafficTab(d, t)],
            ['addresses', OSP.fmt(t.tabAddresses, (dev.current || []).length), () => addressesTab(d, t)],
            ['detection', t.tabDetection, () => detectionTab(d, t)],
            ['policies', t.tabPolicies, () => policiesTab(d, t)],
            ['security', OSP.fmt(t.tabSecurity, fmtNum(((d.traffic || {}).security || {counts: []}).counts.reduce((s, c) => s + c.count, 0))), () => securityTab(d, t)],
            ['dns', t.tabDns, () => dnsTab(d, t)]
        ];
        const nav = el('ul', {class: 'nav nav-tabs pa-tabs', role: 'tablist'});
        const panel = el('div', {class: 'pa-panel', role: 'tabpanel'});
        const show = (id) => {
            if (chart) {
                chart.destroy();
                chart = null;
            }
            nav.querySelectorAll('li').forEach((li) => li.classList.toggle('active', li.dataset.tab === id));
            util.clear(panel);
            panel.appendChild(tabs.find((x) => x[0] === id)[2]());
            try {
                sessionStorage.setItem('pa.tab', id);
            } catch (e) { /* private mode */ }
        };
        tabs.forEach(([id, label]) => {
            const a = el('a', {href: '#', role: 'tab', text: label});
            a.addEventListener('click', (e) => {
                e.preventDefault();
                show(id);
            });
            nav.appendChild(el('li', {dataset: {tab: id}}, a));
        });
        util.clear(body);
        util.append(body, [summary, actions, nav, panel]);
        let first = 'traffic';
        try {
            first = sessionStorage.getItem('pa.tab') || 'traffic';
        } catch (e) { /* private mode */ }
        show(tabs.some((x) => x[0] === first) ? first : 'traffic');
    }

    PN.AssetDetail = {
        open: function (row, t, onChange) {
            close();
            const title = el('h3', {class: 'pa-title', id: 'pa_title'});
            const closeBtn = el('button', {type: 'button', class: 'close pa-close', 'aria-label': t.close, title: t.close}, el('span', {'aria-hidden': 'true', text: '×'}));
            const body = el('div', {class: 'pa-body'}, el('div', {class: 'pa-loading'}, [icon('fa-spinner fa-pulse'), ' ' + t.loading]));
            const footClose = el('button', {type: 'button', class: 'btn btn-default', text: t.close});
            const drawer = el('aside', {class: 'pa-drawer', role: 'dialog', 'aria-modal': 'true', 'aria-labelledby': 'pa_title', tabindex: '-1'}, [
                el('div', {class: 'pa-head'}, [title, closeBtn]), body, el('div', {class: 'pa-foot'}, footClose)]);
            const backdrop = el('div', {class: 'pa-backdrop'}, drawer);
            title.appendChild(PN.assetActions.osGlyph(row));
            title.appendChild(document.createTextNode(' ' + OSP.fmt(t.detailTitle, row.hostname || row.device || (row.names || [])[0] || row.mac)));
            backdrop.addEventListener('mousedown', (e) => {
                if (e.target === backdrop) {
                    close();
                }
            });
            closeBtn.addEventListener('click', close);
            footClose.addEventListener('click', close);
            const onKey = (e) => {
                if (e.key === 'Escape' && !document.querySelector('.ospl-popup, .ospl-card')) {
                    close();
                }
            };
            document.addEventListener('keydown', onKey);
            current = {backdrop: backdrop, onKey: onKey, focus: document.activeElement};
            document.body.appendChild(backdrop);
            document.body.classList.add('pa-open');
            drawer.focus();
            history.replaceState(null, '', '#' + new URLSearchParams({mac: row.mac}).toString());
            const load = () => api().get('/api/policy_assets/assets/detail', {mac: row.mac, hours: 24}, true).then((res) => {
                const d = res.data || {};
                if (!current || current.backdrop !== backdrop) {
                    return;
                }
                if (d.status !== 'ok') {
                    util.clear(body);
                    body.appendChild(el('div', {class: 'pa-empty', text: d.message || t.loadFailed}));
                    return;
                }
                render(d, t, body, title, onChange);
            });
            load();
        },
        close: close
    };
})(window);
