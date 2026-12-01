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
 * Hover cards (like the reference firewall's IP / interface tooltips), reusable on any page.
 *
 * Usage: include the partial OPNsense/PolicyReport/hovercard (stylesheets, labels, this script), then mark elements:
 *   <span data-ospl-card="ip" data-value="192.0.2.10" tabindex="0">192.0.2.10</span>
 *   <span data-ospl-card="intf" data-value="lan" tabindex="0">port1 (LAN)</span>
 *   <span data-ospl-card="user" data-value='{"u":"fwuser1","ip":"192.0.2.10","t":1764460800}' tabindex="0">fwuser1</span>
 *     (OSPolicyCard.userValue(user, ip, time); the identity history entry of that record, /api/policy_report/records/identity)
 * data-value of an interface may be its identifier (lan, opt1), device (vtnet0), port name or description.
 * Events are delegated on the document, rows rendered later need no extra call.
 * Mouse: hover opens after a short delay and the card stays while the pointer is over it. Touch / pen: a tap
 * opens it (the page's own click action is skipped). Keyboard: focus opens it, Tab moves into it, Esc closes.
 *
 * Data comes from /api/policy_report/ipinfo/* (local only, no per address requests leave the firewall), cached
 * for the page's lifetime; lookups of addresses hovered at about the same time are sent as one batch.
 *
 * Page actions: OSPolicyCard.actions.ip = (value, anchor) => [{label, icon, run: () => ...}, ...]
 * (OSPolicyCard.actions.user = (user, {u, ip, t}) => [...] likewise)
 * (Log & Report adds "filter by source / destination"); built-in actions follow them.
 */
const OSPolicyCard = (function () {
    'use strict';

    const API = '/api/policy_report/ipinfo/';
    const OPEN_DELAY = 250;
    const CLOSE_DELAY = 250;
    const DEFAULT_LABELS = {
        ip_address: 'IP address', location: 'Location', asn: 'AS', organisation: 'Organisation', domain: 'Domain',
        resolved: 'Resolved name', resolving: 'resolving…', no_name: 'none', rdns_timeout: 'no answer within 1 s',
        firewall: 'Firewall address', firewall_intf: 'Firewall interface %s', subnet: 'Network', route: 'Route',
        route_via: 'via %s', gateway: 'gateway %s', device: 'Device', hostname: 'Host name', mac: 'MAC address',
        vendor: 'Vendor', os: 'OS', device_type: 'Device type', os_confidence: 'Confidence %s (passive detection)', assignment: 'Assignment', reserved: 'Reserved (static)', lease: 'DHCP lease, expires %s',
        neighbour: 'Seen on the network (ARP / NDP)', last_seen: 'last seen %s', other_addresses: 'Other addresses',
        earlier: 'earlier', earlier_count: '%d earlier', services: 'Internet services', threats: 'Threat feeds', listed: 'Listed in %s',
        not_listed: 'Not in any threat feed (%d checked)', no_feeds: 'No threat feeds active',
        no_device: 'No known device for this address', range: 'Network range', address_objects: 'Address objects',
        scope_public: 'Public', scope_private: 'Private (RFC 1918)', scope_cgnat: 'Shared (CGNAT)',
        scope_ula: 'Unique local', scope_link_local: 'Link-local', scope_loopback: 'Loopback',
        scope_multicast: 'Multicast', scope_documentation: 'Documentation', scope_reserved: 'Reserved',
        scope_unspecified: 'Unspecified', scope_firewall: 'This firewall',
        no_geo: 'No location data for this address', no_geo_db: 'Location database not available yet',
        building: 'The location database is being built, try again in a minute.',
        attribution: 'IP data by IPinfo', copy: 'Copy', copied: 'Copied', add_object: 'Add to address object',
        add_object_hint: 'The address was copied, paste it into the new address object.',
        lookup: 'Look up', lookup_ipinfo: 'ipinfo.io', lookup_he: 'bgp.he.net', edit_device: 'Edit device',
        leases: 'Leases', show_report: 'Show sessions', close: 'Close', loading: 'Loading…',
        error: 'Information not available', forbidden: 'You do not have access to this information.',
        // interface card
        interface: 'Interface', kind: 'Type', status: 'Status', link_up: 'up', link_down: 'down',
        disabled: 'disabled', role: 'Role', ipv4: 'IPv4', ipv6: 'IPv6', more: '+%d more', dhcp: 'DHCP server',
        dhcp_off: 'off', admin: 'Administrative access', none: 'none', vlan_on: 'VLAN %s on %s',
        members: 'Members', edit_interface: 'Edit interface', unknown_intf: 'Unknown interface',
        mode_static: 'static', mode_dhcp: 'DHCP', mode_dhcp6: 'DHCPv6', mode_slaac: 'SLAAC', mode_track6: 'track',
        mode_pppoe: 'PPPoE', mode_none: 'none', policies: 'Policies',
        // user card
        user: 'User', groups: 'User groups', user_source: 'Source', user_method: 'Method', user_server: 'Server',
        signed_in: 'Signed in', last_sign_in: 'Last sign-in', signed_in_since: 'since %s', mapping_until: 'until %s', mapping_ended: 'ended %s',
        signed_in_now: 'Signed in now', signed_out: 'Not signed in now', multiple_users: 'multiple users',
        multiple_note: 'More than one user was signed in on this address (or it is a multi-user host): the record is not attributed to one of them.',
        no_mapping: 'No sign-in record of this user at that time (the history may have been removed).',
        user_monitor: 'Firewall User Monitor', end_expired: 'expired', end_deauth: 'deauthenticated',
        end_removed: 'signed out', end_changed: 'groups changed',
        src_web_auth: 'Web filter sign-in', src_web_override: 'Web filter override', src_ad_logon: 'Windows logon', src_sso_ad: 'Windows logon',
        src_vpn: 'VPN', src_captive: 'Captive portal', method_local: 'Local', method_ldap: 'LDAP', method_radius: 'RADIUS',
        method_eventlog: 'DC event log'
    };

    const L = Object.assign({}, DEFAULT_LABELS, window.OSPL_CARD_LABELS || {});
    const fmt = (text, ...args) => {
        let i = 0;
        return String(text).replace(/%[sd]/g, () => String(args[i++] ?? ''));
    };

    const types = {};
    const actions = {};
    let card = null;            // {el, anchor, type, value, pinned}
    let openTimer = null;
    let closeTimer = null;
    let lastPointer = 'mouse';
    let positionFrame = null;

    /* -- small DOM helper: h('div', {class: 'x'}, child, 'text', ...) */
    function h(tag, attrs, ...children) {
        const el = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([key, value]) => {
            if (value === null || value === undefined || value === false) {
                return;
            }
            if (key === 'class') {
                el.className = value;
            } else if (key.startsWith('on') && typeof value === 'function') {
                el.addEventListener(key.substring(2), value);
            } else {
                el.setAttribute(key, value === true ? '' : value);
            }
        });
        children.flat().forEach(child => {
            if (child !== null && child !== undefined && child !== false) {
                el.append(child instanceof Node ? child : document.createTextNode(String(child)));
            }
        });
        return el;
    }

    /* -- data */

    const cache = {ip: new Map(), rdns: new Map(), services: new Map()};
    let batch = null;

    /* GUI API answers are HTML escaped (ospolicy_form.js: OSPolicy.util.decodeResponse), unchanged without it */
    function decodeResponse(data) {
        const util = window.OSPolicy && window.OSPolicy.util;
        return util && util.decodeResponse ? util.decodeResponse(data) : data;
    }

    function getJson(url) {
        return fetch(url, {credentials: 'same-origin', headers: {'Accept': 'application/json'}}).then(response => {
            if (response.status === 401 || response.status === 403) {
                return {status: 'forbidden'};
            }
            return response.ok ? response.json().then((data) => decodeResponse(data))
                : {status: 'error'};
        }).catch(() => ({status: 'error'}));
    }

    /* addresses requested within 30 ms go out as one request (up to 20) */
    function lookupIp(ip) {
        if (cache.ip.has(ip)) {
            return cache.ip.get(ip);
        }
        if (!batch) {
            batch = {ips: [], resolvers: {}};
            const current = batch;
            setTimeout(() => {
                batch = null;
                getJson(API + 'lookup?ip=' + encodeURIComponent(current.ips.join(','))).then(data => {
                    current.ips.forEach(item => {
                        const entry = data && data.status === 'ok' && data.results ? data.results[item] : null;
                        const result = entry ? {status: 'ok', entry: entry, database: data.database || {}, isdb: !!data.isdb}
                            : {status: data && data.status === 'forbidden' ? 'forbidden' : 'error'};
                        if (result.status !== 'ok' || (data.database || {}).rebuilding) {
                            cache.ip.delete(item);  // retry next time
                        }
                        current.resolvers[item](result);
                    });
                });
            }, 30);
        }
        const promise = new Promise(resolve => { batch.resolvers[ip] = resolve; });
        batch.ips.push(ip);
        if (batch.ips.length >= 20) {
            batch = null;
        }
        cache.ip.set(ip, promise);
        return promise;
    }

    function cachedGet(kind, ip) {
        if (!cache[kind].has(ip)) {
            const promise = getJson(API + kind + '?ip=' + encodeURIComponent(ip));
            cache[kind].set(ip, promise);
            promise.then(data => { if (!data || data.status === 'error') { cache[kind].delete(ip); } });
        }
        return cache[kind].get(ip);
    }

    let interfaces = null;
    function loadInterfaces() {
        if (!interfaces) {
            interfaces = getJson(API + 'interfaces');
            interfaces.then(data => { if (!data || data.status !== 'ok') { interfaces = null; } });
        }
        return interfaces;
    }

    /* -- clipboard */

    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text).then(() => true, () => fallbackCopy(text));
        }
        return Promise.resolve(fallbackCopy(text));
    }

    function fallbackCopy(text) {
        const area = h('textarea', {style: 'position: fixed; left: -1000px; top: 0;', 'aria-hidden': 'true'}, text);
        document.body.append(area);
        area.select();
        let ok = false;
        try {
            ok = document.execCommand('copy');
        } catch (e) {
            ok = false;
        }
        area.remove();
        return ok;
    }

    function flash(button, text) {
        const label = button.querySelector('.ospl-card-btn-text');
        if (!label) {
            return;
        }
        const before = label.textContent;
        label.textContent = text;
        setTimeout(() => { label.textContent = before; }, 1600);
    }

    /* -- card building blocks */

    function kv(rows) {
        const dl = h('dl', {class: 'ospl-card-kv'});
        rows.filter(Boolean).forEach(([key, ...values]) => {
            const content = values.filter(v => v !== null && v !== undefined && v !== '');
            if (content.length) {
                dl.append(h('dt', null, key), h('dd', null, ...content));
            }
        });
        return dl;
    }

    function muted(text) {
        return h('span', {class: 'ospl-card-muted'}, text);
    }

    function section(title, ...content) {
        return h('div', {class: 'ospl-card-section'}, h('div', {class: 'ospl-card-section-title'}, title), ...content);
    }

    function button(icon, text, run, extra) {
        const btn = h('button', Object.assign({type: 'button', class: 'ospl-card-btn'}, extra || {}),
            h('i', {class: 'fa fa-fw ' + icon, 'aria-hidden': 'true'}), h('span', {class: 'ospl-card-btn-text'}, text));
        btn.addEventListener('click', e => {
            e.preventDefault();
            e.stopPropagation();
            run(btn);
        });
        return btn;
    }

    function link(icon, text, href, external) {
        return h('a', {
            class: 'ospl-card-btn', href: href, target: external ? '_blank' : null,
            rel: external ? 'noopener noreferrer' : null
        }, h('i', {class: 'fa fa-fw ' + icon, 'aria-hidden': 'true'}), h('span', {class: 'ospl-card-btn-text'}, text),
            external ? h('i', {class: 'fa fa-external-link ospl-card-ext', 'aria-hidden': 'true'}) : null);
    }

    function flag(code) {
        return /^[A-Za-z]{2}$/.test(code || '') ? h('span', {class: 'flag-icon flag-icon-' + code.toLowerCase() + ' ospl-card-flag',
            'aria-hidden': 'true'}) : null;
    }

    function badge(text, kind) {
        return h('span', {class: 'ospl-card-badge' + (kind ? ' ospl-card-badge-' + kind : '')}, text);
    }

    function head(title, ...extra) {
        return h('div', {class: 'ospl-card-head'},
            h('span', {class: 'ospl-card-title'}, title), ...extra,
            button('fa-times', '', () => close(true), {class: 'ospl-card-btn ospl-card-close', title: L.close, 'aria-label': L.close}));
    }

    function fmtDate(epoch) {
        const d = new Date(epoch * 1000);
        const pad = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
    }

    /* -- IP card */

    function ipCard(ip, result, anchor) {
        const parts = [];
        if (result.status !== 'ok') {
            return [head(ip), h('p', {class: 'ospl-card-note'}, result.status === 'forbidden' ? L.forbidden : L.error)];
        }
        const e = result.entry;
        const db = result.database || {};
        const scopeKey = e.self ? 'firewall' : e.scope;
        const scope = badge(L['scope_' + scopeKey] || e.scope, e.self ? 'fw' : (e.global ? 'pub' : 'priv'));
        parts.push(head(ip, scope));

        const rows = [];
        if (e.self) {
            rows.push([L.firewall, e.self.loopback ? L.scope_loopback : fmt(L.firewall_intf, e.self.label || e.self.device)]);
        }
        if (e.geo && (e.geo.country || e.geo.country_code)) {
            rows.push([L.location, flag(e.geo.country_code), ' ', e.geo.country || e.geo.country_code,
                e.geo.continent ? muted(' · ' + e.geo.continent) : null]);
        }
        if (e.geo && e.geo.asn) {
            rows.push([L.asn, e.geo.asn]);
        }
        if (e.geo && e.geo.as_name) {
            rows.push([L.organisation, e.geo.as_name]);
        }
        if (e.geo && e.geo.as_domain) {
            rows.push([L.domain, e.geo.as_domain]);
        }
        const rdnsCell = h('span', {class: 'ospl-card-muted'}, L.resolving);
        rows.push([L.resolved, rdnsCell]);
        if (e.network) {
            rows.push([L.subnet, e.network.subnet, muted(' · ' + (e.network.label || e.network.device))]);
        } else if (e.route && !e.self) {
            rows.push([L.route, fmt(L.route_via, e.route.label || e.route.device),
                e.route.gateway && !/^link#/.test(e.route.gateway) ? muted(', ' + fmt(L.gateway, e.route.gateway)) : null]);
        }
        /* predefined address objects holding the address (Private_IPv4_Ranges, Public_IPv4_Ranges) */
        if (e.objects && e.objects.length) {
            rows.push([L.address_objects, e.objects.join(', ')]);
        }
        if (e.global && !e.geo && !e.self) {
            rows.push([L.location, muted(db.kind ? L.no_geo : (db.rebuilding ? L.building : L.no_geo_db))]);
        }
        parts.push(kv(rows));

        cachedGet('rdns', ip).then(data => {
            rdnsCell.className = data && data.status === 'ok' ? '' : 'ospl-card-muted';
            rdnsCell.textContent = data && data.status === 'ok' && data.names.length ? data.names.join(', ')
                : (data && data.status === 'timeout' ? L.rdns_timeout : L.no_name);
            place();
        });

        /* the known device of a local address */
        if (e.host) {
            const host = e.host;
            const assign = [];
            if (host.reserved) {
                assign.push(L.reserved);
            }
            if (host.lease) {
                assign.push(fmt(L.lease, host.lease.expire ? fmtDate(host.lease.expire) : '-'));
            }
            if (!assign.length && host.last_seen) {
                assign.push(L.neighbour);
            }
            /* current addresses listed, earlier ones (host discovery history) behind a toggle */
            const others = h('ul', {class: 'ospl-card-list'});
            const addresses = host.addresses || [];
            const earlier = addresses.filter(item => !item.current);
            addresses.filter(item => item.current).slice(0, 8).forEach(item =>
                others.append(h('li', null, h('span', {class: 'ospl-card-mono'}, item.address))));
            if (earlier.length) {
                const more = h('ul', {class: 'ospl-card-list', hidden: true}, earlier.slice(0, 8).map(item => h('li', null,
                    h('span', {class: 'ospl-card-mono ospl-card-muted'}, item.address),
                    item.last_seen ? muted(' · ' + fmt(L.last_seen, item.last_seen.substring(5, 16))) : null)));
                const toggle = h('button', {type: 'button', class: 'ospl-card-link', 'aria-expanded': 'false'},
                    fmt(L.earlier_count, earlier.length));
                toggle.addEventListener('click', ev => {
                    ev.stopPropagation();
                    more.hidden = !more.hidden;
                    toggle.setAttribute('aria-expanded', String(!more.hidden));
                    place();
                });
                others.append(h('li', null, toggle), h('li', null, more));
            }
            parts.push(section(L.device, kv([
                [L.device, host.name ? h('strong', null, host.name) : null, host.description ? muted(' · ' + host.description) : null],
                [L.hostname, [host.hostname, host.dns_name && host.dns_name !== host.hostname ? host.dns_name : '']
                    .filter(Boolean).join(', ')],
                [L.mac, host.mac ? h('span', {class: 'ospl-card-mono'}, host.mac) : null],
                [L.vendor, host.vendor],
                [L.os, osCell(host.detected)],
                [L.device_type, host.detected && host.detected.type_label ? host.detected.type_label : null],
                [L.assignment, assign.join(', ')],
                [L.other_addresses, others.children.length ? others : null]
            ])));
        } else if (!e.global && !e.self && e.scope !== 'loopback' && e.scope !== 'multicast') {
            parts.push(h('p', {class: 'ospl-card-note'}, L.no_device));
        }

        /* internet services (ISDB), loaded on their own */
        if (result.isdb && e.global && !e.self) {
            const holder = h('div');
            parts.push(holder);
            cachedGet('services', ip).then(data => {
                const services = data && data.status === 'ok' ? data.services : [];
                if (!services.length) {
                    return;
                }
                const list = h('ul', {class: 'ospl-card-list'});
                services.slice(0, 6).forEach(s => list.append(h('li', null, h('strong', null, s.name),
                    s.ports && s.ports.length ? muted(' · ' + s.ports.join(' ')) : null)));
                if (services.length > 6) {
                    list.append(h('li', null, muted(fmt(L.more, services.length - 6))));
                }
                holder.append(section(L.services, list));
                place();
            });
        }

        /* threat feeds */
        if (!e.self) {
            const threats = e.threats || [];
            parts.push(section(L.threats, threats.length
                ? h('ul', {class: 'ospl-card-list'}, threats.map(t => h('li', {class: 'ospl-card-threat'},
                    h('i', {class: 'fa fa-exclamation-triangle', 'aria-hidden': 'true'}), ' ', fmt(L.listed, t.name))))
                : h('div', {class: 'ospl-card-ok'}, h('i', {class: 'fa fa-check', 'aria-hidden': 'true'}), ' ',
                    db.threat_count === 0 ? L.no_feeds : fmt(L.not_listed, db.threat_count ?? 0))));
        }

        /* actions: the page's first, then the built-in ones */
        const btns = h('div', {class: 'ospl-card-actions'});
        const pageActions = typeof actions.ip === 'function' ? actions.ip(ip, anchor) || [] : [];
        pageActions.forEach(a => btns.append(button(a.icon || 'fa-filter', a.label, () => { close(false); a.run(); })));
        btns.append(button('fa-clipboard', L.copy, btn => copyText(ip).then(ok => flash(btn, ok ? L.copied : L.error))));
        if (!e.self) {
            btns.append(button('fa-plus', L.add_object, btn => {
                copyText(ip).then(() => {
                    window.open('/ui/policy/address#new', '_blank', 'noopener');
                    flash(btn, L.copied);
                });
            }, {title: L.add_object_hint}));
        }
        if (e.host && e.host.uuid) {
            btns.append(link('fa-pencil', L.edit_device, '/ui/policy_net/devices#edit=' + encodeURIComponent(e.host.uuid)));
        }
        if (!/^\/ui\/policy_report\//.test(window.location.pathname)) {
            const params = new URLSearchParams({q: 'ip:' + ip, t: '24h'});
            btns.append(link('fa-list', L.show_report, '/ui/policy_report/forward#' + params.toString()));
        }
        parts.push(btns);
        /* external lookups are plain links (opened by the user only), the data attribution on the right */
        const foot = h('div', {class: 'ospl-card-foot'});
        if (e.global && !e.self) {
            const ext = (text, href) => h('a', {href: href, target: '_blank', rel: 'noopener noreferrer'}, text,
                ' ', h('i', {class: 'fa fa-external-link ospl-card-ext', 'aria-hidden': 'true'}));
            foot.append(h('span', null, L.lookup + ': ', ext(L.lookup_ipinfo, 'https://ipinfo.io/' + encodeURIComponent(ip)),
                ' · ', ext(L.lookup_he, 'https://bgp.he.net/ip/' + encodeURIComponent(ip))));
        }
        if (e.geo && db.attribution === 'IPinfo') {
            foot.append(h('a', {class: 'ospl-card-attr', href: 'https://ipinfo.io', target: '_blank', rel: 'noopener noreferrer'},
                L.attribution));
        }
        if (foot.children.length) {
            parts.push(foot);
        }
        return parts;
    }

    /* detected operating system (passive detection of the Asset Identity Center), null when unknown */
    function osCell(det) {
        if (!det || !det.os) {
            return null;
        }
        const text = det.os + (det.version ? ' ' + det.version : '');
        const OSI = window.OSPolicyOS;
        const device = OSI ? OSI.deviceKey(det.device_type) : null;
        const glyph = OSI ? OSI.icon(device || det.icon, text) : null;
        return h('span', {title: fmt(L.os_confidence, det.confidence + '%')}, glyph, glyph ? ' ' : null, text);
    }

        /* -- interface card */

    function findInterface(data, value) {
        if (!data || data.status !== 'ok') {
            return null;
        }
        const all = data.interfaces || {};
        if (all[value]) {
            return all[value];
        }
        if (data.devices && data.devices[value] && all[data.devices[value]]) {
            return all[data.devices[value]];
        }
        const needle = String(value).toLowerCase();
        const label = needle.replace(/\s*\(.*\)$/, '');
        return Object.values(all).find(i => [i.name, i.descr, i.identifier].some(x => x && String(x).toLowerCase() === needle)) ||
            Object.values(all).find(i => i.name && String(i.name).toLowerCase() === label) || null;
    }

    function addressCell(family) {
        if (!family || !family.address) {
            return null;
        }
        const mode = family.mode ? (L['mode_' + family.mode] || family.mode) : '';
        return [h('span', {class: 'ospl-card-mono'}, family.address), mode ? muted(' · ' + mode) : null,
            family.more ? muted(' · ' + fmt(L.more, family.more)) : null];
    }

    function intfCard(value, data) {
        const i = findInterface(data, value);
        if (!i) {
            return [head(value), h('p', {class: 'ospl-card-note'}, data && data.status === 'forbidden' ? L.forbidden : L.unknown_intf)];
        }
        const title = i.descr && i.descr !== i.name ? `${i.name} (${i.descr})` : (i.name || i.descr || value);
        let device = i.device;
        if (i.tag && i.parent) {
            device = `${i.device} · ${fmt(L.vlan_on, i.tag, i.parent_name || i.parent)}`;
        }
        const up = i.link === 'up';
        const status = i.enabled === '0' ? badge(L.disabled, 'priv') :
            badge((up ? L.link_up : L.link_down) + (up && i.speed ? ' ' + i.speed : ''), up ? 'ok' : 'bad');
        const dhcp = [];
        if (i.dhcp) {
            (i.dhcp.v4 || []).forEach(r => dhcp.push('IPv4 ' + r));
            (i.dhcp.v6 || []).forEach(r => dhcp.push('IPv6 ' + (L['mode_' + r] || r.replace(/_/g, ' '))));
        }
        const access = (list) => list && list.length ? list.map(x => x.toUpperCase()).join(', ') : L.none;
        const parts = [head(title, status), kv([
            [L.interface, h('span', {class: 'ospl-card-mono'}, device)],
            [L.kind, i.type || i.kind],
            [L.role, i.role && i.role !== 'undefined' ? i.role : null],
            [L.ipv4, addressCell(i.ipv4)],
            [L.ipv6, addressCell(i.ipv6)],
            [L.dhcp, dhcp.length ? dhcp.join(', ') : L.dhcp_off],
            [L.admin, i.identifier ? h('span', null, 'IPv4: ' + access(i.admin_access), h('br'), 'IPv6: ' + access(i.admin_access6)) : null],
            [L.members, i.members && i.members.length ? i.members.join(', ') : null],
            [L.mac, i.mac ? h('span', {class: 'ospl-card-mono'}, i.mac) : null],
            [L.policies, i.policies ? String(i.policies) : null]
        ])];
        const btns = h('div', {class: 'ospl-card-actions'});
        if (i.identifier) {
            btns.append(link('fa-pencil', L.edit_interface, '/ui/policy_net/interfaces/edit/' + encodeURIComponent(i.identifier)));
        }
        parts.push(btns);
        return parts;
    }

    /* -- user card: value is JSON {u: user, ip: client address, t: record time} (see userValue()) */

    const userCache = new Map();
    const MULTI_USER = '(multiple users)';

    function userValue(user, ip, time) {
        return JSON.stringify({u: String(user), ip: ip || '', t: time || 0});
    }

    function parseUser(value) {
        try {
            const v = JSON.parse(value);
            return v && typeof v === 'object' ? {u: String(v.u || ''), ip: String(v.ip || ''), t: Number(v.t) || 0} : {u: value, ip: '', t: 0};
        } catch (e) {
            return {u: String(value), ip: '', t: 0};
        }
    }

    function loadUser(value) {
        if (!userCache.has(value)) {
            const v = parseUser(value);
            const promise = getJson('/api/policy_report/records/identity?' + new URLSearchParams({user: v.u, ip: v.ip, time: String(v.t)}));
            userCache.set(value, promise);
            promise.then(data => { if (!data || data.status === 'error') { userCache.delete(value); } });
        }
        return userCache.get(value);
    }

    const sourceLabel = (source) => String(source || '').split(',').filter(Boolean)
        .map(s => L['src_' + s.replace(/-/g, '_')] || s).join(', ');

    function userCard(value, data) {
        const v = parseUser(value);
        const multi = v.u === MULTI_USER;
        const title = multi ? L.multiple_users : v.u;
        if (!data || data.status === 'forbidden' || data.status === 'error') {
            return [head(title), h('p', {class: 'ospl-card-note'}, data && data.status === 'forbidden' ? L.forbidden : L.error)];
        }
        if (multi) {
            return [head(title), h('p', {class: 'ospl-card-note'}, L.multiple_note)];
        }
        const e = data.entry;
        const current = data.current || [];
        const parts = [head(title, current.length ? badge(L.signed_in_now, 'ok') : badge(L.signed_out, 'priv'))];
        if (e) {
            const method = e.method ? (L['method_' + e.method] || e.method) : '';
            const end = e.ended ? fmt(L.mapping_ended, fmtDate(e.until)) + (L['end_' + e.reason] ? ' (' + L['end_' + e.reason] + ')' : '')
                : fmt(L.mapping_until, fmtDate(e.until));
            parts.push(kv([
                [L.groups, (e.groups || []).length ? e.groups.join(', ') : muted(L.none)],
                [L.user_source, sourceLabel(e.source)],
                [L.user_method, method],
                [L.user_server, e.server],
                [L.ip_address, (e.ip || v.ip) ? h('span', {class: 'ospl-card-mono'}, e.ip || v.ip) : null],
                [e.latest ? L.last_sign_in : L.signed_in, fmt(L.signed_in_since, fmtDate(e.start)), h('br'), muted(end)]
            ]));
        } else {
            parts.push(h('p', {class: 'ospl-card-note'}, L.no_mapping));
        }
        if (current.length && !(current.length === 1 && e && current[0].ip === (e.ip || v.ip) && !e.ended)) {
            parts.push(section(L.signed_in_now, h('ul', {class: 'ospl-card-list'}, current.slice(0, 5).map(c =>
                h('li', null, h('span', {class: 'ospl-card-mono'}, c.ip), muted(' · ' + sourceLabel(c.source) + ' · ' +
                    fmt(L.signed_in_since, fmtDate(c.start))))))));
        }
        const btns = h('div', {class: 'ospl-card-actions'});
        const pageActions = typeof actions.user === 'function' ? actions.user(v.u, v) || [] : [];
        pageActions.forEach(a => btns.append(button(a.icon || 'fa-filter', a.label, () => { close(false); a.run(); })));
        btns.append(link('fa-eye', L.user_monitor, '/ui/policy_user/monitor#' + new URLSearchParams({q: v.u}).toString()));
        if (!/^\/ui\/policy_report\//.test(window.location.pathname)) {
            btns.append(link('fa-list', L.show_report, '/ui/policy_report/forward#' + new URLSearchParams({q: 'user:' + quoteValue(v.u), t: '24h'}).toString()));
        }
        parts.push(btns);
        return parts;
    }

    /* a value in the Log & Report query syntax (report_view.js quote()) */
    function quoteValue(value) {
        value = String(value);
        return value === '' || /[\s,"\\]/.test(value) ? '"' + value.replace(/(["\\])/g, '\\$1') + '"' : value;
    }

    types.user = {
        load: value => loadUser(value),
        render: (value, data) => userCard(value, data),
        label: value => (parseUser(value).u === MULTI_USER ? L.multiple_users : parseUser(value).u)
    };
    types.ip = {
        load: value => lookupIp(value),
        render: (value, data, anchor) => ipCard(value, data, anchor),
        label: value => value
    };
    types.intf = {
        load: () => loadInterfaces(),
        render: (value, data) => intfCard(value, data),
        label: value => value
    };

    /* -- open / close / position */

    function triggerOf(node) {
        return node && node.closest ? node.closest('[data-ospl-card]') : null;
    }

    function open(anchor, pinned) {
        const type = anchor.getAttribute('data-ospl-card');
        const value = (anchor.getAttribute('data-value') || anchor.textContent || '').trim();
        if (!types[type] || !value) {
            return;
        }
        if (card && card.anchor === anchor && card.value === value) {
            card.pinned = card.pinned || pinned;
            return;
        }
        close(false);
        const el = h('div', {class: 'ospl-card', role: 'dialog', 'aria-label': types[type].label(value), tabindex: '-1'},
            head(types[type].label(value)), h('p', {class: 'ospl-card-note'}, L.loading));
        el.addEventListener('mouseenter', () => clearTimeout(closeTimer));
        el.addEventListener('mouseleave', () => { if (card && !card.pinned) { scheduleClose(); } });
        el.addEventListener('focusout', e => {
            if (card && card.el === el && !el.contains(e.relatedTarget) && e.relatedTarget !== anchor && e.relatedTarget) {
                close(false);
            }
        });
        document.body.append(el);
        card = {el: el, anchor: anchor, type: type, value: value, pinned: !!pinned};
        anchor.setAttribute('aria-expanded', 'true');
        place();
        const current = card;
        types[type].load(value).then(data => {
            if (card !== current) {
                return;
            }
            el.replaceChildren(...types[type].render(value, data, anchor));
            place();
        });
    }

    function close(restoreFocus) {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        if (!card) {
            return;
        }
        const anchor = card.anchor;
        card.el.remove();
        anchor.removeAttribute('aria-expanded');
        card = null;
        if (restoreFocus && document.contains(anchor)) {
            anchor.focus({preventScroll: true});
        }
    }

    function scheduleClose() {
        clearTimeout(closeTimer);
        closeTimer = setTimeout(() => close(false), CLOSE_DELAY);
    }

    /* above the anchor like the reference firewall when it fits, else below; always inside the viewport */
    function place() {
        if (!card) {
            return;
        }
        const el = card.el;
        const margin = 8;
        const vw = document.documentElement.clientWidth;
        const vh = window.innerHeight;
        let rect = document.contains(card.anchor) ? card.anchor.getBoundingClientRect() : card.rect;
        if (!rect) {
            return;
        }
        card.rect = rect;
        el.style.maxHeight = '';
        const above = rect.top - margin;
        const below = vh - rect.bottom - margin;
        const natural = el.offsetHeight;
        const useAbove = natural + 6 <= above || (natural + 6 > below && above > below);
        const room = Math.max(120, (useAbove ? above : below) - 6);
        if (natural > room) {
            el.style.maxHeight = room + 'px';
        }
        const height = Math.min(natural, room);
        const width = el.offsetWidth;
        const left = Math.max(margin, Math.min(rect.left, vw - width - margin));
        const top = useAbove ? Math.max(margin, rect.top - height - 6) : Math.min(vh - height - margin, rect.bottom + 6);
        el.style.left = Math.round(left) + 'px';
        el.style.top = Math.round(top) + 'px';
        el.classList.toggle('ospl-card-below', !useAbove);
    }

    function schedulePlace(e) {
        /* resize events target the window, which is not a Node */
        if (!card || (e && e.target instanceof Node && card.el.contains(e.target))) {
            return;
        }
        if (positionFrame === null) {
            positionFrame = requestAnimationFrame(() => {
                positionFrame = null;
                if (card && document.contains(card.anchor)) {
                    const rect = card.anchor.getBoundingClientRect();
                    if (rect.bottom < 0 || rect.top > window.innerHeight) {
                        close(false);
                        return;
                    }
                }
                place();
            });
        }
    }

    /* -- event delegation */

    ['pointerdown', 'pointerover'].forEach(name => document.addEventListener(name, e => {
        lastPointer = e.pointerType || 'mouse';
    }, true));

    document.addEventListener('mouseover', e => {
        if (lastPointer !== 'mouse' && lastPointer !== '') {
            return;
        }
        const anchor = triggerOf(e.target);
        if (card && (card.el.contains(e.target) || card.anchor === anchor)) {
            clearTimeout(closeTimer);
            return;
        }
        if (!anchor || anchor.contains(e.relatedTarget)) {
            return;
        }
        clearTimeout(openTimer);
        const type = anchor.getAttribute('data-ospl-card');
        const value = (anchor.getAttribute('data-value') || '').trim();
        if (types[type] && value) {
            types[type].load(value);  // prefetch during the delay
        }
        openTimer = setTimeout(() => open(anchor, false), card ? 80 : OPEN_DELAY);
    });

    document.addEventListener('mouseout', e => {
        const anchor = triggerOf(e.target);
        if (!anchor || anchor.contains(e.relatedTarget)) {
            return;
        }
        clearTimeout(openTimer);
        if (card && card.anchor === anchor && !card.pinned && !card.el.contains(e.relatedTarget)) {
            scheduleClose();
        }
    });

    /* touch and pen: a tap opens the card instead of the page's click action */
    document.addEventListener('click', e => {
        const anchor = triggerOf(e.target);
        if (card && !card.el.contains(e.target) && anchor !== card.anchor) {
            close(false);
        }
        if (anchor && (lastPointer === 'touch' || lastPointer === 'pen')) {
            e.preventDefault();
            e.stopPropagation();
            open(anchor, true);
        }
    }, true);

    document.addEventListener('focusin', e => {
        const anchor = triggerOf(e.target);
        if (anchor && e.target === anchor && !anchor.matches(':hover')) {
            clearTimeout(openTimer);
            openTimer = setTimeout(() => open(anchor, false), 120);
        }
    });

    document.addEventListener('focusout', e => {
        const anchor = triggerOf(e.target);
        if (anchor && card && card.anchor === anchor && e.relatedTarget && !card.el.contains(e.relatedTarget)) {
            clearTimeout(openTimer);
            close(false);
        } else if (anchor && !card) {
            clearTimeout(openTimer);
        }
    });

    document.addEventListener('keydown', e => {
        if (!card) {
            return;
        }
        if (e.key === 'Escape') {
            e.stopPropagation();
            e.preventDefault();
            close(card.el.contains(document.activeElement) || document.activeElement === card.anchor);
        } else if (e.key === 'Tab' && !e.shiftKey && document.activeElement === card.anchor) {
            const first = card.el.querySelector('.ospl-card-actions a, .ospl-card-actions button') ||
                card.el.querySelector('a, button');
            if (first) {
                e.preventDefault();
                first.focus();
            }
        }
    }, true);

    window.addEventListener('scroll', schedulePlace, true);
    window.addEventListener('resize', schedulePlace);

    return {
        actions: actions,
        types: types,
        close: () => close(false),
        /* attributes for a trigger element, e.g. $(el).attr(OSPolicyCard.attrs('ip', '192.0.2.1')) */
        attrs: (type, value) => ({'data-ospl-card': type, 'data-value': value, tabindex: '0'}),
        /* data-value of a user card: user name, client address and record time */
        userValue: userValue,
        MULTI_USER: MULTI_USER,
        /* HTML of a trigger around already escaped html */
        wrap: (type, value, html) => {
            const div = document.createElement('div');
            div.textContent = String(value);
            const safe = div.innerHTML.replace(/"/g, '&quot;');
            return `<span class="ospl-card-trigger" data-ospl-card="${type}" data-value="${safe}" tabindex="0">${html}</span>`;
        }
    };
})();
