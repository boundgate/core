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
 * Dashboard > Security: KPI tiles, a stacked trend chart and top lists of the session log.
 *
 * Every widget is one request to /api/policy_report/dashboard/widget ({widget, range, by, sort, now}); the requests
 * of one refresh share "now", so all widgets describe the same window. Rows link to Log & Report with the filter
 * prefilled (#q=<query>&t=<range>), domains and addresses also to Security Profiles > Diagnostics.
 *
 * Colors (validated as a categorical set for the light and the dark surface, adjacent pairs): one fixed hue per
 * security engine (ENGINE_COLORS), status colors only for IPS signature severities, always with a label; the accent only
 * marks the current state (selected range, sparkline end). Text never takes a series color.
 */
const SecDash = (function () {
    'use strict';

    const API = '/api/policy_report/dashboard/widget';
    const RANGES = ['5m', '1h', '24h', '7d'];
    const AUTO = [0, 30, 60, 300];
    const STORE = 'ospolicy.secdash';
    const ENGINES = ['webfilter', 'dnsfilter', 'app', 'ssl', 'filefilter', 'ips', 'av', 'geoip', 'portscan'];
    const ENGINE_COLORS = {
        light: {webfilter: '#257de0', dnsfilter: '#00b894', app: '#f2a600', ssl: '#ee7fac', filefilter: '#008a17',
                ips: '#6a4ce2', av: '#ec4647', geoip: '#8a6d3b', portscan: '#5a6b7b'},
        dark: {webfilter: '#338ced', dnsfilter: '#00a888', app: '#d28e05', ssl: '#e24d8b', filefilter: '#0aac23',
               ips: '#9887ef', av: '#eb6263', geoip: '#c09853', portscan: '#8fa1b3'}
    };
    const PARALLEL = 4;

    let L = null;
    const state = {
        range: '24h', auto: 60, now: null, data: {}, sort: {}, by: {}, tableView: {}, timer: null, generation: 0,
        chart: null, hidden: {}, showInternal: {}, nodb: false
    };

    /* -- small helpers */

    function h(tag, attrs, ...children) {
        const node = document.createElement(tag);
        Object.entries(attrs || {}).forEach(([key, value]) => {
            if (value === null || value === undefined || value === false) {
                return;
            }
            if (key === 'class') {
                node.className = value;
            } else if (key === 'style' && typeof value === 'object') {
                Object.entries(value).forEach(([prop, v]) => node.style.setProperty(
                    prop.startsWith('--') ? prop : prop.replace(/[A-Z]/g, c => '-' + c.toLowerCase()), v));
            } else if (key.startsWith('on')) {
                node.addEventListener(key.slice(2), value);
            } else {
                node.setAttribute(key, value === true ? '' : value);
            }
        });
        children.flat(3).forEach(child => {
            if (child !== null && child !== undefined && child !== false) {
                node.append(child instanceof Node ? child : String(child));
            }
        });
        return node;
    }

    function fmt(template, ...values) {
        let i = 0;
        return String(template).replace(/%[sd]/g, () => String(values[i++]));
    }

    const numberFormat = new Intl.NumberFormat(undefined);
    const compactFormat = new Intl.NumberFormat(undefined, {notation: 'compact', maximumFractionDigits: 1});

    function num(value) {
        return numberFormat.format(value || 0);
    }

    function compact(value) {
        return (value || 0) < 10000 ? num(value) : compactFormat.format(value);
    }

    function bytes(value) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let v = value || 0, i = 0;
        while (v >= 1024 && i < units.length - 1) {
            v /= 1024;
            i++;
        }
        return (i ? v.toFixed(v < 10 ? 1 : 0) : v) + ' ' + units[i];
    }

    function dateTime(epoch, withSeconds) {
        return new Date(epoch * 1000).toLocaleString(undefined, {
            year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit',
            second: withSeconds ? '2-digit' : undefined
        });
    }

    function ago(epoch) {
        if (!epoch) {
            return '';
        }
        const age = Math.max(0, Date.now() / 1000 - epoch);
        if (age < 60) {
            return fmt(L.text.ago_s, Math.round(age));
        }
        if (age < 3600) {
            return fmt(L.text.ago_m, Math.round(age / 60));
        }
        if (age < 172800) {
            return fmt(L.text.ago_h, Math.round(age / 3600));
        }
        return fmt(L.text.ago_d, Math.round(age / 86400));
    }

    let countryNames = null;
    function countryName(code) {
        try {
            countryNames = countryNames || new Intl.DisplayNames(undefined, {type: 'region'});
            return countryNames.of(code) || code;
        } catch (e) {
            return code;
        }
    }

    /* API strings arrive HTML escaped (ApiControllerBase), the page inserts text nodes only */
    const decoder = document.createElement('textarea');
    function decode(value) {
        if (typeof value === 'string') {
            if (!value.includes('&')) {
                return value;
            }
            decoder.innerHTML = value;
            return decoder.value;
        } else if (Array.isArray(value)) {
            return value.map(decode);
        } else if (value && typeof value === 'object') {
            Object.keys(value).forEach(key => { value[key] = decode(value[key]); });
        }
        return value;
    }

    function isDark() {
        const probe = document.querySelector('.page-content-main') || document.body;
        let color = getComputedStyle(probe).backgroundColor;
        if (!color || color === 'transparent' || /rgba\(.*,\s*0\)$/.test(color)) {
            color = getComputedStyle(document.body).backgroundColor;
        }
        const m = (color || '').match(/\d+(\.\d+)?/g);
        if (!m || m.length < 3) {
            return false;
        }
        const [r, g, b] = m.map(Number);
        return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 < 0.4;
    }

    function cssVar(name) {
        return getComputedStyle(document.getElementById('sd-root')).getPropertyValue(name).trim();
    }

    function engineColor(engine) {
        const set = ENGINE_COLORS[isDark() ? 'dark' : 'light'];
        return set[engine === 'dnsbl' ? 'dnsfilter' : engine] || cssVar('--sd-spark');
    }

    /* the API answers {status: ok, ...}, {status: error, message} or {status: nodb} */
    function failed(data) {
        return !data || (data.status !== undefined && data.status !== 'ok');
    }

    /* -- links */

    function reportUrl(page, query, extra) {
        const params = new URLSearchParams();
        if (query) {
            params.set('q', query);
        }
        params.set('t', state.range);
        Object.entries(extra || {}).forEach(([k, v]) => params.set(k, v));
        return '/ui/policy_report/' + page + '#' + params.toString();
    }

    function lookupUrl(target, source, policy) {
        const params = new URLSearchParams({target: String(target).replace(/\.$/, '')});
        if (source) {
            params.set('source', source);
        }
        if (/^[0-9a-f-]{36}$/i.test(policy || '')) {
            params.set('policy', policy);
        }
        return '/ui/policy_security/diagnostics#' + params.toString();
    }

    function drillLink(text, page, query, title, extra) {
        return h('a', {class: 'sd-link', href: reportUrl(page, query, extra), title: title || L.text.show_logs}, text);
    }

    function lookupLink(target, source, policy) {
        return h('a', {class: 'sd-icon-link', href: lookupUrl(target, source, policy), title: L.text.lookup_hint,
                       'aria-label': L.text.lookup}, h('i', {class: 'fa fa-stethoscope'}));
    }

    /* -- marks */

    /* IPS signature severity as reported by the engine (1 high .. 4 informational), icon + label */
    function severityBadge(severity) {
        const icons = {1: 'fa-exclamation-circle', 2: 'fa-exclamation-triangle', 3: 'fa-minus-circle', 4: 'fa-info-circle'};
        const lvl = severity >= 1 && severity <= 3 ? severity : 4;
        return h('span', {class: 'sd-level sd-level-' + lvl, title: L.text.severity_hint},
            h('i', {class: 'fa ' + icons[lvl], 'aria-hidden': 'true'}), ' ', L.severities[lvl]);
    }

    function engineTag(engine) {
        return h('span', {class: 'sd-engine'},
            h('span', {class: 'sd-swatch', style: {'--c': engineColor(engine)}, 'aria-hidden': 'true'}),
            L.engines[engine] || engine);
    }

    function engineDots(engines) {
        return h('span', {class: 'sd-dots'}, engines.map(e => h('span', {
            class: 'sd-swatch', style: {'--c': engineColor(e)}, title: L.engines[e] || e, 'aria-label': L.engines[e] || e
        })));
    }

    function sparkline(values, width = 84, height = 22) {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('viewBox', `0 0 ${width} ${height}`);
        svg.setAttribute('width', width);
        svg.setAttribute('height', height);
        svg.setAttribute('class', 'sd-spark');
        svg.setAttribute('aria-hidden', 'true');
        if (!values || !values.length) {
            return svg;
        }
        const max = Math.max(1, ...values);
        const step = values.length > 1 ? (width - 6) / (values.length - 1) : 0;
        const points = values.map((v, i) => [3 + i * step, height - 3 - (v / max) * (height - 6)]);
        const line = document.createElementNS(ns, 'polyline');
        line.setAttribute('points', points.map(p => p.map(n => n.toFixed(1)).join(',')).join(' '));
        line.setAttribute('class', 'sd-spark-line');
        svg.append(line);
        const last = points[points.length - 1];
        const dot = document.createElementNS(ns, 'circle');
        dot.setAttribute('cx', last[0].toFixed(1));
        dot.setAttribute('cy', last[1].toFixed(1));
        dot.setAttribute('r', '2.5');
        dot.setAttribute('class', 'sd-spark-dot');
        svg.append(dot);
        return svg;
    }

    function barCell(value, max, text, extraClass) {
        const share = max > 0 ? Math.max(value > 0 ? 2 : 0, Math.round(100 * value / max)) : 0;
        return h('div', {class: 'sd-barcell'},
            h('span', {class: 'sd-bar-track', 'aria-hidden': 'true'},
                h('span', {class: 'sd-bar ' + (extraClass || ''), style: {width: share + '%'}})),
            h('span', {class: 'sd-bar-value'}, text !== undefined ? text : num(value)));
    }

    function hostCell(ip, device) {
        const card = h('span', {class: 'sd-ip', 'data-ospl-card': 'ip', 'data-value': ip, tabindex: '0'}, ip);
        return device ? [h('span', {class: 'sd-device'}, device), card] : [card];
    }

    /* firewall user with its groups (user hover card when the card script is loaded) */
    function userCell(user, groups) {
        const multi = user === '(multiple users)';
        const name = multi ? (L.text.multiple_users || 'multiple users') : user;
        const attrs = typeof OSPolicyCard !== 'undefined' && OSPolicyCard.types.user
            ? {'data-ospl-card': 'user', 'data-value': OSPolicyCard.userValue(user, '', 0), tabindex: '0'} : {};
        const label = h('span', Object.assign({class: 'sd-user' + (multi ? ' sd-muted' : '')}, attrs),
            h('i', {class: 'fa ' + (multi ? 'fa-users' : 'fa-user')}), ' ', name);
        return groups ? [label, h('span', {class: 'sd-muted', style: 'margin-left: 0.6em;'}, String(groups).split(',').join(', '))] : [label];
    }

    function timeCell(epoch) {
        return epoch ? h('span', {class: 'sd-time', title: dateTime(epoch, true)}, ago(epoch)) : '';
    }

    function riskPips(risk) {
        if (!risk) {
            return h('span', {class: 'sd-muted'}, L.text.unknown);
        }
        const pips = [1, 2, 3, 4, 5].map(i => h('span', {class: 'sd-pip' + (i <= risk ? ' sd-pip-on sd-risk-' + risk : '')}));
        return h('span', {class: 'sd-risk', title: L.cols.risk + ': ' + L.risks[risk]}, pips, ' ', L.risks[risk]);
    }

    /* -- widget definitions: table columns {label, key, sort, num, bar, cell, csv} */

    function col(label, key, opts) {
        return Object.assign({label: label, key: key}, opts || {});
    }

    function colClass(c) {
        return [c.num ? 'sd-num' : '', c.print === false ? 'sd-noprint' : '', c.main ? 'sd-main' : '',
                c.opt ? 'sd-opt' : '', c.clip ? 'sd-clip' : ''].filter(Boolean).join(' ') || null;
    }

    function countCol(label, key, sort, opts) {
        return col(label, key, Object.assign({num: true, sort: sort, bar: false}, opts || {}));
    }

    function itemName(r) {
        if (r.category === 'dnsbl' && !r.name) {
            return L.engines.dnsbl;
        }
        if (r.category === 'ssl' && r.reason && L.ssl_reasons[r.reason] && r.reason !== 'other') {
            return L.ssl_reasons[r.reason];
        }
        return r.name || '-';
    }

    function lastCol(opts) {
        return col(L.cols.last, 'last', Object.assign({sort: 'last', cell: r => timeCell(r.last),
                                                       csv: r => r.last ? dateTime(r.last, true) : ''}, opts || {}));
    }

    /* the action group columns of a list (blocked, monitored, ...), optional ones give way in narrow cards */
    function actionCols(groups, barOn) {
        return groups.map(g => countCol(L.actions[g], g, g, {bar: g === barOn, opt: g !== barOn && g !== 'blocked'}));
    }

    const WIDGETS = [
        {id: 'engines', span: 2, render: renderEngines, menuQuery: () => ''},
        {
            id: 'top', span: 2, menuQuery: () => '',
            columns: () => [
                col(L.cols.item, 'name', {cell: r => [drillLink(itemName(r), 'security', r.drill),
                                                      itemName(r) !== r.name && r.name ? h('div', {class: 'sd-code'}, r.name) : null],
                                          csv: r => r.name || itemName(r), main: true}),
                col(L.cols.engine, 'category', {cell: r => engineTag(r.category), csv: r => L.engines[r.category]}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                countCol(L.actions.blocked, 'blocked', 'blocked'),
                countCol(L.actions.monitored, 'monitored', 'monitored'),
                countCol(L.cols.sources, 'sources', 'sources'),
                col(L.cols.trend, 'trend', {cell: r => sparkline(r.trend), csv: null, print: false, opt: true}),
                lastCol()
            ]
        },
        {
            id: 'endpoints', span: 2, tabs: ['sources', 'destinations', 'users'], menuQuery: () => '',
            columns: by => by === 'users' ? [
                /* records attributed to a firewall user (identity history); "(multiple users)" never names one */
                col(L.cols.user || 'User', 'name', {cell: r => [drillLink(h('i', {class: 'fa fa-search sd-drill-icon'}), 'security', r.drill),
                                                               userCell(r.name, r.groups)],
                                                   csv: r => r.name, main: true}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                countCol(L.actions.blocked, 'blocked', 'blocked'),
                countCol(L.actions.monitored, 'monitored', 'monitored'),
                countCol(L.cols.destinations, 'peers', 'peers'),
                col(L.cols.engines, 'engines', {cell: r => engineDots(r.engines),
                                                csv: r => r.engines.map(e => L.engines[e] || e).join(', ')}),
                col(L.cols.trend, 'trend', {cell: r => sparkline(r.trend), csv: null, print: false, opt: true}),
                lastCol()
            ] : by === 'sources' ? [
                col(L.cols.source, 'name', {cell: r => [drillLink(h('i', {class: 'fa fa-search sd-drill-icon'}), 'security', r.drill),
                                                       hostCell(r.name, r.device)],
                                            csv: r => r.name, main: true}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                countCol(L.actions.blocked, 'blocked', 'blocked'),
                countCol(L.actions.monitored, 'monitored', 'monitored'),
                countCol(L.cols.destinations, 'peers', 'peers'),
                col(L.cols.engines, 'engines', {cell: r => engineDots(r.engines),
                                                csv: r => r.engines.map(e => L.engines[e] || e).join(', ')}),
                col(L.cols.trend, 'trend', {cell: r => sparkline(r.trend), csv: null, print: false, opt: true}),
                lastCol()
            ] : [
                col(L.cols.destination, 'name', {cell: r => [drillLink(r.name, 'security', r.drill),
                                                            lookupLink(r.name, r.src_ip, r.policy_uuid)], main: true}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                countCol(L.actions.blocked, 'blocked', 'blocked'),
                countCol(L.actions.monitored, 'monitored', 'monitored'),
                countCol(L.cols.sources, 'peers', 'peers'),
                col(L.cols.engines, 'engines', {cell: r => engineDots(r.engines),
                                                csv: r => r.engines.map(e => L.engines[e] || e).join(', ')}),
                col(L.cols.trend, 'trend', {cell: r => sparkline(r.trend), csv: null, print: false, opt: true}),
                lastCol()
            ],
            csvExtra: [['device', 'device']]
        },
        {
            id: 'ips', tabs: ['signatures', 'severity'], menuQuery: () => 'category:ips',
            render: (def, data) => (data && data.by === 'severity' ? renderIpsSeverity(def, data) : renderTable(def, data)),
            columns: () => [
                col(L.cols.signature, 'signature', {cell: r => drillLink(r.signature, 'security', r.drill), main: true}),
                col(L.cols.severity, 'severity', {cell: r => severityBadge(r.severity), csv: r => L.severities[r.severity] || ''}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                ...actionCols(['blocked', 'monitored']),
                countCol(L.cols.sources, 'hosts', 'hosts', {opt: true}),
                lastCol()
            ]
        },
        {
            id: 'web', tabs: ['categories', 'domains'],
            menuQuery: () => 'category:webfilter',
            columns: by => by === 'categories' ? [
                col(L.cols.category, 'name', {cell: r => drillLink(r.name, 'security', r.drill), main: true}),
                ...actionCols(['blocked', 'warned', 'authenticated', 'monitored'], 'blocked'),
                countCol(L.cols.events, 'count', 'count'),
                countCol(L.cols.sources, 'hosts', 'hosts', {opt: true}),
                lastCol()
            ] : [
                col(L.cols.domain, 'name', {cell: r => [drillLink(r.name, 'security', r.drill), lookupLink(r.name, r.src_ip, r.policy_uuid)],
                                            main: true}),
                col(L.cols.category, 'class', {clip: true}),
                ...actionCols(['blocked', 'warned', 'monitored'], 'blocked'),
                countCol(L.cols.events, 'count', 'count'),
                lastCol()
            ]
        },
        {
            id: 'dns', tabs: ['domains', 'lists'],
            menuQuery: () => 'category:dnsfilter,dnsbl',
            columns: by => by === 'domains' ? [
                col(L.cols.domain, 'name', {cell: r => [drillLink(r.name, 'security', r.drill), lookupLink(r.name, r.src_ip, r.policy_uuid)],
                                            main: true}),
                col(L.cols.list, 'class', {clip: true, cell: r => r.class === 'dnsbl' ? L.engines.dnsbl : r.class,
                                           csv: r => r.class === 'dnsbl' ? L.engines.dnsbl : r.class}),
                ...actionCols(['blocked', 'monitored'], 'blocked'),
                countCol(L.cols.sources, 'hosts', 'hosts'),
                lastCol()
            ] : [
                col(L.cols.list, 'name', {cell: r => drillLink(r.name === 'dnsbl' ? L.engines.dnsbl : r.name, 'security', r.drill),
                                          csv: r => r.name === 'dnsbl' ? L.engines.dnsbl : r.name, main: true}),
                ...actionCols(['blocked', 'monitored'], 'blocked'),
                countCol(L.cols.domains, 'domains', 'domains'),
                countCol(L.cols.sources, 'hosts', 'hosts'),
                lastCol()
            ]
        },
        {
            id: 'apps', menuQuery: () => 'category:app',
            columns: () => [
                col(L.cols.application, 'name', {cell: r => drillLink(r.name, 'forward', r.drill, L.text.show_sessions), main: true}),
                col(L.cols.category, 'category'),
                col(L.cols.risk, 'risk', {sort: 'risk', cell: r => riskPips(r.risk), csv: r => r.risk ? L.risks[r.risk] : ''}),
                countCol(L.cols.sessions, 'sessions', 'sessions', {bar: true}),
                col(L.cols.bytes, 'bytes', {num: true, sort: 'bytes', cell: r => bytes(r.bytes), csv: r => r.bytes}),
                col(L.actions.blocked, 'blocked', {num: true, sort: 'blocked',
                    cell: r => r.blocked ? drillLink(num(r.blocked), 'security', r.drill_security, L.text.show_security) : '0'}),
                countCol(L.cols.sources, 'hosts', null, {opt: true})
            ]
        },
        {
            id: 'malware', menuQuery: () => 'category:av,filefilter',
            columns: () => [
                col(L.cols.detection, 'name', {cell: r => drillLink(r.name, 'security', r.drill), main: true}),
                col(L.cols.engine, 'category', {cell: r => engineTag(r.category), csv: r => L.engines[r.category]}),
                col(L.cols.seen_at, 'hostname', {opt: true, cell: r => r.hostname ? h('span', {class: 'sd-ellipsis', title: r.url || r.hostname},
                                                                          r.hostname) : '',
                                                 csv: r => r.url || r.hostname || ''}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                ...actionCols(['blocked', 'monitored']),
                countCol(L.cols.sources, 'hosts', 'hosts', {opt: true}),
                lastCol()
            ]
        },
        {
            id: 'ssl', tabs: ['errors', 'servers'], menuQuery: () => 'category:ssl',
            columns: by => by === 'errors' ? [
                col(L.cols.issue, 'name', {cell: r => drillLink(L.ssl_reasons[r.reason] || r.name, 'security', r.drill, r.name),
                                           csv: r => (L.ssl_reasons[r.reason] || '') + ' (' + r.name + ')', main: true}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                ...actionCols(['blocked', 'monitored']),
                countCol(L.cols.servers, 'servers', 'servers', {opt: true}),
                countCol(L.cols.sources, 'hosts', 'hosts'),
                col(L.cols.example, 'hostname', {opt: true, cell: r => r.hostname ? h('span', {class: 'sd-ellipsis', title: r.hostname}, r.hostname) : ''}),
                lastCol()
            ] : [
                col(L.cols.server, 'name', {cell: r => [drillLink(r.name, 'security', r.drill), lookupLink(r.name, r.src_ip, r.policy_uuid)],
                                            main: true}),
                col(L.cols.issue, 'reason', {cell: r => h('span', {title: r.class}, L.ssl_reasons[r.reason] || r.class),
                                             csv: r => L.ssl_reasons[r.reason] || r.class}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                ...actionCols(['blocked', 'monitored']),
                countCol(L.cols.sources, 'hosts', 'hosts'),
                lastCol()
            ]
        },
        {
            id: 'feeds', render: renderFeeds, menuQuery: () => 'action:deny', menuPage: 'forward',
            columns: () => [
                col(L.cols.feed, 'name', {cell: r => drillLink(r.name, 'forward', r.drill, L.text.show_sessions), main: true}),
                countCol(L.cols.denied, 'count', null, {bar: true}),
                countCol(L.cols.sources, 'sources', null),
                countCol(L.cols.destinations, 'destinations', null),
                col(L.cols.policies, 'policies', {clip: true, cell: r => r.policies.join(', '), csv: r => r.policies.join(', ')}),
                lastCol({sort: null})
            ]
        },
        {
            id: 'botnet', menuQuery: () => '',
            columns: () => [
                col(L.cols.item, 'name', {cell: r => drillLink(r.name, 'security', r.drill), main: true}),
                col(L.cols.engine, 'category', {cell: r => engineTag(r.category), csv: r => L.engines[r.category]}),
                countCol(L.cols.events, 'count', 'count', {bar: true}),
                ...actionCols(['blocked', 'monitored']),
                countCol(L.cols.domains, 'domains', null, {opt: true}),
                countCol(L.cols.sources, 'hosts', 'hosts'),
                lastCol()
            ]
        },
        {
            id: 'countries', tabs: ['destinations', 'sources'], tabLabels: {get sources() { return L.tabs.inbound; }}, menuQuery: () => 'action:deny', menuPage: 'forward',
            columns: by => [
                col(L.cols.country, 'country', {
                    cell: r => [h('span', {class: 'flag-icon flag-icon-' + String(r.country).toLowerCase() + ' sd-flag', 'aria-hidden': 'true'}),
                                by === 'destinations'
                                    ? drillLink(countryName(r.country), 'forward', r.drill, L.text.show_sessions)
                                    : drillLink(countryName(r.country), 'top', r.drill, L.text.show_sessions, {d: 'src', m: 'count', k: 'all'})],
                    csv: r => r.country + ' ' + countryName(r.country), main: true}),
                countCol(L.cols.total, 'count', null, {bar: true}),
                countCol(L.cols.denied, 'denied', null),
                by === 'destinations' ? col(L.cols.security, 'security', {num: true,
                    cell: r => r.security ? drillLink(num(r.security), 'security', r.drill_security, L.text.show_security) : '0'}) : null,
                countCol(L.cols.sources, 'hosts', null, {cell: r => r.hosts === null ? '' : num(r.hosts)}),
                lastCol({sort: null})
            ].filter(Boolean)
        },
        {
            /* Geo Blocking: blocked connections per country (flag) or per profile */
            id: 'geo', tabs: ['countries', 'profiles'], menuQuery: () => 'category:geoip',
            columns: by => by === 'countries' ? [
                col(L.cols.country, 'name', {
                    cell: r => [h('span', {class: 'flag-icon flag-icon-' + String(r.name).toLowerCase() + ' sd-flag', 'aria-hidden': 'true'}),
                                drillLink(countryName(r.name), 'security', r.drill, L.text.show_security)],
                    csv: r => r.name + ' ' + countryName(r.name), main: true}),
                countCol(L.actions.blocked, 'count', 'count', {bar: true}),
                countCol(L.cols.inbound, 'inbound', null, {opt: true}),
                col(L.cols.profiles, 'profiles', {clip: true, opt: true}),
                countCol(L.cols.sources, 'hosts', 'hosts', {opt: true}),
                lastCol()
            ] : [
                col(L.cols.profile, 'name', {cell: r => drillLink(r.name, 'security', r.drill, L.text.show_security), main: true}),
                countCol(L.actions.blocked, 'count', 'count', {bar: true}),
                countCol(L.cols.countries, 'countries', null),
                countCol(L.cols.sources, 'hosts', 'hosts', {opt: true}),
                lastCol()
            ]
        },
        {id: 'sdwan', render: renderSdwan, menuQuery: () => 'category:sdwan', menuPage: 'events'}
    ];

    /* -- requests */

    function request(widget, extra) {
        return new Promise(resolve => {
            const payload = Object.assign({widget: widget, range: state.range, now: String(state.now)}, extra || {});
            $.ajax({
                url: API, type: 'POST', dataType: 'json', contentType: 'application/json',
                data: JSON.stringify(payload), timeout: 60000
            }).done(data => resolve(decode(data))).fail(() => resolve({status: 'error', message: L.text.error}));
        });
    }

    function widgetRequest(def) {
        const extra = {};
        if (def.tabs) {
            extra.by = state.by[def.id] || def.tabs[0];
        }
        if (state.sort[def.id]) {
            extra.sort = state.sort[def.id];
        }
        return request(def.id, extra);
    }

    async function pool(jobs) {
        const queue = jobs.slice();
        const workers = Array.from({length: PARALLEL}, async () => {
            while (queue.length) {
                await queue.shift()();
            }
        });
        await Promise.all(workers);
    }

    /* -- KPI tiles */

    const ALL_BLOCK = 'action:block,authfail,ovrfail,drop';
    const KPIS = [
        {id: 'blocked', page: 'security', q: ALL_BLOCK, icon: 'fa-shield'},
        {id: 'ips', page: 'security', q: 'category:ips ' + ALL_BLOCK, icon: 'fa-bolt'},
        {id: 'av', page: 'security', q: 'category:av ' + ALL_BLOCK, icon: 'fa-bug'},
        {id: 'filefilter', page: 'security', q: 'category:filefilter ' + ALL_BLOCK, icon: 'fa-file-o'},
        {id: 'webfilter', page: 'security', q: 'category:webfilter ' + ALL_BLOCK, icon: 'fa-globe'},
        {id: 'dnsfilter', page: 'security', q: 'category:dnsfilter,dnsbl ' + ALL_BLOCK, icon: 'fa-tags'},
        {id: 'app', page: 'security', q: 'category:app ' + ALL_BLOCK, icon: 'fa-th-large'},
        {id: 'ssl', page: 'security', q: 'category:ssl ' + ALL_BLOCK, icon: 'fa-lock'},
        {id: 'geoip', page: 'security', q: 'category:geoip ' + ALL_BLOCK, icon: 'fa-flag'},
        {id: 'feeds', anchor: 'feeds', icon: 'fa-rss'},
        {id: 'monitored', page: 'security', q: 'action:monitor,alert', icon: 'fa-eye'}
    ];

    function renderKpis(data) {
        const root = document.getElementById('sd-kpis');
        root.replaceChildren();
        if (failed(data) || !data.tiles) {
            root.append(h('div', {class: 'sd-error'}, (data && data.message) || L.text.error));
            return;
        }
        KPIS.forEach(kpi => {
            const tile = data.tiles[kpi.id] || {value: 0, previous: 0};
            let delta;
            if (kpi.id === 'feeds' && !tile.configured) {
                delta = h('span', {class: 'sd-delta sd-muted'}, L.text.feeds_unused_short);
            } else if (!tile.previous) {
                delta = h('span', {class: 'sd-delta sd-muted'}, tile.value ? L.text.no_previous : '');
            } else if (tile.value === tile.previous) {
                delta = h('span', {class: 'sd-delta sd-muted'}, L.text.unchanged + ' ' + L.previous[state.range]);
            } else {
                const pct = Math.round(100 * (tile.value - tile.previous) / tile.previous);
                const up = tile.value > tile.previous;
                delta = h('span', {class: 'sd-delta ' + (up ? 'sd-delta-bad' : 'sd-delta-good'),
                                   title: num(tile.previous) + ' ' + L.previous[state.range]},
                    h('i', {class: 'fa ' + (up ? 'fa-arrow-up' : 'fa-arrow-down'), 'aria-hidden': 'true'}),
                    ' ' + (Math.abs(pct) > 999 ? '>999' : Math.abs(pct)) + '% ', h('span', {class: 'sd-muted'}, L.previous[state.range]));
            }
            const href = kpi.anchor ? '#' : reportUrl(kpi.page, kpi.q);
            const tileNode = h('a', {
                class: 'sd-kpi' + (tile.value ? '' : ' sd-kpi-zero'),
                href: href, title: kpi.anchor ? '' : L.text.show_logs,
                onclick: kpi.anchor ? (e => {
                    e.preventDefault();
                    const target = document.getElementById('sd-w-' + kpi.anchor);
                    if (target) {
                        target.scrollIntoView({behavior: 'smooth', block: 'start'});
                    }
                }) : null
            },
                h('div', {class: 'sd-kpi-label'}, h('i', {class: 'fa fa-fw ' + kpi.icon, 'aria-hidden': 'true'}), ' ', L.kpi[kpi.id]),
                h('div', {class: 'sd-kpi-main'}, h('span', {class: 'sd-kpi-value', title: num(tile.value)}, compact(tile.value)),
                    tile.trend ? sparkline(tile.trend, 64, 22) : null),
                h('div', {class: 'sd-kpi-foot'}, delta)
            );
            root.append(tileNode);
        });
        const win = data.window;
        state.window = win;
        const text = L.range_long[state.range] + ' · ' + fmt(L.text.window, dateTime(win.from), dateTime(win.to));
        document.getElementById('sd-period').textContent = text;
        document.getElementById('sd-print-period').textContent = L.text.period + ': ' + fmt(L.text.window, dateTime(win.from), dateTime(win.to))
            + ' · ' + fmt(L.text.generated, dateTime(Date.now() / 1000, true));
    }

    /* -- widget frames */

    function card(id, opts) {
        const tabs = opts.tabs ? h('div', {class: 'sd-tabs', role: 'tablist'}, opts.tabs.map(by => h('button', {
            type: 'button', role: 'tab', class: 'sd-tab', 'data-by': by,
            'aria-selected': (state.by[id] || opts.tabs[0]) === by ? 'true' : 'false',
            onclick: () => {
                state.by[id] = by;
                delete state.sort[id];
                saveState();
                card.querySelectorAll('.sd-tab').forEach(t => t.setAttribute('aria-selected', t.dataset.by === by ? 'true' : 'false'));
                loadWidget(opts.def);
            }
        }, (opts.tabLabels && opts.tabLabels[by]) || L.tabs[by]))) : null;
        const menuItems = [
            h('li', {}, h('a', {href: '#', onclick: e => { e.preventDefault(); downloadCsv([id]); }},
                h('i', {class: 'fa fa-download fa-fw'}), ' ', L.text.csv))
        ];
        if (opts.menuQuery) {
            menuItems.push(h('li', {}, h('a', {class: 'sd-menu-logs', href: reportUrl(opts.menuPage || 'security', opts.menuQuery())},
                h('i', {class: 'fa fa-list fa-fw'}), ' ', L.text.open_logs)));
        }
        if (opts.tableToggle) {
            menuItems.push(h('li', {}, h('a', {href: '#', class: 'sd-toggle-table', onclick: e => {
                e.preventDefault();
                state.tableView[id] = !state.tableView[id];
                renderTimeline(state.data.timeline);
            }}, h('i', {class: 'fa fa-table fa-fw'}), ' ', L.text.show_table)));
        }
        const card = h('section', {class: 'sd-card' + (opts.span === 2 ? ' sd-span-2' : '') + (opts.span === 'full' ? ' sd-span-full' : ''),
                                   id: 'sd-w-' + id, 'aria-labelledby': 'sd-t-' + id},
            h('header', {class: 'sd-card-head'},
                h('h2', {class: 'sd-card-title', id: 'sd-t-' + id}, L.titles[id],
                    L.subtitles[id] ? h('span', {class: 'sd-card-sub'}, ' ' + L.subtitles[id]) : null),
                tabs,
                h('span', {class: 'sd-card-spin', 'aria-hidden': 'true'}, h('i', {class: 'fa fa-spinner fa-spin'})),
                h('div', {class: 'btn-group sd-card-menu'},
                    h('button', {type: 'button', class: 'btn btn-default btn-xs dropdown-toggle', 'data-toggle': 'dropdown',
                                 'aria-haspopup': 'true', 'aria-expanded': 'false', title: L.text.menu, 'aria-label': L.text.menu},
                        h('i', {class: 'fa fa-bars'}), ' ', h('span', {class: 'caret'})),
                    h('ul', {class: 'dropdown-menu dropdown-menu-right'}, menuItems))),
            h('div', {class: 'sd-card-body'}, h('div', {class: 'sd-empty sd-loading'}, L.text.loading)));
        return card;
    }

    function setBusy(id, busy) {
        const node = document.getElementById('sd-w-' + id);
        if (node) {
            node.classList.toggle('sd-busy', busy);
        }
    }

    function body(id) {
        return document.querySelector('#sd-w-' + id + ' .sd-card-body');
    }

    function emptyState(id, data) {
        if (data && data.status === 'nodb') {
            return h('div', {class: 'sd-empty'}, h('i', {class: 'fa fa-database'}), h('div', {}, L.text.nodb));
        }
        if (!data || data.status === 'error') {
            return h('div', {class: 'sd-empty sd-error'}, h('i', {class: 'fa fa-exclamation-triangle'}),
                h('div', {}, (data && data.message) || L.text.error));
        }
        return h('div', {class: 'sd-empty'}, h('i', {class: 'fa fa-check-circle-o'}), h('div', {}, L.empty[id]));
    }

    /* -- tables */

    function renderTable(def, data) {
        const target = body(def.id);
        if (failed(data) || !data.rows || !data.rows.length) {
            target.replaceChildren(emptyState(def.id, data));
            return;
        }
        const by = data.by || (def.tabs ? def.tabs[0] : null);
        const columns = def.columns(by);
        const maxima = {};
        columns.filter(c => c.bar).forEach(c => { maxima[c.key] = Math.max(...data.rows.map(r => r[c.key] || 0)); });
        const current = data.sort;
        const thead = h('thead', {}, h('tr', {}, columns.map(c => {
            const content = c.sort ? h('button', {
                type: 'button', class: 'sd-sort' + (current === c.sort ? ' sd-sorted' : ''), title: fmt(L.text.sort_by, c.label),
                onclick: () => {
                    state.sort[def.id] = c.sort;
                    saveState();
                    loadWidget(def);
                }
            }, c.label, current === c.sort ? h('i', {class: 'fa fa-caret-down', 'aria-hidden': 'true'}) : null) : c.label;
            return h('th', {class: colClass(c), scope: 'col', title: c.title || null,
                            'aria-sort': current === c.sort && c.sort ? 'descending' : null}, content);
        })));
        const tbody = h('tbody', {}, data.rows.map(r => h('tr', {}, columns.map(c => {
            let content;
            if (c.bar) {
                content = barCell(r[c.key] || 0, maxima[c.key], c.cell ? c.cell(r) : undefined);
            } else if (c.cell) {
                content = c.cell(r);
            } else if (c.num) {
                content = num(r[c.key]);
            } else {
                content = r[c.key] === null || r[c.key] === undefined ? '' : String(r[c.key]);
            }
            return h('td', {class: colClass(c), title: c.clip && typeof content === 'string' ? content : null}, content);
        }))));
        if (data.internal) {
            /* loopback / proxy inspection hop addresses: one row, hidden by default */
            const shown = !!state.showInternal[def.id];
            if (shown) {
                const rec = Object.assign({}, data.internal, {name: L.text.internal, peers: null, trend: null});
                tbody.append(h('tr', {class: 'sd-row-internal'}, columns.map((c, i) => {
                    let content = '';
                    if (i === 0) {
                        content = drillLink(L.text.internal, 'security', rec.drill);
                    } else if (c.key === 'engines') {
                        content = engineDots(rec.engines);
                    } else if (c.key === 'last') {
                        content = timeCell(rec.last);
                    } else if (c.num && rec[c.key] !== null && rec[c.key] !== undefined) {
                        content = num(rec[c.key]);
                    }
                    return h('td', {class: colClass(c)}, content);
                })));
            }
            target.replaceChildren(h('div', {class: 'sd-table-wrap'}, h('table', {class: 'sd-table'}, thead, tbody)),
                h('div', {class: 'sd-foot-note'}, fmt(L.text.internal_note, num(data.internal.count)), ' ',
                    h('a', {href: '#', onclick: e => {
                        e.preventDefault();
                        state.showInternal[def.id] = !shown;
                        renderTable(def, data);
                    }}, shown ? L.text.hide : L.text.show)));
            return;
        }
        target.replaceChildren(h('div', {class: 'sd-table-wrap'}, h('table', {class: 'sd-table'}, thead, tbody)));
    }

    /* -- IPS by signature severity */

    function renderIpsSeverity(def, data) {
        const target = body(def.id);
        if (failed(data) || !data.rows || !data.rows.reduce((sum, r) => sum + r.count, 0)) {
            target.replaceChildren(emptyState(def.id, data));
            return;
        }
        const max = Math.max(...data.rows.map(r => r.count));
        const rows = data.rows.map(r => h('tr', {},
            h('td', {class: 'sd-main'}, r.count ? h('a', {class: 'sd-link-plain', href: reportUrl('security', r.drill),
                                                         title: L.text.show_logs}, severityBadge(r.severity)) : severityBadge(r.severity)),
            h('td', {class: 'sd-num'}, barCell(r.count, max, num(r.count), 'sd-bar-level-' + r.severity)),
            h('td', {class: 'sd-num'}, num(r.blocked)),
            h('td', {class: 'sd-num'}, num(r.monitored)),
            h('td', {class: 'sd-num sd-opt'}, num(r.signatures)),
            h('td', {class: 'sd-num'}, num(r.hosts)),
            h('td', {}, timeCell(r.last))));
        target.replaceChildren(
            h('div', {class: 'sd-table-wrap'}, h('table', {class: 'sd-table'},
                h('thead', {}, h('tr', {},
                    h('th', {class: 'sd-main', title: L.text.severity_hint}, L.cols.severity),
                    h('th', {class: 'sd-num'}, L.cols.events), h('th', {class: 'sd-num'}, L.actions.blocked),
                    h('th', {class: 'sd-num'}, L.actions.monitored), h('th', {class: 'sd-num sd-opt'}, L.cols.signatures),
                    h('th', {class: 'sd-num'}, L.cols.sources), h('th', {}, L.cols.last))),
                h('tbody', {}, rows))));
    }

    /* -- events per engine and action */

    const ACTION_GROUPS = {
        blocked: 'block,authfail,ovrfail,drop', monitored: 'monitor,alert', warned: 'warn,auth',
        authenticated: 'authenticated,override,proceed', allowed: 'allow,allowed,exempt,pass'
    };

    function renderEngines(def, data) {
        const target = body(def.id);
        if (failed(data) || !data.rows) {
            target.replaceChildren(emptyState(def.id, data));
            return;
        }
        const groups = Object.keys(ACTION_GROUPS);
        const max = Math.max(1, ...data.rows.map(r => r.count));
        const countLink = (r, group) => {
            const value = r[group] || 0;
            if (!value) {
                return h('span', {class: 'sd-muted'}, '0');
            }
            if (r.engine === 'feeds') {
                return drillLink(num(value), 'forward', r.drill, L.text.show_sessions);
            }
            return drillLink(num(value), 'security', r.drill + ' action:' + ACTION_GROUPS[group]);
        };
        const rows = data.rows.map(r => h('tr', {class: r.count ? '' : 'sd-row-idle'},
            h('td', {class: 'sd-main'}, r.count
                ? drillLink(engineTag(r.engine), r.page, r.drill, r.engine === 'feeds' ? L.text.show_sessions : L.text.show_logs)
                : engineTag(r.engine),
                r.engine === 'feeds' && !r.configured ? h('div', {class: 'sd-code'}, L.text.feeds_unused) : null),
            groups.map(g => h('td', {class: 'sd-num' + (g === 'blocked' || g === 'monitored' ? '' : ' sd-opt')}, countLink(r, g))),
            h('td', {class: 'sd-num'}, barCell(r.count, max, num(r.count))),
            h('td', {class: 'sd-num sd-opt'}, num(r.sources)),
            h('td', {}, timeCell(r.last))));
        target.replaceChildren(h('div', {class: 'sd-table-wrap'}, h('table', {class: 'sd-table'},
            h('thead', {}, h('tr', {}, h('th', {class: 'sd-main'}, L.cols.engine),
                groups.map(g => h('th', {class: 'sd-num' + (g === 'blocked' || g === 'monitored' ? '' : ' sd-opt'),
                                         title: L.action_hints[g]}, L.actions[g])),
                h('th', {class: 'sd-num'}, L.cols.total), h('th', {class: 'sd-num sd-opt'}, L.cols.sources),
                h('th', {}, L.cols.last))),
            h('tbody', {}, rows))));
    }

    function renderFeeds(def, data) {
        if (data && !failed(data) && data.configured === false) {
            body(def.id).replaceChildren(h('div', {class: 'sd-empty'}, h('i', {class: 'fa fa-rss'}),
                h('div', {}, L.text.feeds_unused), h('a', {href: '/ui/policy_threat/feeds'}, L.text.feeds_page)));
            return;
        }
        renderTable(def, data);
    }

    /* -- SD-WAN */

    function renderSdwan(def, data) {
        const target = body(def.id);
        if (failed(data) || !data.members || (!data.members.length && !data.latest.length)) {
            target.replaceChildren(emptyState(def.id, data));
            return;
        }
        const members = h('table', {class: 'sd-table'},
            h('thead', {}, h('tr', {},
                h('th', {class: 'sd-main'}, L.cols.member), h('th', {class: 'sd-num'}, L.sdwan.dead),
                h('th', {class: 'sd-num'}, L.sdwan.alive), h('th', {class: 'sd-num'}, L.sdwan.missed),
                h('th', {class: 'sd-num'}, L.sdwan.met), h('th', {}, L.cols.last))),
            h('tbody', {}, data.members.map(m => h('tr', {},
                h('td', {class: 'sd-main'}, h('a', {class: 'sd-link', href: reportUrl('events', 'category:sdwan message~' + quote(m.interface)),
                                                    title: L.text.events_page}, m.interface)),
                h('td', {class: 'sd-num'}, h('span', {class: m.dead ? 'sd-strong' : ''}, num(m.dead))),
                h('td', {class: 'sd-num'}, num(m.alive)), h('td', {class: 'sd-num'}, num(m.missed)),
                h('td', {class: 'sd-num'}, num(m.met)), h('td', {}, timeCell(m.last))))));
        const counts = data.counts || {};
        const summary = h('div', {class: 'sd-chips'}, ['member_change', 'default_route'].map(k =>
            h('span', {class: 'sd-chip'}, L.sdwan[k] + ': ', h('strong', {}, num(counts[k] || 0)))));
        const latest = data.latest.length ? h('ul', {class: 'sd-events'}, data.latest.map(e => h('li', {},
            h('span', {class: 'sd-time', title: dateTime(e.time, true)}, ago(e.time)), ' ',
            h('span', {class: 'sd-event-text'}, e.message)))) : null;
        target.replaceChildren(...[h('div', {class: 'sd-table-wrap'}, members), summary, latest].filter(Boolean));
    }

    function quote(value) {
        value = String(value);
        return value === '' || /[\s,"\\]/.test(value) ? '"' + value.replace(/(["\\])/g, '\\$1') + '"' : value;
    }

    /* -- trend chart */

    function timeLabel(epoch) {
        const d = new Date(epoch * 1000);
        if (state.range === '7d') {
            return d.toLocaleDateString(undefined, {weekday: 'short', day: 'numeric'}) + ' ' +
                d.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit'});
        }
        return d.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit',
                                                second: state.range === '5m' ? '2-digit' : undefined});
    }

    function renderTimeline(data) {
        const target = body('timeline');
        if (state.chart) {
            state.chart.destroy();
            state.chart = null;
        }
        const total = data && data.series ? data.series.reduce((s, x) => s + x.total, 0) : 0;
        const toggle = document.querySelector('#sd-w-timeline .sd-toggle-table');
        if (toggle) {
            toggle.lastChild.textContent = ' ' + (state.tableView.timeline ? L.text.show_chart : L.text.show_table);
        }
        if (failed(data) || !data.series || !total) {
            target.replaceChildren(emptyState('timeline', data));
            return;
        }
        const legend = h('div', {class: 'sd-legend', role: 'list'}, data.series.filter(s => s.total).map(s => h('button', {
            type: 'button', role: 'listitem', class: 'sd-legend-item' + (state.hidden[s.engine] ? ' sd-legend-off' : ''),
            title: L.text.hide_series, 'aria-pressed': state.hidden[s.engine] ? 'false' : 'true',
            onclick: () => {
                state.hidden[s.engine] = !state.hidden[s.engine];
                renderTimeline(state.data.timeline);
            }
        }, h('span', {class: 'sd-swatch', style: {'--c': engineColor(s.engine)}}), L.engines[s.engine], ' ',
            h('span', {class: 'sd-legend-value'}, num(s.total)))));
        if (state.tableView.timeline) {
            const series = data.series.filter(s => s.total);
            const table = h('table', {class: 'sd-table'},
                h('thead', {}, h('tr', {}, h('th', {}, L.cols.time), series.map(s => h('th', {class: 'sd-num'}, L.engines[s.engine])),
                    h('th', {class: 'sd-num'}, L.cols.total))),
                h('tbody', {}, data.buckets.map((b, i) => h('tr', {}, h('td', {}, dateTime(b)),
                    series.map(s => h('td', {class: 'sd-num'}, num(s.counts[i]))),
                    h('td', {class: 'sd-num'}, num(series.reduce((sum, s) => sum + s.counts[i], 0)))))));
            target.replaceChildren(legend, h('div', {class: 'sd-table-wrap sd-scroll'}, table));
            return;
        }
        const canvas = h('canvas', {role: 'img', 'aria-label': L.titles.timeline + ': ' + fmt(L.text.all_events, num(total))});
        target.replaceChildren(legend, h('div', {class: 'sd-chart'}, canvas));
        const ink2 = cssVar('--sd-ink2'), grid = cssVar('--sd-grid'), surface = cssVar('--sd-surface'), axis = cssVar('--sd-axis');
        state.chart = new Chart(canvas, {
            type: 'bar',
            data: {
                labels: data.buckets.map(timeLabel),
                datasets: data.series.filter(s => s.total).map(s => ({
                    label: L.engines[s.engine], data: s.counts, backgroundColor: engineColor(s.engine),
                    hoverBackgroundColor: engineColor(s.engine), borderColor: surface,
                    borderWidth: {top: 2, left: 0, right: 0, bottom: 0}, borderRadius: 4, borderSkipped: 'start',
                    maxBarThickness: 24, categoryPercentage: 0.8, barPercentage: 0.9, hidden: !!state.hidden[s.engine],
                    engine: s.engine
                }))
            },
            options: {
                responsive: true, maintainAspectRatio: false, animation: false,
                interaction: {mode: 'index', intersect: false},
                scales: {
                    x: {stacked: true, grid: {display: false}, border: {color: axis},
                        ticks: {color: ink2, maxRotation: 0, autoSkip: true, autoSkipPadding: 16}},
                    y: {stacked: true, beginAtZero: true, grid: {color: grid}, border: {display: false},
                        ticks: {color: ink2, precision: 0, maxTicksLimit: 5, callback: v => compact(v)}}
                },
                plugins: {
                    legend: {display: false},
                    tooltip: {
                        filter: item => item.raw > 0, itemSort: (a, b) => b.raw - a.raw,
                        callbacks: {
                            title: items => items.length ? dateTime(data.buckets[items[0].dataIndex]) : '',
                            label: item => ' ' + item.dataset.label + ': ' + num(item.raw),
                            footer: items => items.length ? L.cols.total + ': ' +
                                num(items.reduce((s, i) => s + i.raw, 0)) + ' · ' +
                                fmt(L.text.blocked_of, num(data.blocked[items[0].dataIndex])) : ''
                        }
                    }
                },
                onClick: (event, elements) => {
                    if (!elements.length) {
                        return;
                    }
                    const el = elements.find(e => e.datasetIndex !== undefined) || elements[0];
                    const engine = state.chart.data.datasets[el.datasetIndex].engine;
                    const from = data.buckets[el.index];
                    const q = 'category:' + (engine === 'dnsfilter' ? 'dnsfilter,dnsbl' : engine) +
                        ' time>' + Math.floor(from) + ' time<' + Math.floor(from + data.window.bucket);
                    window.location.href = reportUrl('security', q, {t: 'all'});
                }
            }
        });
    }

    /* -- loading */

    async function loadWidget(def) {
        const generation = state.generation;
        setBusy(def.id, true);
        const data = await widgetRequest(def);
        if (generation !== state.generation) {
            return;
        }
        setBusy(def.id, false);
        state.data[def.id] = data;
        if (data && data.status === 'nodb') {
            state.nodb = true;
            showBanner();
        }
        if (def.id === 'timeline') {
            renderTimeline(data);
        } else if (def.render) {
            def.render(def, data);
        } else {
            renderTable(def, data);
        }
    }

    function showBanner() {
        const banner = document.getElementById('sd-banner');
        banner.replaceChildren(h('i', {class: 'fa fa-info-circle'}), ' ', L.text.nodb, ' ',
            h('a', {href: '/ui/policy_report/settings'}, L.text.settings));
        banner.style.display = state.nodb ? '' : 'none';
    }

    async function refreshAll() {
        state.generation++;
        const generation = state.generation;
        state.now = Math.floor(Date.now() / 1000);
        state.nodb = false;
        showBanner();
        $('#sd-refresh i').addClass('fa-spin');
        const jobs = [
            async () => {
                const data = await request('kpi');
                if (generation === state.generation) {
                    state.data.kpi = data;
                    if (data && data.status === 'nodb') {
                        state.nodb = true;
                        showBanner();
                    }
                    renderKpis(data);
                }
            },
            () => loadWidget({id: 'timeline'})
        ].concat(WIDGETS.map(def => () => loadWidget(def)));
        await pool(jobs);
        if (generation === state.generation) {
            $('#sd-refresh i').removeClass('fa-spin');
            document.getElementById('sd-updated').textContent = fmt(L.text.updated, new Date().toLocaleTimeString());
        }
    }

    function schedule() {
        if (state.timer) {
            clearInterval(state.timer);
            state.timer = null;
        }
        if (state.auto > 0) {
            state.timer = setInterval(() => {
                if (!document.hidden && !$('.sd-root .dropdown-menu:visible').length) {
                    refreshAll();
                }
            }, state.auto * 1000);
        }
    }

    /* -- export */

    function csvValue(value) {
        value = value === null || value === undefined ? '' : String(value);
        /* spreadsheet formula injection: prefix values starting with a formula character */
        if (/^[=+\-@\t\r]/.test(value)) {
            value = "'" + value;
        }
        return /[",\n\r;]/.test(value) ? '"' + value.replace(/"/g, '""') + '"' : value;
    }

    function widgetCsvRows(id) {
        const data = state.data[id];
        if (failed(data)) {
            return null;
        }
        if (id === 'kpi') {
            return [['', L.text.total, L.text.previous_period]].concat(KPIS.map(k => [L.kpi[k.id],
                (data.tiles[k.id] || {}).value, (data.tiles[k.id] || {}).previous]));
        }
        if (id === 'timeline') {
            const series = data.series || [];
            return [[L.cols.time].concat(series.map(s => L.engines[s.engine]))].concat(
                (data.buckets || []).map((b, i) => [dateTime(b)].concat(series.map(s => s.counts[i]))));
        }
        if (id === 'ips' && data.by === 'severity') {
            return [[L.cols.severity, L.cols.events, L.actions.blocked, L.actions.monitored, L.cols.signatures, L.cols.sources]]
                .concat(data.rows.map(r => [L.severities[r.severity], r.count, r.blocked, r.monitored, r.signatures, r.hosts]));
        }
        if (id === 'engines') {
            const groups = Object.keys(ACTION_GROUPS);
            return [[L.cols.engine].concat(groups.map(g => L.actions[g]), [L.cols.total, L.cols.sources])].concat(
                data.rows.map(r => [L.engines[r.engine] || r.engine].concat(groups.map(g => r[g] || 0), [r.count, r.sources])));
        }
        if (id === 'sdwan') {
            return [[L.cols.member, L.sdwan.dead, L.sdwan.alive, L.sdwan.missed, L.sdwan.met]].concat(
                (data.members || []).map(m => [m.interface, m.dead, m.alive, m.missed, m.met]));
        }
        const def = WIDGETS.find(w => w.id === id);
        const columns = def.columns(data.by).filter(c => c.csv !== null);
        const header = columns.map(c => c.label).concat((def.csvExtra || []).map(e => e[0]));
        return [header].concat((data.rows || []).map(r => columns.map(c => c.csv ? c.csv(r) : r[c.key])
            .concat((def.csvExtra || []).map(e => r[e[1]]))));
    }

    function downloadCsv(ids) {
        const lines = [];
        ids.forEach(id => {
            const rows = widgetCsvRows(id);
            if (!rows) {
                return;
            }
            if (ids.length > 1) {
                const data = state.data[id];
                lines.push(csvValue((L.titles[id] || L.text.report) + (data && data.by ? ' - ' + L.tabs[data.by] : '')));
            }
            rows.forEach(row => lines.push(row.map(csvValue).join(',')));
            if (ids.length > 1) {
                lines.push('');
            }
        });
        const win = state.window || {};
        const head = [csvValue(L.text.report), csvValue(L.range_long[state.range]),
                      csvValue(win.from ? fmt(L.text.window, dateTime(win.from), dateTime(win.to)) : '')].join(',');
        const blob = new Blob(['\ufeff' + head + '\n\n' + lines.join('\n') + '\n'], {type: 'text/csv;charset=utf-8'});
        const stamp = new Date().toISOString().slice(0, 16).replace(/[-:T]/g, '');
        const link = h('a', {href: URL.createObjectURL(blob),
                             download: 'security-' + (ids.length > 1 ? 'report' : ids[0]) + '-' + state.range + '-' + stamp + '.csv'});
        document.body.append(link);
        link.click();
        setTimeout(() => { URL.revokeObjectURL(link.href); link.remove(); }, 1000);
    }

    /* -- state */

    function saveState() {
        try {
            localStorage.setItem(STORE, JSON.stringify({range: state.range, auto: state.auto, by: state.by, sort: state.sort}));
        } catch (e) { /* private mode */ }
        history.replaceState(null, '', '#t=' + state.range);
    }

    function loadState() {
        try {
            const saved = JSON.parse(localStorage.getItem(STORE) || '{}');
            if (RANGES.includes(saved.range)) {
                state.range = saved.range;
            }
            if (AUTO.includes(saved.auto)) {
                state.auto = saved.auto;
            }
            state.by = saved.by && typeof saved.by === 'object' ? saved.by : {};
            state.sort = saved.sort && typeof saved.sort === 'object' ? saved.sort : {};
        } catch (e) { /* ignore */ }
        const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
        if (RANGES.includes(hash.get('t'))) {
            state.range = hash.get('t');
        }
    }

    function renderToolbar() {
        const ranges = document.getElementById('sd-ranges');
        ranges.replaceChildren(...RANGES.map(r => h('button', {
            type: 'button', class: 'btn btn-default' + (r === state.range ? ' active' : ''), 'aria-pressed': r === state.range ? 'true' : 'false',
            onclick: () => {
                if (state.range !== r) {
                    state.range = r;
                    saveState();
                    renderToolbar();
                    document.querySelectorAll('.sd-menu-logs').forEach(a => {
                        a.href = a.href.replace(/([#&])t=[^&]*/, '$1t=' + r);
                    });
                    refreshAll();
                }
            }
        }, L.ranges[r])));
        const autoLabel = v => v === 0 ? L.text.off : v === 30 ? L.text.s30 : v === 60 ? L.text.m1 : L.text.m5;
        document.getElementById('sd-auto-label').textContent = state.auto ? autoLabel(state.auto) : L.text.auto + ': ' + L.text.off;
        document.getElementById('sd-auto').replaceChildren(...AUTO.map(v => h('li', {class: v === state.auto ? 'active' : ''},
            h('a', {href: '#', onclick: e => {
                e.preventDefault();
                state.auto = v;
                saveState();
                renderToolbar();
                schedule();
            }}, v === 0 ? L.text.off : fmt(L.text.every, autoLabel(v))))));
    }

    function init(labels) {
        /* lang._() output is HTML escaped ("&amp;"), labels are inserted as text */
        L = decode(labels);
        loadState();
        const root = document.getElementById('sd-root');
        root.classList.toggle('sd-dark', isDark());
        renderToolbar();
        const grid = document.getElementById('sd-grid');
        grid.append(card('timeline', {span: 'full', tableToggle: true, menuQuery: () => ''}));
        WIDGETS.forEach(def => grid.append(card(def.id, Object.assign({def: def}, def))));
        $('#sd-refresh').on('click', () => refreshAll());
        $('#sd-print').on('click', e => {
            e.preventDefault();
            window.print();
        });
        $('#sd-csv-all').on('click', e => {
            e.preventDefault();
            downloadCsv(['kpi', 'timeline'].concat(WIDGETS.map(w => w.id)));
        });
        document.addEventListener('visibilitychange', () => {
            /* catch up after the tab was in the background for longer than the refresh interval */
            if (!document.hidden && state.auto && state.now && Date.now() / 1000 - state.now > state.auto) {
                refreshAll();
            }
        });
        window.addEventListener('hashchange', () => {
            const t = new URLSearchParams(window.location.hash.replace(/^#/, '')).get('t');
            if (RANGES.includes(t) && t !== state.range) {
                state.range = t;
                renderToolbar();
                refreshAll();
            }
        });
        saveState();
        schedule();
        refreshAll();
    }

    return {init: init};
})();
