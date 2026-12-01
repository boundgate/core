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
 * WiFi Controller pages (SSIDs, AP Profiles, Managed APs, Dashboard > WiFi Clients): shared helpers and three
 * editor widgets for OSPolicy.Form:
 *   wifichips    multiple choice as toggle chips (bands, SSIDs of an access point), value = list
 *   wifichannel  channel: [Profile] / Auto / Manual + channel chips of the band. field.band ('2g', '5g', '6g'),
 *                field.inherit (AP override: '' = AP profile), field.channelsField (hidden list field of the channels
 *                the automatic selection may use, profile only). Value '' | 'auto' | channel number.
 *   wifipower    transmit power: [Profile] / Auto / Specify + dBm. field.inherit as above. Value '' | 'auto' | dBm.
 * Load after ospolicy_form.js / ospolicy_list.js. All text enters the DOM as text nodes.
 */
(function (window) {
    'use strict';
    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const W = OSP.Wifi = OSP.Wifi || {};

    const s = W.i18n = Object.assign({
        profile: 'AP profile', auto: 'Auto', manual: 'Manual', specify: 'Specify', dbm: 'dBm',
        anyChannel: 'All channels of the country', autoHelp: 'Channels the automatic selection may use; none selected: all.',
        online: 'Online', offline: 'Offline', unknown: 'Unknown', disabled: 'Not managed', radioOff: 'Off',
        clients: '%s clients', client: '1 client', channel: 'ch %s',
        selectAll: 'All', clear: 'Clear', presets: 'Presets', nonOverlapping: 'Three channels (1, 6, 11)', fourChannels: 'Four channels (1, 5, 9, 13)', noDfs: 'Without DFS',
        psc: 'Preferred scanning channels', dfsTitle: 'DFS: radar detection, the access point listens for a minute before using it',
        indoorTitle: 'indoor only', notAllowed: 'Not allowed in this country, click to remove',
        notAllowedList: 'Not allowed in this country: %s. Remove them or choose another country.',
        modeAuto: 'No channel selected: the access point picks one at start.',
        modeFixed: 'One channel: every access point of the profile uses channel %s.',
        modePlanned: '%s channels: channel planning gives neighbouring access points different channels from this list.',
        planned: 'assigned by channel planning'
    }, W.i18n || {});

    W.setI18n = function (strings) {
        Object.keys(strings || {}).forEach((k) => { s[k] = util.decodeEntities(String(strings[k])); });
    };

    W.BANDS = {'2g': '2.4 GHz', '5g': '5 GHz', '6g': '6 GHz'};
    /* channels offered per band (the country decides which ones the access point may really use) */
    W.CHANNELS = {
        '2g': [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        '5g': [36, 40, 44, 48, 52, 56, 60, 64, 100, 104, 108, 112, 116, 120, 124, 128, 132, 136, 140, 144, 149, 153, 157, 161, 165],
        /* 6 GHz preferred scanning channels */
        '6g': [5, 21, 37, 53, 69, 85, 101, 117, 133, 149, 165, 181, 197, 213, 229]
    };

    W.fmt = function (text, value) {
        return String(text).replace('%s', value);
    };

    /** status dot + text: kind up | down | off | unknown */
    W.statusChip = function (kind, text, title) {
        return el('span', {class: 'wifi-chip wifi-chip--' + kind, title: title || text}, [
            el('span', {class: 'wifi-dot', 'aria-hidden': 'true'}), el('span', {text: text})
        ]);
    };

    W.apStatus = function (row) {
        if (String(row.enabled) === '0') {
            return {kind: 'off', text: s.disabled};
        }
        if (row.online === '1') {
            return {kind: 'up', text: s.online};
        }
        if (row.online === '0') {
            return {kind: 'down', text: s.offline, title: row.status_message || ''};
        }
        return {kind: 'unknown', text: s.unknown};
    };

    /** one line per radio: band, channel, clients (reference: Managed APs radio columns) */
    W.radioLines = function (radios) {
        const node = el('div', {class: 'wifi-radios'});
        (radios || []).forEach(function (r) {
            const clients = Number(r.clients || 0);
            node.appendChild(el('div', {class: ['wifi-radio', r.up ? '' : 'is-off']}, [
                el('span', {class: 'wifi-band', text: W.BANDS[r.band] || r.band || r.radio}),
                el('span', {class: 'wifi-radio-ch', text: r.up && r.channel ? W.fmt(s.channel, r.channel) : s.radioOff}),
                r.up && r.planned ? el('span', {class: 'wifi-planned', title: s.planned}, icon('fa-magic')) : null,
                r.up && r.clients !== undefined ? el('span', {class: 'wifi-radio-cl', text: clients === 1 ? s.client : W.fmt(s.clients, clients)}) : null
            ]));
        });
        return node;
    };

    W.radioText = function (radios) {
        return (radios || []).map((r) => (W.BANDS[r.band] || r.band) + ' ' + (r.up && r.channel ? W.fmt(s.channel, r.channel) : s.radioOff)).join(', ');
    };

    W.duration = function (sec) {
        if (sec === null || sec === undefined || sec === '') {
            return '';
        }
        const d = Math.floor(sec / 86400), h = Math.floor(sec % 86400 / 3600), m = Math.floor(sec % 3600 / 60);
        return d ? d + 'd ' + h + 'h' : (h ? h + 'h ' + m + 'm' : m + 'm ' + (sec % 60) + 's');
    };

    function chipButton(label, active, onClick, title) {
        return el('button', {
            type: 'button', class: ['wifi-cbtn', active ? 'is-active' : ''], title: title || label,
            'aria-pressed': active ? 'true' : 'false', on: {click: (e) => { e.preventDefault(); onClick(); }}
        }, el('span', {text: label}));
    }

    function segmented(options, value, onPick) {
        return el('div', {class: 'osp-toggle', role: 'radiogroup'}, options.map((o) => el('button', {
            type: 'button', role: 'radio', class: ['osp-toggle-btn', 'osp-toggle-btn--neutral', o.value === value ? 'is-active' : ''],
            'aria-checked': o.value === value ? 'true' : 'false',
            on: {click: (e) => { e.preventDefault(); onPick(o.value); }}
        }, el('span', {text: o.label}))));
    }

    const toList = (v) => (Array.isArray(v) ? v : String(v || '').split(',')).map((x) => String(x).trim()).filter(Boolean);

    OSP.widgets.wifichips = function (field, fs) {
        const node = el('div', {class: 'wifi-chips', id: fs.inputId(field), role: 'group', 'aria-label': field.label || field.id});
        let options = [];
        let value = [];
        let disabled = false;
        function paint() {
            util.clear(node);
            options.forEach(function (o) {
                const on = value.indexOf(o.value) !== -1;
                const btn = chipButton(o.label, on, function () {
                    value = on ? value.filter((v) => v !== o.value) : value.concat([o.value]);
                    paint();
                    fs.changed(field.id);
                }, o.title);
                btn.disabled = disabled || !!o.disabled;
                node.appendChild(btn);
            });
        }
        return {
            node: node,
            get focusNode() { return node.querySelector('button') || node; },
            get: () => options.map((o) => o.value).filter((v) => value.indexOf(v) !== -1),
            set: (v) => { value = toList(v); paint(); },
            setOptions: (opts) => { options = (opts || []).filter((o) => o.value !== ''); paint(); },
            setDisabled: (b) => { disabled = b; paint(); }
        };
    };

    /* regulatory data (WiFi Controller > AP Profiles: /api/policy_wifi/profiles/regulatory) */
    W.regdb = {countries: [], channels: {}, default: ''};
    W.loadRegulatory = function () {
        return W.get('/api/policy_wifi/profiles/regulatory').then(function (data) {
            if (data && data.channels) {
                W.regdb = data;
            }
            return W.regdb;
        });
    };
    /** [{ch, dfs, indoor}] of a country and band; the static list when the country is unknown */
    W.countryChannels = function (country, band) {
        const list = (W.regdb.channels[country] || {})[band];
        return Array.isArray(list) ? list : (W.CHANNELS[band] || []).map((ch) => ({ch: ch}));
    };
    const NON_OVERLAPPING = ['1', '6', '11'];
    const PSC = W.CHANNELS['6g'].map(String);
    /** defaults of a new profile: 2.4 GHz 1, 6, 11; 5 GHz every channel without radar detection; 6 GHz PSC */
    W.defaultChannels = function (country, band) {
        const list = W.countryChannels(country, band);
        if (band === '2g') {
            return NON_OVERLAPPING.filter((c) => list.some((x) => String(x.ch) === c));
        }
        if (band === '5g') {
            return list.filter((x) => !x.dfs).map((x) => String(x.ch));
        }
        return list.map((x) => String(x.ch)).filter((c) => PSC.indexOf(c) !== -1);
    };

    /*
     * channels the access points of a profile may use (value: list). field.band, field.country(fs) => code.
     * One selected = fixed channel, several = channel planning, none = automatic selection of the access point.
     * Channels the country does not allow are not offered; selected ones that became invalid are shown marked.
     */
    OSP.widgets.wifichannels = function (field, fs) {
        const node = el('div', {class: 'wifi-channel', id: fs.inputId(field)});
        let value = [];
        function paint() {
            util.clear(node);
            const country = typeof field.country === 'function' ? field.country(fs) : '';
            const list = W.countryChannels(country, field.band);
            const allowed = list.map((x) => String(x.ch));
            const invalid = value.filter((c) => allowed.indexOf(c) === -1);
            const set = (v) => { value = v; paint(); fs.changed(field.id); };
            /* All / Clear and the channel plans of the band as "Presets" (bootstrap button group + dropdown) */
            const presets = [];
            if (field.band === '2g') {
                presets.push([s.nonOverlapping, NON_OVERLAPPING]);
                if (allowed.indexOf('13') !== -1) {
                    presets.push([s.fourChannels, ['1', '5', '9', '13']]);
                }
            } else if (field.band === '5g') {
                presets.push([s.noDfs, list.filter((x) => !x.dfs).map((x) => String(x.ch))]);
            } else {
                presets.push([s.psc, PSC]);
            }
            const button = (label, onClick) => el('button', {type: 'button', class: 'btn btn-default', on: {click: (e) => { e.preventDefault(); onClick(); }}},
                el('span', {text: label}));
            const tools = el('div', {class: 'btn-group btn-group-sm wifi-quick', role: 'group'}, [
                button(s.selectAll, () => set(allowed.slice())),
                button(s.clear, () => set([])),
                el('div', {class: 'btn-group btn-group-sm', role: 'group'}, [
                    el('button', {type: 'button', class: 'btn btn-default dropdown-toggle', 'data-toggle': 'dropdown', 'aria-haspopup': 'true', 'aria-expanded': 'false'},
                        [el('span', {text: s.presets + ' '}), el('span', {class: 'caret'})]),
                    el('ul', {class: 'dropdown-menu'}, presets.map(([label, chans]) => el('li', {}, el('a', {href: '#', on: {click: (e) => {
                        e.preventDefault();
                        set(chans.filter((c) => allowed.indexOf(c) !== -1));
                    }}}, el('span', {text: label})))))
                ])
            ]);
            node.appendChild(tools);
            const chips = el('div', {class: 'wifi-chips wifi-chips--channels'});
            list.forEach(function (x) {
                const c = String(x.ch);
                const on = value.indexOf(c) !== -1;
                const btn = chipButton(c, on, function () {
                    set(on ? value.filter((v) => v !== c) : allowed.filter((a) => a === c || value.indexOf(a) !== -1));
                }, [c, x.dfs ? s.dfsTitle : '', x.indoor ? s.indoorTitle : ''].filter(Boolean).join(' - '));
                if (x.dfs) {
                    btn.classList.add('is-dfs');
                    btn.appendChild(el('sup', {class: 'wifi-dfs', text: 'DFS'}));
                }
                chips.appendChild(btn);
            });
            invalid.forEach(function (c) {
                const btn = chipButton(c, true, () => set(value.filter((v) => v !== c)), s.notAllowed);
                btn.classList.add('is-invalid');
                chips.appendChild(btn);
            });
            node.appendChild(chips);
            const n = value.length;
            node.appendChild(el('div', {class: ['osp-help', invalid.length ? 'wifi-warn' : ''],
                text: invalid.length ? W.fmt(s.notAllowedList, invalid.join(', '))
                    : (n === 0 ? s.modeAuto : (n === 1 ? W.fmt(s.modeFixed, value[0]) : W.fmt(s.modePlanned, n)))}));
        }
        return {
            node: node,
            get focusNode() { return node.querySelector('.wifi-cbtn') || node; },
            get: () => value.slice(),
            set: (v) => { value = toList(v); paint(); },
            refresh: paint,
            setDisabled: () => {}
        };
    };

    /*
     * channel of one access point: AP profile / Auto / Manual (one chip). Value '' | 'auto' | channel.
     * field.channels(fs) => [{ch, dfs}] offered for Manual.
     */
    OSP.widgets.wifichannel = function (field, fs) {
        const node = el('div', {class: 'wifi-channel', id: fs.inputId(field)});
        let value = '';
        function list() {
            return typeof field.channels === 'function' ? field.channels(fs) : (W.CHANNELS[field.band] || []).map((ch) => ({ch: ch}));
        }
        function mode() {
            return value === '' ? '' : (value === 'auto' ? 'auto' : 'manual');
        }
        function paint() {
            util.clear(node);
            const channels = list();
            node.appendChild(segmented([{value: '', label: s.profile}, {value: 'auto', label: s.auto}, {value: 'manual', label: s.manual}], mode(), function (m) {
                value = m === '' ? '' : (m === 'auto' ? 'auto' : String((channels[0] || {ch: 1}).ch));
                paint();
                fs.changed(field.id);
            }));
            if (mode() !== 'manual') {
                return;
            }
            const chips = el('div', {class: 'wifi-chips wifi-chips--channels'});
            channels.forEach(function (x) {
                const c = String(x.ch);
                const btn = chipButton(c, c === value, function () { value = c; paint(); fs.changed(field.id); }, x.dfs ? s.dfsTitle : c);
                if (x.dfs) {
                    btn.appendChild(el('sup', {class: 'wifi-dfs', text: 'DFS'}));
                }
                chips.appendChild(btn);
            });
            node.appendChild(chips);
        }
        return {
            node: node,
            get focusNode() { return node.querySelector('button') || node; },
            get: () => value,
            set: (v) => { value = v === undefined || v === null ? '' : String(v); paint(); },
            refresh: paint,
            setDisabled: () => {}
        };
    };

    OSP.widgets.wifipower = function (field, fs) {
        const node = el('div', {class: 'wifi-power', id: fs.inputId(field)});
        let value = '';
        const input = el('input', {
            type: 'number', min: 1, max: 30, class: 'form-control osp-input wifi-dbm',
            on: {input: () => { value = input.value === '' ? '' : String(input.value); fs.changed(field.id); }}
        });
        function mode() {
            return value === '' && field.inherit ? '' : (value === 'auto' || value === '' ? 'auto' : 'dbm');
        }
        function paint() {
            util.clear(node);
            const modes = (field.inherit ? [{value: '', label: s.profile}] : []).concat([
                {value: 'auto', label: s.auto}, {value: 'dbm', label: s.specify}
            ]);
            node.appendChild(segmented(modes, mode(), function (m) {
                value = m === '' ? '' : (m === 'auto' ? 'auto' : String(input.value || 20));
                paint();
                fs.changed(field.id);
            }));
            if (mode() === 'dbm') {
                input.value = value;
                node.appendChild(el('span', {class: 'wifi-dbm-wrap'}, [input, el('span', {class: 'wifi-unit', text: s.dbm})]));
            }
        }
        return {
            node: node,
            get focusNode() { return node.querySelector('button') || node; },
            get: () => (mode() === 'dbm' && value === '' ? '20' : value),
            set: (v) => { value = v === undefined || v === null ? '' : String(v); if (!field.inherit && value === '') { value = 'auto'; } paint(); },
            setDisabled: (b) => { input.disabled = b; }
        };
    };

    /** POST helper with JSON answer (no global error dialog) */
    W.post = function (url, data) {
        return new Promise(function (resolve) {
            $.ajax({type: 'POST', url: url, data: JSON.stringify(data || {}), contentType: 'application/json', dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? xhr.responseJSON : {status: 'failed'})});
        });
    };
    W.get = function (url, data) {
        return new Promise(function (resolve) {
            $.ajax({type: 'GET', url: url, data: data || {}, dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? xhr.responseJSON : {status: 'failed'})});
        });
    };
    W.icon = icon;
})(window);
