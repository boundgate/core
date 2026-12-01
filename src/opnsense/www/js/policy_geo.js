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
 * Security Profiles > Geo Blocking (views/OPNsense/PolicyGeo/profile.volt), see boundgate/docs-internal/geoip-filter-design.md.
 * Consumer of the shared os-policy components (ospolicy_form / _picker / _list / _objects / _country.js).
 * All data enters the DOM as text nodes (OSPolicy.util.el).
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;

    const API = '/api/policy_geo/profiles/';
    const PAGE = '/ui/policy_geo/profile';
    const FLASH = 'ospolicy.flash.policy_geo';

    let tr = {};
    let countryNames = {};

    function getJson(url) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'GET', dataType: 'json', global: false,
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? util.decodeResponse(xhr.responseJSON) : null)});
        });
    }

    function postJson(url, data) {
        return new Promise(function (resolve) {
            $.ajax({url: url, type: 'POST', dataType: 'json', contentType: 'application/json', global: false,
                data: JSON.stringify(data || {}),
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON ? util.decodeResponse(xhr.responseJSON) : null)});
        });
    }

    function fmt(template, values) {
        return String(template).replace(/%([a-z])/g, (m, key) => (values[key] !== undefined ? String(values[key]) : m));
    }

    function splitList(value) {
        if (Array.isArray(value)) {
            return value.map(String).filter(Boolean);
        }
        if (value && typeof value === 'object') {
            /* option map of the get response */
            return OSP.model.selected(value);
        }
        return String(value || '').split(',').map((s) => s.trim()).filter(Boolean);
    }

    function number(n) {
        return Number(n || 0).toLocaleString();
    }

    /* flag + name of a country code */
    function countryNode(code) {
        return el('span', {class: 'pgeo-country', title: code}, [
            OSP.Country.flag(code), el('span', {text: ' ' + (countryNames[code] || code)})
        ]);
    }

    function countriesCell(codes, max) {
        const node = el('span', {class: 'pgeo-countries'});
        codes.slice(0, max).forEach((code) => node.appendChild(countryNode(code)));
        if (codes.length > max) {
            node.appendChild(el('span', {class: 'ospl-muted', text: ' ' + fmt(tr.more, {n: codes.length - max})}));
        }
        return node;
    }

    const directionLabel = (d) => ({source: tr.dirSource, destination: tr.dirDestination, both: tr.dirBoth}[d] || d);
    const modeNode = (m) => el('span', {class: m === 'allow' ? 'pgeo-mode pgeo-mode--allow' : 'pgeo-mode pgeo-mode--block'}, [
        icon(m === 'allow' ? 'fa-check-circle' : 'fa-ban'), el('span', {text: ' ' + (m === 'allow' ? tr.allowList : tr.blockList)})
    ]);

    /* ---------------------------------------------------------------------------------------- */
    /* lists                                                                                     */
    /* ---------------------------------------------------------------------------------------- */

    function buildLists() {
        const O = OSP.Objects;
        const L = OSP.List;
        const lists = {};
        const autoApply = OSP.AutoApply.attach('#pgeo_notice', {retryUrl: API + 'apply', flashKey: FLASH});
        const after = (promise) => autoApply.afterSave(promise);
        const geoRefs = OSP.Refs.tracker('geoip', (r) => r.uuid, (r) => String(r.name), (r) => parseInt(r.ref, 10) || 0);
        const builders = {
            profile: () => new O.List('#pgeo_profile_list', {
                id: 'policy_geo_profile',
                load: () => L.api.search(API + 'search_profile').then(function (rows) {
                    return (rows || []).sort((a, b) => String(a.name).localeCompare(String(b.name), undefined, {sensitivity: 'base'}));
                }),
                columns: [
                    {
                        id: 'name', title: tr.name, minWidth: 160, grow: 1.3, fixed: true,
                        render: (r) => el('span', {class: 'pgeo-name'}, [el('span', {class: 'pgeo-tag', text: 'GEO'}), el('span', {text: String(r.name)})]),
                        text: (r) => String(r.name)
                    },
                    {id: 'mode', title: tr.mode, minWidth: 110, grow: 0.7, priority: 1, render: (r) => modeNode(r.mode),
                        text: (r) => (r.mode === 'allow' ? tr.allowList : tr.blockList)},
                    {id: 'countries', title: tr.countries, minWidth: 200, grow: 2, priority: 1,
                        render: (r) => countriesCell(splitList(r.countries), 6),
                        text: (r) => splitList(r.countries).map((c) => countryNames[c] || c).join(', ')},
                    {id: 'direction', title: tr.check, minWidth: 100, grow: 0.7, priority: 3, text: (r) => directionLabel(r.direction)},
                    {
                        id: 'entries', title: tr.entries, minWidth: 100, grow: 0.6, priority: 4,
                        render: (r) => el('span', {text: r.entries === null || r.entries === undefined ? '' : number(r.entries),
                            title: r.limit ? fmt(tr.ofLimit, {l: number(r.limit)}) : ''}),
                        text: (r) => String(r.entries || '')
                    },
                    {id: 'description', title: tr.comments, minWidth: 140, grow: 1.6, priority: 3, text: (r) => L.plainText(r.description || '')},
                    geoRefs.column({title: tr.ref})
                ],
                isDisabled: (r) => r.enabled !== '1',
                label: (r) => String(r.name),
                removeBlocked: geoRefs.removeBlocked,
                onRemoveBlocked: geoRefs.onRemoveBlocked,
                actions: {
                    create: () => O.go('new', ''),
                    edit: (row) => O.go('edit', '', row.uuid),
                    clone: (row) => O.go('clone', '', row.uuid),
                    remove: (rows) => after(L.api.sequential(rows, (row) => L.api.post(API + 'del_profile/' + encodeURIComponent(row.uuid)))),
                    toggle: (rows, enable) => after(L.api.sequential(rows, (row) =>
                        L.api.post(API + 'toggle_profile/' + encodeURIComponent(row.uuid) + '/' + (enable ? '1' : '0'))))
                },
                empty: {text: tr.emptyProfiles, createLabel: tr.createProfile}
            })
        };

        function show(kind) {
            if (!lists[kind]) {
                lists[kind] = builders[kind]();
                lists[kind].reload();
            } else if (lists[kind].redraw) {
                lists[kind].redraw();
            }
        }

        show('profile');
        paintDatabase();
    }

    /* no GeoIP database: every country table stays empty */
    function paintDatabase() {
        getJson('/api/policy_threat/geo/source').then(function (data) {
            const node = document.getElementById('pgeo_db');
            if (!node || !data || data.address_count) {
                return;
            }
            clear(node);
            node.appendChild(el('div', {}, [icon('fa-exclamation-triangle'), el('span', {text: ' ' + tr.noDatabase + ' '}),
                el('a', {href: '/ui/policy_updates#settings-geoip', text: tr.databaseLink})]));
            node.hidden = false;
        });
    }

    /* ---------------------------------------------------------------------------------------- */
    /* editor                                                                                    */
    /* ---------------------------------------------------------------------------------------- */

    function buildEditor(rt, cfg) {
        const O = OSP.Objects;
        const P = OSP.Picker.presets;
        const form = new OSP.Form('#pgeo_editor', {
            modelKey: 'profile',
            getUrl: API + 'get_profile/',
            addUrl: API + 'add_profile',
            setUrl: API + 'set_profile/',
            uuid: rt.mode === 'edit' ? rt.uuid : '',
            clone: rt.mode === 'clone' ? rt.uuid : '',
            formXml: cfg.formProfile,
            returnUrl: PAGE,
            onSaved: (data, f) => OSP.AutoApply.run(API + 'apply').then((result) => {
                OSP.AutoApply.flash(FLASH, result);
                f.leave();
            }),
            title: (f) => (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit)),
            subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
            sections: [
                {id: 'general', title: '', fields: [
                    {id: 'name', type: 'text', required: true, maxlength: 35},
                    {id: 'description', type: 'text', maxlength: 255},
                    {id: 'enabled', type: 'switch', default: '1', onLabel: tr.on, offLabel: tr.off}
                ]},
                {id: 'countries', title: tr.sectionCountries, fields: [
                    {id: 'mode', type: 'toggle', variants: {block: 'deny', allow: 'accept'}},
                    {id: 'countries', type: 'country', multiple: true, required: true},
                    {id: 'direction', type: 'toggle'}
                ]},
                {id: 'exceptions', title: tr.sectionExceptions, description: tr.exceptionsHelp, fields: [
                    {id: 'exceptions', type: 'picker', picker: {sources: [P.addresses()]}}
                ]},
                {id: 'options', title: tr.sectionOptions, fields: [
                    {id: 'log', type: 'switch', default: '1', onLabel: tr.on, offLabel: tr.off}
                ]}
            ],
            aside: function (f, node) {
                const blocks = [el('div', {class: 'osp-aside-block'}, [
                    el('p', {class: 'pgeo-aside-text', text: tr.aboutText}),
                    el('p', {class: 'pgeo-aside-text', text: tr.vpnText}),
                    el('p', {class: 'pgeo-aside-text ospl-muted', text: tr.unknownText})
                ])];
                if (f.record && !f.isNew) {
                    blocks.push(OSP.Refs.block('geoip', f.uuid));
                }
                return O.infoAside(f, node, {
                    apiUrl: (frm) => (frm.isNew ? API + 'add_profile' : API + 'set_profile/' + frm.uuid),
                    blocks: blocks,
                    links: [
                        {href: '/ui/policy/policy', icon: 'fa-list', text: tr.linkPolicies},
                        {href: '/ui/policy/local_in', icon: 'fa-sign-in', text: tr.linkLocalIn},
                        {href: '/ui/policy_updates#settings-geoip', icon: 'fa-database', text: tr.databaseLink},
                        {href: '/ui/policy/address', icon: 'fa-flag', text: tr.linkAddresses}
                    ]
                });
            }
        });
        form.load();
    }

    /* ---------------------------------------------------------------------------------------- */

    window.PolicyGeo = {
        init: function (cfg) {
            tr = Object.keys(cfg.tr).reduce(function (acc, key) {
                acc[key] = typeof cfg.tr[key] === 'string' ? util.decodeEntities(cfg.tr[key]) : cfg.tr[key];
                return acc;
            }, {});
            OSP.setUi({helpIcons: true, infoTabs: true, dockedPicker: true});
            const O = OSP.Objects;
            const rt = O.watchRoute(() => {});
            O.page('#pgeo_page');
            OSP.Country.load().then(function (list) {
                (list || []).forEach((c) => { countryNames[c.code] = c.name; });
                if (rt.mode === 'list') {
                    document.getElementById('pgeo_editor').hidden = true;
                    buildLists();
                } else {
                    document.getElementById('pgeo_lists').hidden = true;
                    buildEditor(rt, cfg);
                }
            });
        }
    };
})(window, jQuery);
