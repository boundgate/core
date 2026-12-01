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
 *
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * Reference-firewall style form widgets of the address objects, registered as OSPolicy.Form field types:
 *
 *   {type: 'country', countries: [{code, name, region}] | () => Promise}
 *       select-like control that opens a search box with a flag + country list (filter by name or
 *       ISO code, arrows / Enter / Esc). One country by default; "Add another" adds more, shown as
 *       removable chips. Continent headings select all their countries. Value: list of ISO codes.
 *       Flags are the SVGs shipped with OPNsense (/ui/css/flags/4x3/<cc>.svg), no external source.
 *   {type: 'color'}
 *       colour dot + "Change" opening the palette of OSPolicy.Addresses.colors. Value: '' or a key.
 *
 * OSPolicy.Country.load() returns the GeoIP country list of /api/firewall/alias/list_countries.
 * Load after ospolicy_form.js.
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    if (!OSP || !OSP.util || !OSP.Addresses) {
        throw new Error('ospolicy_country.js requires ospolicy_form.js');
    }
    const el = OSP.util.el;
    const icon = OSP.util.icon;
    const clear = OSP.util.clear;
    const i18n = OSP.i18n;

    const defaults = {
        countrySearch: 'Search',
        countryPlaceholder: 'Select a country/region',
        countryAdd: 'Add another country/region',
        countriesSelected: '%s countries/regions',
        countryAll: 'Select all of %s (%s)',
        countryNone: 'No matching countries',
        colorChange: 'Change',
        colorNone: 'None',
        colorTitle: 'Color',
        regionAmerica: 'Americas',
        regionEurope: 'Europe',
        regionAfrica: 'Africa',
        regionAsia: 'Asia',
        regionOceania: 'Oceania',
        regionIndian: 'Indian Ocean',
        regionAtlantic: 'Atlantic Ocean',
        regionOther: 'Other territories'
    };
    Object.keys(defaults).forEach((key) => {
        if (!(key in i18n)) {
            i18n[key] = defaults[key];
        }
    });

    /* GeoIP regions are time zone areas, shown as continents */
    const REGIONS = {
        America: 'regionAmerica', Europe: 'regionEurope', Africa: 'regionAfrica', Asia: 'regionAsia',
        Pacific: 'regionOceania', Australia: 'regionOceania', Indian: 'regionIndian', Atlantic: 'regionAtlantic'
    };
    const regionLabel = (region) => i18n[REGIONS[region] || 'regionOther'];

    let countriesPromise = null;
    function load() {
        if (!countriesPromise) {
            countriesPromise = new Promise(function (resolve) {
                $.ajax({url: '/api/firewall/alias/list_countries', type: 'GET', dataType: 'json', global: false})
                    .done(function (data) {
                        resolve(Object.keys(data || {}).map((code) => ({
                            code: code,
                            name: OSP.util.decodeEntities(String((data[code] || {}).name || code)),
                            region: regionLabel((data[code] || {}).region || '')
                        })).sort((a, b) => a.name.localeCompare(b.name)));
                    })
                    .fail(() => resolve([]));
            });
        }
        return countriesPromise;
    }

    /* codes without a flag in /ui/css/flags (no 404 requests for them) */
    const NO_FLAG = ['XK'];

    function flag(code) {
        if (NO_FLAG.indexOf(String(code).toUpperCase()) !== -1 || !/^[A-Za-z]{2}$/.test(String(code))) {
            return el('span', {class: 'osp-flag osp-flag--none', 'aria-hidden': 'true'});
        }
        const img = el('img', {
            class: 'osp-flag',
            src: '/ui/css/flags/4x3/' + String(code).toLowerCase() + '.svg',
            alt: '',
            loading: 'lazy',
            'aria-hidden': 'true'
        });
        /* no flag shipped (e.g. XK): keep the space, hide the broken image */
        img.addEventListener('error', () => { img.style.visibility = 'hidden'; });
        return img;
    }

    /* ------------------------------------------------------------------------------------ */
    /* floating panel below a control (attached to <body>, follows scrolling)               */
    /* ------------------------------------------------------------------------------------ */

    function floating(anchor, panel, onClose, matchWidth) {
        document.body.appendChild(panel);
        function place() {
            const rect = anchor.getBoundingClientRect();
            const below = window.innerHeight - rect.bottom;
            const above = rect.top;
            panel.style.left = Math.max(4, rect.left) + 'px';
            if (matchWidth !== false) {
                panel.style.width = rect.width + 'px';
            }
            if (below < 260 && above > below) {
                panel.style.top = '';
                panel.style.bottom = (window.innerHeight - rect.top + 2) + 'px';
                panel.style.maxHeight = Math.max(160, above - 12) + 'px';
            } else {
                panel.style.bottom = '';
                panel.style.top = (rect.bottom + 2) + 'px';
                panel.style.maxHeight = Math.max(160, below - 12) + 'px';
            }
        }
        function outside(e) {
            if (!panel.contains(e.target) && !anchor.contains(e.target)) {
                close();
            }
        }
        let closed = false;
        function close() {
            if (closed) {
                return;
            }
            closed = true;
            window.removeEventListener('scroll', place, true);
            window.removeEventListener('resize', place);
            document.removeEventListener('mousedown', outside, true);
            panel.remove();
            onClose();
        }
        place();
        window.addEventListener('scroll', place, true);
        window.addEventListener('resize', place);
        document.addEventListener('mousedown', outside, true);
        return {close: close, place: place};
    }

    /* ------------------------------------------------------------------------------------ */
    /* country picker                                                                       */
    /* ------------------------------------------------------------------------------------ */

    OSP.widgets.country = function (field, fs) {
        let values = [];
        let countries = [];
        const byCode = {};
        let popup = null;

        const triggerText = el('span', {class: 'osp-country-value'});
        const trigger = el('button', {
            type: 'button',
            class: 'form-control osp-input osp-country-trigger',
            id: fs.inputId(field),
            'aria-haspopup': 'listbox',
            'aria-expanded': 'false',
            on: {
                click: () => (popup ? closePopup() : openPopup(false)),
                keydown: (e) => {
                    if ((e.key === 'ArrowDown' || e.key === 'Enter' || e.key === ' ') && !popup) {
                        e.preventDefault();
                        openPopup(false);
                    }
                }
            }
        }, [triggerText, el('span', {class: 'osp-country-caret', 'aria-hidden': 'true'}, icon('fa-caret-down'))]);
        const chips = el('div', {class: 'osp-chips osp-country-chips'});
        const addBtn = el('button', {
            type: 'button',
            class: 'btn btn-link btn-xs osp-country-add',
            'aria-haspopup': 'listbox',
            on: {click: () => openPopup(true)}
        }, [icon('fa-plus'), el('span', {text: i18n.countryAdd})]);
        const node = el('div', {class: 'osp-country'}, [trigger, chips, addBtn]);

        function name(code) {
            return byCode[code] ? byCode[code].name : code;
        }

        function render() {
            clear(triggerText);
            const multi = values.length > 1;
            trigger.hidden = multi;
            chips.hidden = !multi;
            addBtn.hidden = values.length === 0;
            if (values.length === 1) {
                triggerText.appendChild(flag(values[0]));
                triggerText.appendChild(el('span', {text: name(values[0])}));
            } else if (!values.length) {
                triggerText.appendChild(el('span', {class: 'osp-country-placeholder', text: field.hint || i18n.countryPlaceholder}));
            }
            clear(chips);
            if (multi) {
                values.forEach(function (code) {
                    chips.appendChild(el('span', {class: 'osp-chip osp-country-chip', title: name(code) + ' (' + code + ')'}, [
                        flag(code),
                        el('span', {class: 'osp-chip-label', text: name(code)}),
                        el('button', {
                            type: 'button',
                            class: 'osp-chip-remove',
                            title: i18n.remove,
                            'aria-label': i18n.remove + ' ' + name(code),
                            on: {click: () => { values = values.filter((v) => v !== code); changed(); }}
                        }, icon('fa-times'))
                    ]));
                });
            }
        }

        function changed() {
            render();
            fs.changed(field.id);
        }

        function closePopup() {
            if (popup) {
                popup.close();
            }
        }

        /**
         * @param {boolean} adding add to the selection (chips) instead of replacing the single value
         */
        function openPopup(adding) {
            closePopup();
            const anchor = adding || values.length > 1 ? node : trigger;
            const listId = OSP.util.uniqueId('osp_country_list');
            let active = -1;
            let items = [];
            const search = el('input', {
                type: 'search',
                class: 'form-control osp-country-search',
                placeholder: i18n.countrySearch,
                'aria-label': i18n.countrySearch,
                role: 'combobox',
                'aria-expanded': 'true',
                'aria-controls': listId,
                'aria-autocomplete': 'list',
                autocomplete: 'off',
                spellcheck: 'false',
                on: {input: () => { active = -1; paint(); }, keydown: keys}
            });
            const list = el('div', {class: 'osp-country-list', id: listId, role: 'listbox',
                'aria-multiselectable': adding || values.length > 1 ? 'true' : 'false'});
            const panel = el('div', {class: 'osp-country-pop', role: 'dialog', 'aria-label': field.label || ''}, [
                el('div', {class: 'osp-country-searchrow'}, [icon('fa-search'), search]),
                list
            ]);

            function pick(item) {
                if (item.group) {
                    const codes = countries.filter((c) => c.region === item.group).map((c) => c.code);
                    values = adding || values.length > 1 ? values.concat(codes.filter((c) => values.indexOf(c) === -1)) : codes;
                } else if (adding || values.length > 1) {
                    values = values.indexOf(item.code) === -1 ? values.concat([item.code]) : values.filter((v) => v !== item.code);
                } else {
                    values = [item.code];
                }
                changed();
                closePopup();
                (values.length > 1 ? addBtn : trigger).focus({preventScroll: true});
            }

            function setActive(idx) {
                if (!items.length) {
                    return;
                }
                active = Math.max(0, Math.min(items.length - 1, idx));
                items.forEach((it, i) => it.node.classList.toggle('is-active', i === active));
                search.setAttribute('aria-activedescendant', items[active].node.id);
                items[active].node.scrollIntoView({block: 'nearest'});
            }

            function keys(e) {
                if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                    e.preventDefault();
                    setActive(active + (e.key === 'ArrowDown' ? 1 : -1));
                } else if (e.key === 'PageDown' || e.key === 'PageUp') {
                    e.preventDefault();
                    setActive(active + (e.key === 'PageDown' ? 10 : -10));
                } else if (e.key === 'Enter') {
                    /* never submits the form */
                    e.preventDefault();
                    e.stopPropagation();
                    const item = items[active >= 0 ? active : items.findIndex((it) => !it.item.group)];
                    if (item) {
                        pick(item.item);
                    }
                } else if (e.key === 'Escape') {
                    e.preventDefault();
                    e.stopPropagation();
                    closePopup();
                    (trigger.hidden ? addBtn : trigger).focus();
                } else if (e.key === 'Tab') {
                    closePopup();
                }
            }

            function paint() {
                clear(list);
                items = [];
                const needle = search.value.trim().toLowerCase();
                const match = (c) => !needle || c.name.toLowerCase().indexOf(needle) !== -1 || c.code.toLowerCase() === needle ||
                    (needle.length > 2 && c.code.toLowerCase().indexOf(needle) === 0);
                /* exact ISO code first, then alphabetical within the continents */
                const regions = [];
                countries.forEach((c) => { if (regions.indexOf(c.region) === -1) { regions.push(c.region); } });
                regions.sort((a, b) => (a === i18n.regionOther) - (b === i18n.regionOther) || a.localeCompare(b));
                const exact = needle.length === 2 ? countries.find((c) => c.code.toLowerCase() === needle) : null;
                const add = function (item, row) {
                    row.id = listId + '_' + items.length;
                    row.addEventListener('mousedown', (e) => e.preventDefault());
                    row.addEventListener('click', () => pick(item));
                    row.addEventListener('mousemove', () => {
                        const idx = items.findIndex((it) => it.node === row);
                        if (idx !== active) {
                            setActive(idx);
                        }
                    });
                    items.push({item: item, node: row});
                    list.appendChild(row);
                };
                const countryRow = (c) => {
                    const on = values.indexOf(c.code) !== -1;
                    add(c, el('div', {class: ['osp-country-item', on ? 'is-selected' : ''], role: 'option', 'aria-selected': on ? 'true' : 'false'}, [
                        flag(c.code),
                        el('span', {class: 'osp-country-name', text: c.name}),
                        el('span', {class: 'osp-country-code', text: c.code}),
                        on ? el('span', {class: 'osp-country-check', 'aria-hidden': 'true'}, icon('fa-check')) : null
                    ]));
                };
                if (exact) {
                    countryRow(exact);
                }
                regions.forEach(function (region) {
                    const members = countries.filter((c) => c.region === region && match(c) && c !== exact);
                    if (!members.length) {
                        return;
                    }
                    const total = countries.filter((c) => c.region === region).length;
                    add({group: region}, el('div', {
                        class: 'osp-country-group', role: 'option', 'aria-selected': 'false',
                        title: OSP.fmt(OSP.fmt(i18n.countryAll, region), total)
                    }, [
                        el('span', {class: 'osp-country-group-name', text: region}),
                        el('span', {class: 'osp-country-group-all', text: OSP.fmt(OSP.fmt(i18n.countryAll, region), total)})
                    ]));
                    members.forEach(countryRow);
                });
                if (!items.length) {
                    list.appendChild(el('div', {class: 'osp-country-empty', text: i18n.countryNone}));
                }
                /* the current single value is the starting point of the keyboard navigation */
                const current = values.length === 1 && !needle ? items.findIndex((it) => it.item.code === values[0]) : -1;
                if (current !== -1) {
                    setActive(current);
                } else if (needle) {
                    setActive(items.findIndex((it) => !it.item.group));
                }
            }

            trigger.setAttribute('aria-expanded', 'true');
            node.classList.add('is-open');
            popup = floating(anchor, panel, function () {
                popup = null;
                trigger.setAttribute('aria-expanded', 'false');
                node.classList.remove('is-open');
            });
            paint();
            search.focus({preventScroll: true});
        }

        const ready = (typeof field.countries === 'function' ? Promise.resolve(field.countries()) : Promise.resolve(field.countries || load()))
            .then(function (list) {
                countries = Array.isArray(list) ? list : [];
                countries.forEach((c) => { byCode[c.code] = c; });
                render();
            });

        return {
            node: node,
            focusNode: trigger,
            ready: ready,
            get: () => values.slice(),
            set: (v) => {
                values = Array.isArray(v) ? v.slice() : OSP.model.toList(v, field.separator);
                render();
            },
            setDisabled: (b) => { trigger.disabled = b; addBtn.disabled = b; }
        };
    };

    /* ------------------------------------------------------------------------------------ */
    /* colour: dot + "Change" with a small palette                                          */
    /* ------------------------------------------------------------------------------------ */

    OSP.widgets.color = function (field, fs) {
        let value = '';
        let popup = null;
        const COLORS = OSP.Addresses.colors;
        const keys = [''].concat(Object.keys(COLORS));
        const swatch = el('span', {class: 'osp-color-swatch', 'aria-hidden': 'true'});
        const btn = el('button', {
            type: 'button',
            class: 'btn btn-default osp-color-change',
            id: fs.inputId(field),
            'aria-haspopup': 'true',
            'aria-expanded': 'false',
            on: {click: () => (popup ? popup.close() : open())}
        }, el('span', {text: i18n.colorChange}));
        const node = el('div', {class: 'osp-color'}, [swatch, btn]);

        function label(key) {
            return key ? (field.labels && field.labels[key]) || key.charAt(0).toUpperCase() + key.slice(1) : i18n.colorNone;
        }

        function paint() {
            clear(swatch);
            swatch.classList.toggle('is-none', !value);
            swatch.style.background = COLORS[value] || '';
            swatch.title = label(value);
            btn.setAttribute('aria-label', i18n.colorChange + ': ' + label(value));
        }

        function open() {
            const buttons = [];
            const grid = el('div', {class: 'osp-color-grid', role: 'radiogroup', 'aria-label': field.label || i18n.colorTitle});
            const panel = el('div', {class: 'osp-color-pop'}, grid);
            keys.forEach(function (key, idx) {
                const on = key === value;
                const b = el('button', {
                    type: 'button',
                    class: ['osp-color-option', on ? 'is-selected' : '', key ? '' : 'is-none'],
                    role: 'radio',
                    'aria-checked': on ? 'true' : 'false',
                    'aria-label': label(key),
                    title: label(key),
                    tabIndex: on || (!value && idx === 0) ? 0 : -1,
                    style: {background: COLORS[key] || ''},
                    on: {
                        click: () => choose(key),
                        keydown: (e) => {
                            const step = {ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1}[e.key];
                            if (step) {
                                e.preventDefault();
                                buttons[(idx + step + buttons.length) % buttons.length].focus();
                            } else if (e.key === 'Escape') {
                                e.preventDefault();
                                e.stopPropagation();
                                popup.close();
                                btn.focus();
                            } else if (e.key === 'Enter') {
                                e.preventDefault();
                                e.stopPropagation();
                                choose(key);
                            }
                        }
                    }
                }, on ? icon('fa-check') : null);
                buttons.push(b);
                grid.appendChild(b);
            });
            btn.setAttribute('aria-expanded', 'true');
            popup = floating(node, panel, function () {
                popup = null;
                btn.setAttribute('aria-expanded', 'false');
            }, false);
            (buttons.find((b) => b.tabIndex === 0) || buttons[0]).focus({preventScroll: true});
        }

        function choose(key) {
            value = key;
            paint();
            if (popup) {
                popup.close();
            }
            btn.focus({preventScroll: true});
            fs.changed(field.id);
        }

        paint();
        return {
            node: node,
            focusNode: btn,
            get: () => value,
            set: (v) => { value = COLORS[v] ? String(v) : ''; paint(); },
            setDisabled: (b) => { btn.disabled = b; }
        };
    };

    OSP.Country = {load: load, flag: flag};
})(window, jQuery);
