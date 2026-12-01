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
 * Log & Report viewer: filter bar, result table, details panel and top views.
 *
 * Filters are kept as a list of {field, op, values[], negate}, the same structure the API takes
 * (values OR'ed, filters AND'ed). The text query syntax is a second notation of that list:
 *   field:a,b   is (any of)          !field:a    not
 *   field~text  contains             field^text  starts with
 *   field>n     greater than         field<n     less than
 *   field:2001:db8:5000::/56        in subnet (address fields)
 * Values with spaces, commas or quotes are quoted: policy:"Web Access". The URL hash holds the query text.
 */
const PolicyReportView = (function () {
    'use strict';

    const API = '/api/policy_report/records/';
    const RANGES = {'5m': 300, '1h': 3600, '6h': 21600, '24h': 86400, '7d': 604800, '30d': 2592000, 'all': null};
    const OP_SYMBOLS = {eq: ':', contains: '~', starts: '^', gt: '>', lt: '<', in_subnet: ':'};
    const ALIASES = {
        srcip: 'src', dstip: 'dst', source: 'src', destination: 'dst', host: 'hostname', sni: 'hostname',
        interface: 'intf', iface: 'intf', appname: 'application', protocol: 'proto', len: 'bytes', size: 'bytes',
        username: 'user', groups: 'group', usergroup: 'group', level: 'severity', eventtype: 'type'
    };
    /* bare words (no field) search this field, addresses search all addresses */
    const DEFAULT_FIELD = {sessions: 'hostname', security: 'signature', events: 'message', dns: 'qname'};
    const MODES = {
        forward: {table: 'sessions', view: 'forward'},
        local: {table: 'sessions', view: 'local'},
        security: {table: 'security', view: 'all'},
        events: {table: 'events', view: 'all'},
        top: {table: 'sessions', view: 'forward'}
    };
    /* Events: types of lib/events.py, picked with the type selector (it sets a "type" filter, so saved filters,
       links and the export keep it); debug events are only listed when filtering on that type */
    const EVENT_TYPES = ['', 'system', 'router', 'vpn', 'sdwan', 'user', 'ha', 'debug'];
    const EVENT_ICONS = {'': 'fa-list', system: 'fa-cog', router: 'fa-random', vpn: 'fa-lock', sdwan: 'fa-sitemap',
        user: 'fa-user', ha: 'fa-clone', debug: 'fa-bug'};
    const LEVEL_RANK = {debug: 0, info: 1, notice: 2, warning: 3, error: 4, critical: 5, alert: 6, emergency: 7};
    const STATUS_GOOD = ['success', 'up', 'alive', 'met', 'mapped', 'connected', 'clear', 'master', 'accepted'];
    const STATUS_BAD = ['failed', 'down', 'dead', 'missed', 'denied', 'blocked', 'unreachable', 'alarm', 'rejected',
        'stale', 'timeout', 'restored'];
    const TOP_DIMENSIONS = [
        {id: 'src', table: 'sessions'}, {id: 'dst', table: 'sessions'}, {id: 'srcdevice', table: 'sessions'},
        {id: 'service', table: 'sessions'}, {id: 'application', table: 'sessions'}, {id: 'app', table: 'sessions'},
        {id: 'policy', table: 'sessions'},
        {id: 'country', table: 'sessions'}, {id: 'hostname', table: 'sessions'}, {id: 'user', table: 'sessions'},
        {id: 'threat', table: 'security'}
    ];

    let L = null;
    let catalog = {};
    const state = {
        mode: 'forward', table: 'sessions', view: 'forward', filters: [], range: '1h', sort: 'time', order: 'desc',
        offset: 0, limit: 100, live: false, dimension: 'src', metric: 'count', rows: [], lastId: 0, columns: [],
        selected: null
    };
    let liveTimer = null;
    let loading = false;

    /* -- formatting */

    const esc = (value) => $('<div/>').text(value === null || value === undefined ? '' : String(value)).html();

    function fmtTime(epoch) {
        if (!epoch) {
            return '';
        }
        const d = new Date(epoch * 1000);
        const pad = (n) => String(n).padStart(2, '0');
        return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ` +
            `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
    }

    function fmtBytes(bytes) {
        if (bytes === null || bytes === undefined || bytes === '') {
            return '';
        }
        const units = ['B', 'KB', 'MB', 'GB', 'TB'];
        let value = Number(bytes);
        let unit = 0;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return (unit === 0 ? value : value.toFixed(1)) + ' ' + units[unit];
    }

    function fmtDuration(seconds) {
        if (seconds === null || seconds === undefined) {
            return '';
        }
        let s = Math.round(Number(seconds));
        const parts = [];
        for (const [size, unit] of [[86400, 'd'], [3600, 'h'], [60, 'm']]) {
            if (s >= size) {
                parts.push(Math.floor(s / size) + unit);
                s %= size;
            }
        }
        parts.push(s + 's');
        return parts.slice(0, 2).join(' ');
    }

    /* addresses are stored compressed, very long ones are shortened in the middle (full value in the title) */
    function fmtIp(ip) {
        if (!ip) {
            return '';
        }
        if (ip.length <= 26 || !ip.includes(':')) {
            return esc(ip);
        }
        const groups = ip.split(':');
        return `<span title="${esc(ip)}">${esc(groups.slice(0, 4).join(':'))}:…:${esc(groups.slice(-2).join(':'))}</span>`;
    }

    function endpoint(ip, port) {
        if (!port) {
            return ip;
        }
        return ip.includes(':') ? `[${ip}]:${port}` : `${ip}:${port}`;
    }

    function fieldLabel(field) {
        return L.fields[field] || field;
    }

    function fieldSpec(field, table = state.table) {
        return ((catalog[table] || {}).fields || {})[field] || null;
    }

    /* -- query text <-> filters */

    const isIp = (v) => /^(\d{1,3}\.){3}\d{1,3}$/.test(v) ||
        (v.includes(':') && /^[0-9a-f:.]+$/i.test(v) && (v.includes('::') || v.split(':').length === 8));
    const isNet = (v) => v.includes('/') && isIp(v.split('/')[0]) && /^\d{1,3}$/.test(v.split('/')[1]);

    /* split on a separator outside double quotes, quotes are removed (\" and \\ are escapes) */
    function splitQuoted(text, separator) {
        const result = [];
        let current = '';
        let quoted = false;
        let touched = false;
        for (let i = 0; i < text.length; i++) {
            const c = text[i];
            if (c === '\\' && quoted && i + 1 < text.length) {
                current += text[++i];
            } else if (c === '"') {
                quoted = !quoted;
                touched = true;
            } else if (!quoted && separator.test(c)) {
                if (current !== '' || touched) {
                    result.push(current);
                }
                current = '';
                touched = false;
            } else {
                current += c;
            }
        }
        if (current !== '' || touched) {
            result.push(current);
        }
        return result;
    }

    /* tokens keep their quotes, values are unquoted later */
    function tokenize(text) {
        const tokens = [];
        let current = '';
        let quoted = false;
        for (let i = 0; i < text.length; i++) {
            const c = text[i];
            if (c === '\\' && quoted && i + 1 < text.length) {
                current += c + text[++i];
                continue;
            }
            if (c === '"') {
                quoted = !quoted;
            }
            if (!quoted && /\s/.test(c)) {
                if (current) {
                    tokens.push(current);
                }
                current = '';
            } else {
                current += c;
            }
        }
        if (current) {
            tokens.push(current);
        }
        return tokens;
    }

    function quote(value) {
        value = String(value);
        return value === '' || /[\s,"\\]/.test(value) ? '"' + value.replace(/(["\\])/g, '\\$1') + '"' : value;
    }

    /* pick the operator for "field:value" style input */
    function equalityOp(field, values, table) {
        const spec = fieldSpec(field, table);
        if (spec && spec.type === 'ip') {
            if (values.every(isNet)) {
                return 'in_subnet';
            }
            if (!values.every(isIp)) {
                return 'starts';
            }
        }
        return 'eq';
    }

    /**
     * @param {string} text query text
     * @param {string} table table the fields are checked against
     * @return {{filters: Array, errors: Array, rest: string}} rest holds the tokens that failed
     */
    function parseQuery(text, table) {
        const filters = [];
        const errors = [];
        const rest = [];
        for (const token of tokenize(text)) {
            const bare = token.replace(/^!/, '');
            /* "fe80::1" would otherwise read as field "fe" */
            const match = isIp(bare) || isNet(bare) ? null : token.match(/^(!?)([A-Za-z_]+)(!=|>=|<=|:|=|~|\^|>|<)(.*)$/);
            let filter = null;
            if (match) {
                const field = ALIASES[match[2].toLowerCase()] || match[2].toLowerCase();
                const values = splitQuoted(match[4], /,/);
                const negate = match[1] === '!' || match[3] === '!=';
                let op = {'~': 'contains', '^': 'starts', '>': 'gt', '>=': 'gt', '<': 'lt', '<=': 'lt'}[match[3]];
                if (!fieldSpec(field, table)) {
                    errors.push(`${L.text.unknown_field}: ${match[2]}`);
                    rest.push(token);
                    continue;
                }
                op = op || equalityOp(field, values, table);
                if (!fieldSpec(field, table).ops.includes(op)) {
                    errors.push(`${fieldLabel(field)}: ${L.ops[op] || op} ${L.text.not_here}`);
                    rest.push(token);
                    continue;
                }
                filter = {field: field, op: op, values: values, negate: negate};
            } else {
                /* a bare word: addresses match any address, other text the default field */
                const negate = token.startsWith('!');
                const value = splitQuoted(bare, /\s/).join(' ');
                if ((isIp(value) || isNet(value)) && fieldSpec('ip', table)) {
                    filter = {field: 'ip', op: isNet(value) ? 'in_subnet' : 'eq', values: [value], negate: negate};
                } else if (fieldSpec(DEFAULT_FIELD[table], table)) {
                    filter = {field: DEFAULT_FIELD[table], op: 'contains', values: [value], negate: negate};
                }
            }
            if (filter && filter.values.length) {
                filters.push(filter);
            }
        }
        return {filters: filters, errors: errors, rest: rest.join(' ')};
    }

    function formatFilter(filter) {
        return (filter.negate ? '!' : '') + filter.field + OP_SYMBOLS[filter.op] + filter.values.map(quote).join(',');
    }

    function formatQuery(filters) {
        return filters.map(formatFilter).join(' ');
    }

    /* -- request helpers */

    function timeRange() {
        const span = RANGES[state.range];
        return span === null || span === undefined ? {} : {from: Math.floor(Date.now() / 1000) - span};
    }

    /* filters of fields the table knows, others stay visible but inactive (top views switch tables) */
    function activeFilters(table = state.table) {
        return state.filters.filter(f => fieldSpec(f.field, table));
    }

    function request(table = state.table, extra = {}) {
        return Object.assign({table: table, view: viewFor(table), filters: activeFilters(table)}, timeRange(), extra);
    }

    function viewFor(table) {
        if (table === 'sessions') {
            return state.mode === 'top' ? $('#pl-kind').val() || 'forward' : state.view;
        }
        return 'all';
    }

    function showError(message) {
        $('#pl-errors').html(message ? `<div class="alert alert-warning" style="padding: 4px 10px; margin: 4px 0;">${esc(message)}</div>` : '');
    }

    /* the framework html-escapes strings of api responses, the views escape on output themselves */
    const decoder = document.createElement('textarea');
    function decodeStrings(value) {
        if (typeof value === 'string') {
            if (!value.includes('&')) {
                return value;
            }
            decoder.innerHTML = value;
            return decoder.value;
        } else if (Array.isArray(value)) {
            return value.map(decodeStrings);
        } else if (value && typeof value === 'object') {
            Object.keys(value).forEach(key => { value[key] = decodeStrings(value[key]); });
        }
        return value;
    }

    function api(action, payload, callback) {
        ajaxCall(API + action, payload, function (data) {
            data = decodeStrings(data);
            if (!data || data.status === 'error') {
                showError((data && data.message) || L.text.error);
                callback(null);
                return;
            }
            callback(data);
        });
    }

    /* -- URL hash */

    function writeHash() {
        const params = new URLSearchParams();
        if (state.filters.length) {
            params.set('q', formatQuery(state.filters));
        }
        params.set('t', state.range);
        if (state.mode === 'top') {
            params.set('d', state.dimension);
            params.set('m', state.metric);
            params.set('k', $('#pl-kind').val() || 'forward');
        } else if (state.sort !== 'time' || state.order !== 'desc') {
            params.set('s', state.sort);
            params.set('o', state.order);
        }
        history.replaceState(null, '', '#' + params.toString());
    }

    function readHash() {
        const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
        state.range = RANGES.hasOwnProperty(params.get('t')) ? params.get('t') : state.range;
        state.sort = params.get('s') || 'time';
        state.order = params.get('o') === 'asc' ? 'asc' : 'desc';
        if (params.get('d')) {
            state.dimension = params.get('d');
        }
        if (params.get('m')) {
            state.metric = params.get('m');
        }
        if (params.get('k')) {
            $('#pl-kind').val(params.get('k'));
        }
        /* open=<id>: show the details of that record after the first load (links from other records) */
        state.openId = /^\d+$/.test(params.get('open') || '') ? Number(params.get('open')) : null;
        /* parse against all tables of the mode, so filters for the other top view table survive */
        const parsed = parseQuery(params.get('q') || '', state.mode === 'top' ? 'any' : state.table);
        state.filters = parsed.filters;
        showError(parsed.errors.join(', '));
        $('#pl-range').val(state.range);
    }

    /* -- chips */

    function chipText(filter) {
        const op = filter.negate && filter.op === 'eq' ? L.ops.neq : (filter.negate ? 'NOT ' : '') + L.ops[filter.op];
        return `${fieldLabel(filter.field)} ${op} ${filter.values.join(', ')}`;
    }

    function renderChips() {
        const $chips = $('#pl-chips').empty();
        const table = currentTable();
        state.filters.forEach((filter, idx) => {
            const active = fieldSpec(filter.field, table) !== null;
            const $chip = $(`<span class="pl-chip" data-idx="${idx}"/>`)
                .toggleClass('pl-neg', filter.negate)
                .toggleClass('pl-off', !active)
                .attr('title', active ? formatFilter(filter) : `${fieldLabel(filter.field)} ${L.text.not_here}`);
            $chip.append(
                $('<a class="pl-chip-negate"><i class="fa fa-exchange"></i></a>').attr('title', L.text.exclude),
                $('<span class="pl-chip-text"/>').text(chipText(filter)),
                $('<a class="pl-chip-remove"><i class="fa fa-times"></i></a>')
            );
            $chips.append($chip);
        });
    }

    function filtersChanged() {
        state.offset = 0;
        renderChips();
        writeHash();
        reload();
    }

    /**
     * add a value filter: merged into an existing chip with the same field, operator and negation (OR),
     * otherwise a new chip
     */
    function addValueFilter(field, op, value, negate) {
        const existing = state.filters.find(f => f.field === field && f.op === op && f.negate === negate);
        if (existing) {
            if (!existing.values.includes(String(value))) {
                existing.values.push(String(value));
            }
        } else {
            state.filters.push({field: field, op: op, values: [String(value)], negate: negate});
        }
        filtersChanged();
    }

    /* -- filter editor (add / edit chip) */

    /* place a body level popup under an anchor, kept inside the viewport */
    function placePopup($popup, $anchor) {
        const offset = $anchor.offset();
        const width = $popup.outerWidth();
        const maxLeft = $(window).scrollLeft() + $(window).width() - width - 8;
        $popup.css({top: offset.top + $anchor.outerHeight() + 4, left: Math.max(4, Math.min(offset.left, maxLeft))});
    }

    function popupHead(title, onBack) {
        const $head = $('<div class="pl-pop-head"/>');
        if (onBack) {
            $head.append($('<a><i class="fa fa-chevron-left"></i></a>').attr('title', L.text.filterable).on('click', onBack));
        }
        return $head.append($('<span class="pl-pop-title"/>').text(title),
            $('<a><i class="fa fa-times"></i></a>').attr('title', L.text.close).on('click', closePopups));
    }

    /* "+": list of filterable fields, the visible columns first, then all fields A-Z */
    function openFieldList($anchor) {
        const table = currentTable();
        const fields = Object.keys((catalog[table] || {}).fields || {});
        const common = [];
        (state.mode === 'top' ? [] : state.columns).forEach(column => {
            const field = columnField(column, table);
            if (field && !common.includes(field)) {
                common.push(field);
            }
        });
        const all = fields.slice().sort((x, y) => fieldLabel(x).localeCompare(fieldLabel(y)));
        const $editor = $('#pl-editor').empty().show();
        const $find = $('<input type="text" class="form-control" autocomplete="off"/>').attr('placeholder', L.text.search_fields);
        const $list = $('<div class="pl-fieldlist"/>');

        function render() {
            const needle = $find.val().trim().toLowerCase();
            const match = f => !needle || fieldLabel(f).toLowerCase().includes(needle) || f.includes(needle);
            $list.empty();
            const add = f => $list.append($('<div/>').data('field', f).append(
                $('<span/>').text(fieldLabel(f)), $('<span class="pl-fieldid"/>').text(f)));
            const first = common.filter(match);
            first.forEach(add);
            const rest = all.filter(match);
            if (first.length && rest.length) {
                $list.append('<div class="pl-divider"/>');
            }
            rest.forEach(add);
            $list.children('div').not('.pl-divider').first().addClass('pl-hl');
        }

        $list.on('click', 'div', function () {
            const field = $(this).data('field');
            if (field) {
                openEditor(null, $anchor, field, true);
            }
        });
        $find.on('input', render).on('keydown', e => {
            const $items = $list.children('div').not('.pl-divider');
            const pos = $items.index($items.filter('.pl-hl'));
            if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
                e.preventDefault();
                const next = Math.max(0, Math.min($items.length - 1, pos + (e.key === 'ArrowDown' ? 1 : -1)));
                $items.removeClass('pl-hl').eq(next).addClass('pl-hl')[0].scrollIntoView({block: 'nearest'});
            } else if (e.key === 'Enter') {
                e.preventDefault();
                $items.filter('.pl-hl').click();
            } else if (e.key === 'Escape') {
                closePopups();
            }
        });
        $editor.append(
            popupHead(L.text.filterable),
            $('<div class="pl-pop-body"/>').append($find, $list),
            $('<div class="pl-pop-foot"/>').append(
                $('<button type="button" class="btn btn-default"/>').text(L.text.close).on('click', closePopups))
        );
        render();
        placePopup($editor, $anchor);
        $find.focus();
    }

    /**
     * filter popover for one field: operator buttons, NOT switch, values with suggestions and counts
     * @param {number|null} idx chip being edited, null for a new filter
     * @param {jQuery} $anchor element the popover is placed under
     * @param {string} presetField field of a new filter
     * @param {boolean} fromList opened from the field list (shows a back button)
     */
    function openEditor(idx, $anchor, presetField, fromList) {
        const table = currentTable();
        const fields = Object.keys((catalog[table] || {}).fields || {});
        const filter = idx === null || idx === undefined
            ? {field: presetField || (fields.includes('src') ? 'src' : fields[0]), op: null, values: [], negate: false}
            : JSON.parse(JSON.stringify(state.filters[idx]));
        if (!fieldSpec(filter.field, table)) {
            filter.field = fields[0];
        }
        const spec = fieldSpec(filter.field, table);
        filter.op = spec.ops.includes(filter.op) ? filter.op
            : (spec.ops.includes('eq') ? 'eq' : spec.ops[0]);
        const $editor = $('#pl-editor').empty().show();
        const $seg = $('<div class="pl-seg"/>');
        const $negate = $('<input type="checkbox"/>').prop('checked', filter.negate);
        const $values = $('<div class="pl-values"/>');
        const $input = $('<input type="text" class="form-control" autocomplete="off"/>').attr('placeholder', L.text.value_placeholder);
        const $suggestions = $('<div class="pl-suggestions"/>');

        spec.ops.forEach(op => $seg.append($('<button type="button" class="btn btn-default"/>').text(L.ops[op] || op)
            .toggleClass('active', op === filter.op).on('click', function () {
                filter.op = op;
                $seg.children().removeClass('active');
                $(this).addClass('active');
            })));

        function renderValues() {
            $values.empty();
            filter.values.forEach((value, vidx) => {
                $values.append($('<span class="pl-chip"/>').append(
                    $('<span/>').text(value),
                    $('<a><i class="fa fa-times"></i></a>').on('click', () => {
                        filter.values.splice(vidx, 1);
                        renderValues();
                        renderSuggestions(lastSuggestions);
                    })
                ));
            });
        }

        let lastSuggestions = [];
        function renderSuggestions(values) {
            lastSuggestions = values;
            $suggestions.empty();
            values.forEach(item => {
                const $row = $('<div/>').append($('<span/>').text(item.value), $('<span class="text-muted"/>').text(item.count))
                    .toggleClass('pl-selected', filter.values.includes(String(item.value)));
                $row.on('click', () => {
                    const pos = filter.values.indexOf(String(item.value));
                    if (pos >= 0) {
                        filter.values.splice(pos, 1);
                    } else {
                        filter.values.push(String(item.value));
                    }
                    renderValues();
                    renderSuggestions(lastSuggestions);
                });
                $suggestions.append($row);
            });
        }

        const loadSuggestions = debounce(function () {
            /* the backend leaves out filters on the same field, so the alternatives stay visible */
            api('suggest', request(table, {field: filter.field, prefix: $input.val()}),
                data => renderSuggestions(data ? data.values || [] : []));
        }, 250);

        function addTyped() {
            for (const value of splitQuoted($input.val(), /,/)) {
                if (value.trim() !== '' && !filter.values.includes(value.trim())) {
                    filter.values.push(value.trim());
                }
            }
            $input.val('');
            renderValues();
        }

        $negate.on('change', function () {
            filter.negate = $(this).is(':checked');
        });
        $input.on('keydown', function (e) {
            if (e.key === 'Enter') {
                e.preventDefault();
                if ($input.val().trim() === '') {
                    $apply.click();
                } else {
                    addTyped();
                }
            } else if (e.key === 'Escape') {
                closePopups();
            }
        }).on('input', loadSuggestions);

        const $apply = $('<button class="btn btn-primary" type="button"/>').text(L.text.apply).on('click', () => {
            addTyped();
            if (filter.values.length) {
                if (idx === null || idx === undefined) {
                    state.filters.push(filter);
                } else {
                    state.filters[idx] = filter;
                }
            } else if (idx !== null && idx !== undefined) {
                state.filters.splice(idx, 1);
            }
            closePopups();
            filtersChanged();
        });

        $editor.append(
            popupHead(`${L.text.filter}: ${fieldLabel(filter.field)}`, fromList ? () => openFieldList($anchor) : null),
            $('<div class="pl-pop-body"/>').append(
                $('<div class="pl-oprow"/>').append($seg,
                    $('<label class="pl-switch"/>').append($negate, '<span class="pl-knob"></span>', $('<span/>').text(L.text.not))),
                $values, $input,
                $('<div class="pl-sugg-title"/>').text(L.text.suggestions), $suggestions
            ),
            $('<div class="pl-pop-foot"/>').append($apply,
                $('<button class="btn btn-default" type="button"/>').text(L.text.cancel).on('click', closePopups))
        );
        renderValues();
        placePopup($editor, $anchor);
        $input.focus();
        loadSuggestions();
    }

    function closePopups() {
        $('#pl-editor').hide().empty();
        $('#pl-cellmenu').hide().empty();
    }

    /* -- cell value menu (filter by / exclude) */

    function openCellMenu(items, event) {
        const $menu = $('#pl-cellmenu').empty();
        items.forEach(([field, value]) => {
            if (value === null || value === undefined || value === '' || !fieldSpec(field)) {
                return;
            }
            const op = equalityOp(field, [String(value)], currentTable());
            const label = `${fieldLabel(field)}: ${value}`;
            $menu.append(
                $('<li/>').append($('<a/>').html(`<i class="fa fa-filter fa-fw"></i> ${esc(L.text.filter_by)} ${esc(label)}`)
                    .on('click', () => { closePopups(); addValueFilter(field, op, value, false); })),
                $('<li/>').append($('<a/>').html(`<i class="fa fa-ban fa-fw"></i> ${esc(L.text.exclude_value)} ${esc(label)}`)
                    .on('click', () => { closePopups(); addValueFilter(field, op, value, true); }))
            );
        });
        const copyValue = items.map(i => i[1]).find(v => v !== null && v !== undefined && v !== '');
        if (copyValue !== undefined) {
            $menu.append($('<li class="divider"/>'), $('<li/>').append($('<a/>')
                .html(`<i class="fa fa-clipboard fa-fw"></i> ${esc(L.text.copy)}`)
                .on('click', () => { closePopups(); navigator.clipboard && navigator.clipboard.writeText(String(copyValue)); })));
        }
        if ($menu.children().length) {
            $menu.css({top: event.pageY + 2, left: Math.min(event.pageX, $(window).width() - 320)}).show();
        }
    }

    /* -- columns: label, sort field, cell renderer and the (field, value) pairs a cell can filter on */

    /* card: hover card of the value ({type: 'ip'|'intf', value}), see ospolicy_hovercard.js */
    function val(field, value, html, card) {
        return {field: field, value: value, html: html === undefined ? esc(value) : html, card: card || null};
    }

    const hasCards = () => typeof OSPolicyCard !== 'undefined';
    const ipCard = (ip) => ip ? {type: 'ip', value: ip} : null;
    const intfCard = (name) => name ? {type: 'intf', value: name} : null;
    const MULTI_USER = '(multiple users)';
    /* user card: the identity history entry of this record (client address and time) */
    const userCard = (user, ip, time) => user && hasCards() && OSPolicyCard.types.user ?
        {type: 'user', value: OSPolicyCard.userValue(user, ip, time)} : null;

    /* firewall user of a record: name (or "multiple users"), its groups on hover; empty when unknown */
    function userHtml(user) {
        if (!user) {
            return '';
        }
        if (user === MULTI_USER) {
            return `<span class="pl-user pl-user-multi"><i class="fa fa-users"></i> ${esc(L.text.multiple_users || 'multiple users')}</span>`;
        }
        return `<span class="pl-user"><i class="fa fa-user"></i> ${esc(user)}</span>`;
    }

    function userParts(r, ip, time) {
        return [val('user', r.user, userHtml(r.user), userCard(r.user, ip, time))];
    }

    /* trigger attributes of a hover card on a jQuery element (no title, the card shows the full value) */
    function applyCard($el, card) {
        if (card && hasCards()) {
            $el.attr(OSPolicyCard.attrs(card.type, card.value)).removeAttr('title');
        }
        return $el;
    }

    /* interface key/description -> "port1 (LAN)" when the interface naming endpoint exists */
    let intfNames = {};

    function loadInterfaceNames() {
        return $.ajax({url: '/api/policy_net/interfaces/names', dataType: 'json', global: false}).then(data => {
            Object.values(data || {}).forEach(item => {
                if (item && item.name) {
                    const label = item.alias && item.alias !== item.name ? `${item.name} (${item.alias})` : item.name;
                    [item.alias, item.device, item.name].forEach(key => { if (key) { intfNames[key] = label; } });
                }
            });
        }, () => $.Deferred().resolve());
    }

    const fmtIntf = (name) => name ? (intfNames[name] || name) : '';

    function present(value) {
        return value !== null && value !== undefined && value !== '';
    }

    /* inline "name address" pair, the name in bold; wraps to two lines only when the column is narrow */
    function namedAddress(nameField, name, ipField, ip, port) {
        return [
            val(nameField, name, name ? `<span class="pl-name">${esc(name)}</span>` : ''),
            val(ipField, ip, ip ? (name ? `<span class="pl-mutedv">${fmtIp(port ? endpoint(ip, port) : ip)}</span>`
                : fmtIp(port ? endpoint(ip, port) : ip)) : '', ipCard(ip))
        ];
    }

    function policyBadge(name, seq) {
        if (!name) {
            return '';
        }
        return `<span class="pl-policy">${esc(name)}${present(seq) && seq !== 0 ? ` (${esc(seq)})` : ''}</span>`;
    }

    /* security profile pages, edited with #edit=<uuid> (see the engine modules) */
    const PROFILE_PAGES = {
        ips: '/ui/policy_ips/ips', webfilter: '/ui/policy_proxy/webfilter', av: '/ui/policy_proxy/antivirus',
        dnsfilter: '/ui/policy_dns/profile', filefilter: '/ui/policy_proxy/filefilter', geoip: '/ui/policy_geo/profile'
    };
    const SSL_PAGES = {proxy: '/ui/policy_proxy/ssl', flow: '/ui/policy_ips/certificate'};
    const ENGINE_ICONS = {
        ips: 'fa-shield', ssl: 'fa-unlock-alt', webfilter: 'fa-filter', av: 'fa-bug', dnsfilter: 'fa-globe', dnsbl: 'fa-globe',
        app: 'fa-th-large', filefilter: 'fa-file-o', geoip: 'fa-flag'
    };
    const SEC_CLASS = {block: 'pl-sec-block', monitor: 'pl-sec-monitor', alert: 'pl-sec-monitor', allow: 'pl-sec-allow',
        exempt: 'pl-sec-allow', warn: 'pl-sec-monitor', auth: 'pl-sec-monitor', proceed: 'pl-sec-proceed',
        authenticated: 'pl-sec-proceed', authfail: 'pl-sec-block', override: 'pl-sec-proceed', ovrfail: 'pl-sec-block'};

    function profileUrl(row) {
        if (!row.profile_uuid) {
            return null;
        }
        let page = PROFILE_PAGES[row.category];
        if (row.category === 'ssl') {
            /* certificate inspection (flow, IPS module) or SSL inspection of the proxy */
            page = /^(Blocked|Monitored) by certificate inspection/.test(row.signature || '') ? SSL_PAGES.flow : SSL_PAGES.proxy;
        }
        return page ? `${page}#edit=${encodeURIComponent(row.profile_uuid)}` : null;
    }

    function policyUrl(uuid) {
        return /^[0-9a-f-]{36}$/i.test(uuid || '') ? '/ui/policy/policy?' + new URLSearchParams({highlight: uuid}).toString() : null;
    }

    function engineLabel(category) {
        return L.text['engine_' + category] || category || '';
    }

    /* action badge of a security event: Blocked red, Monitored / Warned amber, Proceeded amber outline, Allowed grey */
    function secBadge(action) {
        const text = L.text['sec_' + action] || action || '';
        return `<span class="pl-sec-badge ${SEC_CLASS[action] || 'pl-sec-allow'}">${esc(text)}</span>`;
    }

    /* security column of a session: shield coloured by the strongest verdict, its text */
    function securityHtml(row) {
        if (!row.sec_action && !row.sec_count) {
            return '';
        }
        const count = row.sec_count > 1 ? ` <span class="pl-sec-count">${esc(row.sec_count)}</span>` : '';
        return `<span class="pl-sec ${SEC_CLASS[row.sec_action] || 'pl-sec-allow'}"><i class="fa fa-shield"></i>` +
            `<span class="pl-sec-text">${esc(row.sec_summary || '')}</span>${count}</span>`;
    }

    /* verdict text without its "Blocked by <engine> '<profile>':" lead (shown in their own columns) */
    function shortVerdict(text) {
        return String(text || '').replace(/^(Blocked|Monitored|Allowed|Not decrypted) by [^']*'[^']*':\s*/, '');
    }

    function resultHtml(row) {
        const accept = row.action === 'accept' || row.action === 'pass';
        /* blocked by a security profile: "Deny: <engine>" (the engine named by the verdict) */
        const engine = row.sec_action === 'block' ? (/^Blocked by (.+?) '/.exec(row.sec_summary || '') || [])[1] : null;
        const label = accept ? L.text.accept : (engine ? `${L.text.deny}: ${engine}` :
            (row.sec_action === 'block' ? L.text.deny_security : L.text.deny));
        let volume = '';
        if (present(row.bytes_out) || present(row.bytes_in)) {
            volume = ` <span class="pl-mutedv">(${esc(fmtBytes(row.bytes_out || 0))} / ${esc(fmtBytes(row.bytes_in || 0))})</span>`;
        }
        return `<span class="pl-result ${accept ? 'pl-accept' : 'pl-deny'}"><i class="fa ${accept ? 'fa-check' : 'fa-ban'}"></i>` +
            `<span class="pl-result-text">${esc(label)}</span>${volume}</span>`;
    }

    /* closed sessions: their duration; open ones: a "running" dot and the time since they started */
    function durationHtml(row) {
        if (row.status !== 'open') {
            return esc(fmtDuration(row.duration));
        }
        const elapsed = row.start_time ? Math.max(0, Math.floor(Date.now() / 1000) - row.start_time) : null;
        const text = elapsed === null ? '' : fmtDuration(elapsed);
        return `<span class="pl-open" title="${esc(L.text.open + (text ? ' (' + text + ')' : ''))}">` +
            `<i class="fa fa-circle"></i>${esc(text || L.text.open)}</span>`;
    }

    /* date and time as two parts: one line when there is room, stacked in a narrow table */
    function timeParts(epoch) {
        const text = fmtTime(epoch).split(' ');
        return [val(null, null, esc(text[0] || '')), val(null, null, esc(text[1] || ''))];
    }

    /*
     * prio: 1 always shown, 2 hidden when the table is narrow, 3 hidden first (see ospolicy_report.css)
     * filter: field of the header funnel, w: width in em (overrides WIDTHS), wrap: cell may take more than one line
     * The table uses a fixed layout: columns listed in WIDTHS get that width (em), the others (addresses,
     * policy, messages) share the rest, cells stay on one line and end in an ellipsis (full value in the title).
     */
    const WIDTHS = {
        time: 11, srcport: 6, dstport: 6.5, service: 7, app: 9, application: 11, action: 10, intf: 12, country: 7, bytes: 11,
        packets: 7, duration: 7.5, nat: 11, proto: 6, ipver: 5, srcmac: 10.5, status: 6.5, category: 9,
        severity: 7.5, class: 10, subtype: 9, user: 9, sid: 7
    };
    /* a column's own width (w, 0 = shared) wins over the default of its id */
    const columnWidth = (column) => column.w !== undefined ? column.w : (WIDTHS[column.id] || 0);

    /* shortest a shared (flexible) column may get before the table scrolls inside its frame */
    const FLEX_MIN = 8;

    /*
     * Column widths dragged at a header edge (px) win over WIDTHS and the shared layout; kept per page, table
     * and column. A double-click on the edge fits the column to the rows shown.
     */
    const RESIZE_MIN = 40;

    function widthsKey() {
        return 'policy_report.widths.' + window.location.pathname + '.' + state.table;
    }

    function loadWidths() {
        try {
            const saved = JSON.parse(window.localStorage.getItem(widthsKey()) || 'null');
            return saved && typeof saved === 'object' ? saved : {};
        } catch (e) {
            return {};
        }
    }

    function userWidth(column, saved) {
        const width = (saved || loadWidths())[column.id];
        return typeof width === 'number' && isFinite(width) && width >= RESIZE_MIN ? Math.round(width) : 0;
    }

    function setColumnWidth(th, width) {
        width = Math.max(RESIZE_MIN, Math.round(width));
        $(th).css('width', width + 'px').data('px', width).data('width', 0).removeClass('pl-flex').addClass('pl-user-w');
        fitTable();
        return width;
    }

    function saveWidth(id, width) {
        const saved = loadWidths();
        saved[id] = width;
        window.localStorage.setItem(widthsKey(), JSON.stringify(saved));
    }

    function startResize(e) {
        if (e.button !== 0) {
            return;
        }
        e.preventDefault();
        e.stopPropagation();
        const th = $(this).closest('th')[0];
        const startX = e.clientX;
        const startWidth = th.getBoundingClientRect().width;
        let width = null;
        document.body.classList.add('pl-resizing');
        const move = (ev) => {
            width = setColumnWidth(th, startWidth + ev.clientX - startX);
        };
        const up = () => {
            document.removeEventListener('mousemove', move);
            document.removeEventListener('mouseup', up);
            document.body.classList.remove('pl-resizing');
            if (width !== null) {
                saveWidth($(th).data('column'), width);
            }
        };
        document.addEventListener('mousemove', move);
        document.addEventListener('mouseup', up);
    }

    /* widest cell of the column (in one line, as the cells show it) and the header title */
    function fitColumn(th) {
        const index = $(th).index();
        const fontSize = parseFloat(window.getComputedStyle(th).fontSize) || 13;
        const probe = $('<div class="pl-measure" aria-hidden="true"/>').appendTo($(th).closest('.pl-scroll'));
        let widest = 0;
        let padding = 0;
        try {
            $('#pl-table tbody tr').each(function () {
                const td = this.children[index];
                const cell = td ? td.querySelector('.pl-cell') : null;
                if (!cell) {
                    return;
                }
                if (!padding) {
                    const style = window.getComputedStyle(td);
                    padding = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
                }
                const copy = $(cell).clone().appendTo(probe)[0];
                widest = Math.max(widest, copy.getBoundingClientRect().width);
            });
        } finally {
            probe.remove();
        }
        let title = 0;
        $(th).children(':not(.pl-col-resize)').each(function () {
            title += this.getBoundingClientRect().width + (parseFloat(window.getComputedStyle(this).marginLeft) || 0);
        });
        const style = window.getComputedStyle(th);
        const thPadding = parseFloat(style.paddingLeft) + parseFloat(style.paddingRight);
        return Math.min(Math.max(widest + (padding || thPadding) + 2, title + thPadding + 2), 60 * fontSize);
    }

    const COLUMNS = {
        sessions: [
            {id: 'time', sort: 'time', show: true, prio: 1, filter: null,
                cell: r => timeParts(r.start_time)},
            {id: 'src', sort: 'src', show: true, prio: 1, filter: 'src',
                cell: r => namedAddress('srcdevice', r.src_device, 'src', r.src_ip)},
            {id: 'user', sort: 'user', show: true, prio: 2, filter: 'user', cell: r => userParts(r, r.src_ip, r.start_time)},
            {id: 'srcport', sort: 'srcport', show: false, prio: 3, cell: r => [val('srcport', r.src_port)]},
            {id: 'dst', sort: 'dst', show: true, prio: 1, filter: 'dst',
                cell: r => namedAddress('hostname', r.hostname || r.dst_device, 'dst', r.dst_ip)
                    .map((part, i) => i === 0 && !r.hostname && r.dst_device ? Object.assign(part, {field: 'dstdevice'}) : part)},
            {id: 'dstport', sort: 'dstport', show: false, prio: 3, cell: r => [val('dstport', r.dst_port)]},
            {id: 'service', sort: 'service', show: true, prio: 2, cell: r => [val('service', r.service)]},
            {id: 'app', sort: 'app', show: false, prio: 3, cell: r => [val('app', r.app)]},
            /* Application Control: application name and category */
            {id: 'application', sort: 'application', show: true, prio: 2, filter: 'application', cell: r => [val('application',
                r.application), val('appcat', r.app_category, r.app_category ? `<span class="pl-sub">${esc(r.app_category)}</span>` : '')]},
            {id: 'action', sort: 'action', show: true, prio: 1, nowrap: true, cell: r => [val('action', r.action, resultHtml(r))]},
            {id: 'policy', sort: 'policy', show: true, prio: 1, cell: r => [val('policy', r.policy_name,
                policyBadge(r.policy_name, r.policy_seq))]},
            {id: 'security', sort: 'security', show: true, prio: 2, filter: 'security', cell: r => [val('security',
                r.sec_summary, securityHtml(r))]},
            {id: 'intf', sort: null, show: false, prio: 2, cell: r => [val('srcintf', r.in_intf, esc(fmtIntf(r.in_intf)),
                intfCard(r.in_intf)), val(null, null, r.out_intf ? '<i class="fa fa-long-arrow-right pl-arrow"></i> ' : ''),
                val('dstintf', r.out_intf, esc(fmtIntf(r.out_intf)), intfCard(r.out_intf))]},
            {id: 'country', sort: 'dstcountry', show: false, prio: 3, cell: r => [val('dstcountry', r.dst_country),
                val('srccountry', r.src_country, r.src_country ? `<span class="pl-sub">${esc(r.src_country)}</span>` : '')]},
            {id: 'bytes', sort: 'bytes', show: false, prio: 3, nowrap: true, cell: r => [val(null, null,
                r.bytes_out === null && r.bytes_in === null ? '' :
                `<i class="fa fa-arrow-up pl-arrow"></i> ${esc(fmtBytes(r.bytes_out))} <i class="fa fa-arrow-down pl-arrow"></i> ${esc(fmtBytes(r.bytes_in))}`)]},
            {id: 'packets', sort: 'packets', show: false, prio: 3, cell: r => [val(null, null,
                esc(`${r.pkts_out ?? ''} / ${r.pkts_in ?? ''}`))]},
            {id: 'duration', sort: 'duration', show: true, prio: 3, nowrap: true, cell: r => [val(null, null,
                durationHtml(r))]},
            {id: 'nat', sort: 'natsrc', show: true, prio: 3, filter: 'natsrc', cell: r => [val('natsrc', r.nat_src_ip,
                r.nat_src_ip ? esc(endpoint(r.nat_src_ip, r.nat_src_port)) : '', ipCard(r.nat_src_ip)), val('natdst', r.nat_dst_ip,
                r.nat_dst_ip ? `<span class="pl-sub">${esc(endpoint(r.nat_dst_ip, r.nat_dst_port))}</span>` : '',
                ipCard(r.nat_dst_ip))]},
            {id: 'proto', sort: 'proto', show: false, prio: 3, cell: r => [val('proto', r.proto)]},
            {id: 'ipver', sort: 'ipver', show: false, prio: 3, cell: r => [val('ipver', r.ipver)]},
            {id: 'srcmac', sort: 'srcmac', show: false, prio: 3, cell: r => [val('srcmac', r.src_mac)]},
            {id: 'status', sort: 'status', show: false, prio: 3, cell: r => [val('status', r.status)]}
        ],
        security: [
            {id: 'time', sort: 'time', show: true, prio: 1, filter: null, cell: r => timeParts(r.time)},
            {id: 'category', sort: 'category', show: true, prio: 2, cell: r => [val('category', r.category,
                `<i class="fa ${ENGINE_ICONS[r.category] || 'fa-shield'} pl-arrow"></i> ${esc(engineLabel(r.category))}`)]},
            {id: 'action', sort: 'action', show: true, prio: 1, nowrap: true, cell: r => [val('action', r.action, secBadge(r.action))]},
            {id: 'severity', sort: 'severity', show: false, prio: 3, cell: r => [val('severity', r.severity)]},
            {id: 'signature', sort: 'signature', show: true, prio: 1, cell: r => [val('signature', r.signature,
                esc(shortVerdict(r.signature)))]},
            {id: 'profile', sort: 'profile', show: true, prio: 2, cell: r => [val('profile', r.profile_name,
                r.profile_name ? `<span class="pl-name">${esc(r.profile_name)}</span>` : '')]},
            {id: 'policy', sort: 'policy', show: true, prio: 2, cell: r => [val('policy', r.policy_name,
                policyBadge(r.policy_name, null))]},
            {id: 'class', sort: 'class', show: false, prio: 3, cell: r => [val('class', r.class)]},
            {id: 'src', sort: 'src', show: true, prio: 1, filter: 'src',
                cell: r => namedAddress('srcdevice', r.src_device, 'src', r.src_ip, r.src_port)},
            {id: 'user', sort: 'user', show: true, prio: 2, filter: 'user', cell: r => userParts(r, r.src_ip, r.time)},
            {id: 'dst', sort: 'dst', show: true, prio: 1, filter: 'dst',
                cell: r => namedAddress('hostname', r.hostname, 'dst', r.dst_ip, r.dst_port)},
            {id: 'proto', sort: 'proto', show: false, prio: 3, cell: r => [val('proto', r.proto)]},
            {id: 'app', sort: 'app', show: false, prio: 3, cell: r => [val('app', r.app)]},
            {id: 'application', sort: 'application', show: false, prio: 3, cell: r => [val('application', r.application)]},
            {id: 'country', sort: 'dstcountry', show: false, prio: 3, filter: 'dstcountry', cell: r => [val('dstcountry', r.dst_country)]},
            {id: 'sid', sort: 'sid', show: false, prio: 3, cell: r => [val('sid', r.sid)]},
            {id: 'url', sort: 'url', show: false, prio: 3, cell: r => [val('url', r.url)]},
            {id: 'session', sort: 'session', show: true, prio: 3, w: 6, filter: 'session', cell: r => [val(null, null,
                r.session_id ? `<a class="pl-session-link" href="${esc(sessionUrl(r.session_id))}" title="${esc(L.text.open_session)}">` +
                    '<i class="fa fa-exchange"></i></a>' : '')]}
        ],
        /* show: true / false, or by event type (t: '' for all events) */
        events: [
            {id: 'time', sort: 'time', show: true, prio: 1, filter: null, cell: r => timeParts(r.time)},
            {id: 'severity', sort: 'severity', show: true, prio: 1, w: 11, label: () => fieldLabel('level'),
                cell: r => [val('severity', r.severity, levelHtml(r.severity))]},
            {id: 'type', sort: 'type', show: t => !t, prio: 2, w: 7, cell: r => [val('type', r.type,
                esc(L.text['type_' + r.type] || r.type || ''))]},
            {id: 'subtype', sort: 'subtype', show: false, prio: 3, label: () => L.text.subtype_col || fieldLabel('subtype'),
                cell: r => [val('subtype', r.subtype)]},
            {id: 'action', sort: 'action', show: t => ['vpn', 'user'].includes(t), prio: 2, w: 9,
                cell: r => [val('action', r.action)]},
            {id: 'status', sort: 'status', show: t => ['vpn', 'user', 'sdwan', 'ha', 'router'].includes(t), prio: 2, w: 8,
                cell: r => [val('status', r.status, statusHtml(r.status))]},
            {id: 'user', sort: 'user', show: t => ['', 'system', 'vpn', 'user'].includes(t), prio: 2,
                cell: r => [val('user', r.user, userHtml(r.user))]},
            {id: 'src', sort: 'src', show: t => ['system', 'vpn', 'user'].includes(t), prio: 2, w: 12,
                cell: r => [val('src', r.src_ip, fmtIp(r.src_ip), ipCard(r.src_ip))]},
            {id: 'intf', sort: 'intf', show: t => ['router', 'sdwan', 'ha'].includes(t), prio: 3, cell: r => [val('intf',
                r.interface, esc(fmtIntf(r.interface)), intfCard(r.interface))]},
            {id: 'object', sort: 'object', show: t => ['vpn', 'sdwan', 'user'].includes(t), prio: 2, w: 11,
                label: () => L.text['object_' + state.evtype] || fieldLabel('object'), cell: r => [val('object', r.object)]},
            {id: 'category', sort: 'category', show: false, prio: 3, cell: r => [val('category', r.category)]},
            {id: 'message', sort: null, show: true, prio: 1, filter: 'message', cell: r => [val(null, null,
                repeatHtml(r) + esc(r.message))]},
            {id: 'logdesc', sort: 'logdesc', show: t => ['', 'system', 'router'].includes(t), prio: 3, w: 15,
                cell: r => [val('logdesc', r.logdesc)]},
            {id: 'reason', sort: 'reason', show: t => t === 'user', prio: 2, w: 14, cell: r => [val('reason', r.reason)]}
        ]
    };

    /* -- events: level, status, repetitions, event type selector */

    /* level as a bar of seven steps (information 1 .. emergency 7) and its name */
    function levelHtml(level) {
        const rank = LEVEL_RANK[level] !== undefined ? LEVEL_RANK[level] : 1;
        let steps = '';
        for (let i = 1; i <= 7; i++) {
            steps += `<i${i <= rank ? ' class="on"' : ''}></i>`;
        }
        return `<span class="pl-level pl-level-${esc(level || 'info')}"><span class="pl-level-bar">${steps}</span>` +
            `${esc(L.text['level_' + level] || level || '')}</span>`;
    }

    function statusHtml(status) {
        if (!status) {
            return '';
        }
        const kind = STATUS_GOOD.includes(status) ? 'pl-st-good' : (STATUS_BAD.includes(status) ? 'pl-st-bad' : '');
        return `<span class="pl-evstatus ${kind}">${esc(status)}</span>`;
    }

    /* identical messages collapsed into one record by the collector: "n×" before the message, last time on hover */
    function repeatHtml(row) {
        if (!(row.repeat > 1)) {
            return '';
        }
        const last = row.last_time ? ` title="${esc(L.text.last_repeat + ' ' + fmtTime(row.last_time))}"` : '';
        return `<span class="pl-repeat"${last}>${esc(L.text.repeated.replace('%n', row.repeat))}</span> `;
    }

    /* the event type of the filters: one "type is X" filter, '' for all events */
    function eventType() {
        const types = state.filters.filter(f => f.field === 'type');
        const one = types.length === 1 && types[0].op === 'eq' && !types[0].negate && types[0].values.length === 1;
        return one && EVENT_TYPES.includes(types[0].values[0]) ? types[0].values[0] : '';
    }

    /* the selector and the default columns follow the type filter (chips, links, saved filters) */
    function syncEventType() {
        if (state.mode !== 'events') {
            return;
        }
        const type = eventType();
        const $select = $('#pl-evtype').val(type);
        const dropdown = window.OSPolicy && OSPolicy.dropdown && OSPolicy.dropdown.get ? OSPolicy.dropdown.get($select[0]) : null;
        if (dropdown) {
            dropdown.refresh();
        }
        if (type !== state.evtype) {
            loadColumns();
        }
    }

    const columnLabel = (column) => column.label ? column.label() : fieldLabel(column.id);
    const columnDefault = (column) => typeof column.show === 'function' ? column.show(state.evtype || '') : column.show;

    /* the field a column header filters on */
    function columnField(column, table = state.table) {
        const field = column.filter !== undefined ? column.filter : column.id;
        return field && fieldSpec(field, table) ? field : null;
    }

    function columnsKey() {
        /* bump the version when the default columns change, so old saved choices don't hide them */
        if (state.mode === 'events') {
            return 'policy_report.columns.v5.events.' + (state.evtype || 'all');
        }
        return 'policy_report.columns.v4.' + state.mode;
    }

    /*
     * Column order (header drag or the column chooser): ids of all columns of the table, kept per page and table
     * like the widths. A column the saved order does not know follows the column it follows in COLUMNS.
     */
    function orderKey() {
        return 'policy_report.order.' + window.location.pathname + '.' + state.table;
    }

    function orderedColumns() {
        const columns = COLUMNS[state.table] || [];
        let saved = null;
        try {
            saved = JSON.parse(window.localStorage.getItem(orderKey()) || 'null');
        } catch (e) {
            saved = null;
        }
        if (!Array.isArray(saved)) {
            return columns.slice();
        }
        const known = new Set(columns.map(c => c.id));
        const ids = saved.filter((id, i) => known.has(id) && saved.indexOf(id) === i);
        columns.forEach((column, i) => {
            if (ids.includes(column.id)) {
                return;
            }
            let pos = 0;
            for (let j = i - 1; j >= 0; j--) {
                const k = ids.indexOf(columns[j].id);
                if (k !== -1) {
                    pos = k + 1;
                    break;
                }
            }
            ids.splice(pos, 0, column.id);
        });
        return ids.map(id => columns.find(c => c.id === id));
    }

    /* move column `id` before (after: behind) column `target`, then show the table and the chooser again */
    function moveColumn(id, target, after) {
        const ids = orderedColumns().map(c => c.id);
        const from = ids.indexOf(id);
        if (from === -1 || id === target) {
            return;
        }
        ids.splice(from, 1);
        const to = ids.indexOf(target);
        if (to === -1) {
            return;
        }
        ids.splice(after ? to + 1 : to, 0, id);
        window.localStorage.setItem(orderKey(), JSON.stringify(ids));
        const shown = new Set(state.columns.map(c => c.id));
        state.columns = orderedColumns().filter(c => shown.has(c.id));
        renderPicker();
        renderTable();
    }

    function loadColumns() {
        if (state.mode === 'events') {
            state.evtype = eventType();
        }
        let saved = null;
        try {
            saved = JSON.parse(window.localStorage.getItem(columnsKey()));
        } catch (e) {
            saved = null;
        }
        const columns = orderedColumns();
        state.columns = Array.isArray(saved) ? columns.filter(c => saved.includes(c.id)) : columns.filter(columnDefault);
        renderPicker();
    }

    /*
     * Column chooser: the shown columns in their order (drag a row or use the arrows, untick to hide), then the
     * hidden ones A-Z (tick to show, the column comes back at its place in the order); "Reset columns" restores
     * shown columns, order and widths.
     */
    function renderPicker() {
        const $picker = $('#pl-columns');
        const scroll = $picker.scrollTop();
        const focused = $picker.find(':focus').closest('.pl-colrow').data('column');
        const focusUp = $picker.find(':focus').hasClass('pl-colrow-up');
        $picker.empty().off('.plpicker');
        const columns = orderedColumns();
        const shown = new Set(state.columns.map(c => c.id));
        const active = columns.filter(c => shown.has(c.id));
        const inactive = columns.filter(c => !shown.has(c.id))
            .sort((a, b) => columnLabel(a).localeCompare(columnLabel(b)));
        const toggle = (column, on) => {
            const ids = orderedColumns().filter(c => (c.id === column.id ? on : shown.has(c.id))).map(c => c.id);
            window.localStorage.setItem(columnsKey(), JSON.stringify(ids));
            state.columns = orderedColumns().filter(c => ids.includes(c.id));
            renderPicker();
            renderTable();
        };
        const box = (column) => $('<label class="pl-colrow-label"/>').append($('<input type="checkbox"/>')
            .prop('checked', shown.has(column.id)).on('change', function () {
                toggle(column, this.checked);
            }), $('<span/>').text(columnLabel(column)));
        const arrow = (cls, icon, title, disabled, fn) => $('<button type="button" class="pl-colrow-arrow"/>').addClass(cls)
            .attr({title: title, 'aria-label': title}).prop('disabled', disabled)
            .append(`<i class="fa ${icon}"></i>`).on('click', function (e) {
                e.preventDefault();
                fn();
            });
        const $active = $('<div class="pl-collist pl-collist--active"/>');
        active.forEach((column, i) => {
            const label = columnLabel(column);
            $active.append($('<div class="pl-colrow"/>').data('column', column.id).attr('data-column', column.id).append(
                $('<span class="pl-colrow-grip" aria-hidden="true"><i class="fa fa-bars"></i></span>')
                    .attr('title', L.text.drag_column || 'Drag to change the column order'),
                box(column),
                $('<span class="pl-colrow-arrows"/>').append(
                    arrow('pl-colrow-up', 'fa-chevron-up', (L.text.move_up || 'Move up') + ': ' + label, i === 0,
                        () => moveColumn(column.id, active[i - 1].id, false)),
                    arrow('pl-colrow-down', 'fa-chevron-down', (L.text.move_down || 'Move down') + ': ' + label, i === active.length - 1,
                        () => moveColumn(column.id, active[i + 1].id, true)))));
        });
        $active.on('mousedown', '.pl-colrow', pickerDragStart);
        $picker.append($('<div class="pl-colhead"/>').text(`${L.text.active_columns || 'Active columns'} (${active.length})`), $active);
        if (inactive.length) {
            $picker.append($('<div class="pl-colhead"/>').text(`${L.text.inactive_columns || 'Inactive columns'} (${inactive.length})`),
                $('<div class="pl-collist pl-collist--off"/>').append(inactive.map(column => $('<div class="pl-colrow pl-colrow--off"/>')
                    .append(box(column)))));
        }
        $picker.append($('<hr/>'), $('<a href="#" class="pl-columns-reset"/>').text(L.text.reset_columns || 'Reset columns')
            .on('click', function (e) {
                e.preventDefault();
                window.localStorage.removeItem(columnsKey());
                window.localStorage.removeItem(orderKey());
                window.localStorage.removeItem(widthsKey());
                loadColumns();
                renderTable();
            }));
        $picker.on('click.plpicker', e => e.stopPropagation());
        $picker.scrollTop(scroll);
        if (focused) {
            const $row = $picker.find('.pl-colrow').filter(function () {
                return $(this).data('column') === focused;
            });
            const $target = $row.find(focusUp ? '.pl-colrow-up:not(:disabled)' : '.pl-colrow-down:not(:disabled)');
            ($target.length ? $target : $row.find('input')).trigger('focus');
        }
    }

    /* drag a row of the chooser's shown columns to another place */
    function pickerDragStart(e) {
        if (e.button !== 0 || $(e.target).closest('input, button').length) {
            return;
        }
        e.preventDefault();
        const row = this;
        const $list = $(row).closest('.pl-collist');
        const rows = $list.children('.pl-colrow').get();
        const startY = e.clientY;
        let dragging = false;
        let target = null;
        const move = (ev) => {
            if (!dragging && Math.abs(ev.clientY - startY) < 4) {
                return;
            }
            dragging = true;
            $(row).addClass('pl-dragging');
            $list.addClass('pl-sorting');
            $(rows).removeClass('pl-drop-before pl-drop-after');
            target = null;
            for (const r of rows) {
                const rect = r.getBoundingClientRect();
                target = {row: r, after: ev.clientY >= rect.top + rect.height / 2};
                if (!target.after) {
                    break;
                }
            }
            if (target && target.row !== row) {
                $(target.row).addClass(target.after ? 'pl-drop-after' : 'pl-drop-before');
            }
        };
        const up = () => {
            document.removeEventListener('mousemove', move);
            document.removeEventListener('mouseup', up);
            $(row).removeClass('pl-dragging');
            $list.removeClass('pl-sorting');
            $(rows).removeClass('pl-drop-before pl-drop-after');
            if (dragging && target && target.row !== row) {
                moveColumn($(row).data('column'), $(target.row).data('column'), target.after);
            }
        };
        document.addEventListener('mousemove', move);
        document.addEventListener('mouseup', up);
    }

    /*
     * Header drag: press on a header (not its resize edge or filter funnel) and move sideways; the header follows
     * the pointer, a bar marks the drop place. A click without moving still sorts.
     */
    function headerDragStart(e) {
        if (e.button !== 0 || $(e.target).closest('.pl-col-resize, .pl-th-filter').length) {
            return;
        }
        const th = this;
        const $table = $('#pl-table');
        const startX = e.clientX;
        let ghost = null;
        let target = null;
        const headers = () => $table.find('thead th').filter(function () {
            return window.getComputedStyle(this).display !== 'none';
        }).get();
        const move = (ev) => {
            if (!ghost && Math.abs(ev.clientX - startX) < 6) {
                return;
            }
            ev.preventDefault();
            if (!ghost) {
                const rect = th.getBoundingClientRect();
                ghost = $('<div class="pl-th-ghost" aria-hidden="true"/>').text($(th).children('span').first().text())
                    .css({width: rect.width + 'px', height: rect.height + 'px', top: rect.top + 'px'})
                    .data('dx', startX - rect.left).appendTo(document.body);
                $(th).addClass('pl-th-moving');
                document.body.classList.add('pl-col-dragging');
                if (window.getSelection) {
                    window.getSelection().removeAllRanges();
                }
            }
            ghost.css('left', (ev.clientX - ghost.data('dx')) + 'px');
            $table.find('thead th').removeClass('pl-drop-before pl-drop-after');
            target = null;
            for (const h of headers()) {
                const rect = h.getBoundingClientRect();
                target = {th: h, after: ev.clientX >= rect.left + rect.width / 2};
                if (!target.after) {
                    break;
                }
            }
            if (target && target.th !== th) {
                $(target.th).addClass(target.after ? 'pl-drop-after' : 'pl-drop-before');
            }
        };
        const up = () => {
            document.removeEventListener('mousemove', move, true);
            document.removeEventListener('mouseup', up, true);
            if (!ghost) {
                return;
            }
            ghost.remove();
            document.body.classList.remove('pl-col-dragging');
            $(th).removeClass('pl-th-moving');
            $table.find('thead th').removeClass('pl-drop-before pl-drop-after');
            /* the click that ends the drag must not sort the column */
            const swallow = (ev) => {
                ev.stopPropagation();
                ev.preventDefault();
            };
            document.addEventListener('click', swallow, true);
            window.setTimeout(() => document.removeEventListener('click', swallow, true), 0);
            if (target && target.th !== th) {
                moveColumn($(th).data('column'), $(target.th).data('column'), target.after);
            }
        };
        document.addEventListener('mousemove', move, true);
        document.addEventListener('mouseup', up, true);
    }

    /* -- list view */

    function renderTable() {
        const $head = $('#pl-table thead').empty();
        const $body = $('#pl-table tbody').empty();
        const $tr = $('<tr/>');
        const filtered = new Set(state.filters.map(f => f.field));
        const saved = loadWidths();
        state.columns.forEach(column => {
            const px = userWidth(column, saved);
            const width = px ? 0 : columnWidth(column);
            const $th = $('<th/>').addClass('pl-p' + (column.prio || 1)).addClass('pl-c-' + column.id)
                .toggleClass('pl-flex', !width && !px).toggleClass('pl-user-w', !!px)
                .css('width', px ? px + 'px' : (width ? width + 'em' : '')).data('width', width).data('px', px)
                .data('column', column.id);
            const $label = $('<span/>').text(columnLabel(column));
            $th.append($label);
            if (column.sort) {
                $label.addClass('pl-th-sort').on('click', () => {
                    state.order = state.sort === column.sort && state.order === 'desc' ? 'asc' : 'desc';
                    state.sort = column.sort;
                    state.offset = 0;
                    writeHash();
                    reload();
                });
                if (state.sort === column.sort) {
                    $label.append(` <i class="fa fa-caret-${state.order === 'desc' ? 'down' : 'up'}"></i>`);
                }
            }
            const field = columnField(column);
            if (field) {
                $th.append($('<a class="pl-th-filter"><i class="fa fa-filter"></i></a>')
                    .toggleClass('pl-active', filtered.has(field))
                    .attr('title', L.text.filter_column)
                    .on('click', function (e) {
                        e.stopPropagation();
                        const idx = state.filters.findIndex(f => f.field === field);
                        openEditor(idx >= 0 ? idx : null, $(this).closest('th'), field);
                    }));
            }
            $th.append($('<span class="pl-col-resize"/>')
                .attr('title', L.text.resize_column || 'Drag to resize, double-click to fit the content'));
            $tr.append($th);
        });
        $head.append($tr);
        if (!state.rows.length) {
            $body.append($('<tr/>').append($(`<td colspan="${state.columns.length}" class="text-muted pl-empty"/>`)
                .text(L.text.no_data)));
            fitTable();
            return;
        }
        fitTable();
        state.rows.forEach((row, ridx) => {
            const $row = $('<tr/>').data('ridx', ridx).toggleClass('pl-new', row._new === true)
                .toggleClass('pl-selected', row.id === state.selected);
            state.columns.forEach(column => {
                const $cell = $('<div class="pl-cell"/>').toggleClass('pl-nowrap', column.nowrap === true)
                    .toggleClass('pl-wrap', column.wrap === true);
                const items = [];
                column.cell(row).forEach(part => {
                    if (!part.html) {
                        return;
                    }
                    if (part.field && present(part.value)) {
                        items.push([part.field, part.value]);
                        $cell.append(applyCard($('<span class="pl-val"/>').html(part.html).attr('title', String(part.value))
                            .data('items', [[part.field, part.value]]), part.card));
                    } else {
                        $cell.append($('<span/>').html(part.html));
                    }
                });
                if (!items.length && !column.wrap) {
                    /* truncated plain cells (time, duration, ...) show their full text on hover */
                    $cell.attr('title', $cell.children().map((i, el) => $(el).text()).get().join(' ').trim());
                }
                $row.append($('<td/>').addClass('pl-p' + (column.prio || 1)).addClass('pl-c-' + column.id)
                    .data('items', items).append($cell));
            });
            $body.append($row);
        });
    }

    /*
     * fixed layout: the table is as wide as its frame, but never narrower than the shown fixed columns plus
     * FLEX_MIN per shared column; past that it scrolls inside the frame (columns hidden by priority don't count)
     */
    function fitTable() {
        let fixed = 0;
        let pixels = 0;
        let flex = 0;
        $('#pl-table thead th').each(function () {
            if (window.getComputedStyle(this).display === 'none') {
                return;
            }
            const width = $(this).data('width');
            const px = $(this).data('px');
            if (px) {
                pixels += px;
            } else if (width) {
                fixed += width;
            } else {
                flex++;
            }
        });
        $('#pl-table').css('min-width', 'calc(' + (fixed + flex * FLEX_MIN) + 'em + ' + pixels + 'px)');
        /* the "no records" row spans the shown columns only, extra spanned columns would take up room */
        $('#pl-table td.pl-empty').attr('colspan', Math.max(1, $('#pl-table thead th').filter(function () {
            return window.getComputedStyle(this).display !== 'none';
        }).length));
    }

    function renderPager(data) {
        const first = data.total ? state.offset + 1 : 0;
        const last = state.offset + state.rows.length;
        const total = (data.total_capped ? L.text.more + ' ' : '') + Number(data.total || 0).toLocaleString();
        $('#pl-count').text(`${first} - ${last} / ${total}`);
        $('#pl-pageno').text(Math.floor(state.offset / state.limit) + 1);
        $('#pl-prev').prop('disabled', state.offset === 0);
        $('#pl-next').prop('disabled', last >= (data.total || 0));
    }

    function selectRow(ridx, open) {
        const row = state.rows[ridx];
        if (!row) {
            return;
        }
        state.selected = row.id;
        $('#pl-table tbody tr').each(function () {
            $(this).toggleClass('pl-selected', $(this).data('ridx') === ridx);
        });
        if (open || detailsOpen()) {
            showDetails(state.table, row.id);
        }
    }

    function loadList(silent) {
        syncEventType();
        const payload = request(state.table, {offset: state.offset, limit: state.limit, sort: state.sort, order: state.order});
        loading = true;
        if (!silent) {
            $('#pl-count').text(L.text.loading);
        }
        api('search', payload, function (data) {
            loading = false;
            if (!data) {
                return;
            }
            if (data.status === 'nodb') {
                showError(L.text.nodb);
            } else if (!silent) {
                showError('');
            }
            const rows = data.rows || [];
            const lastId = state.lastId;
            rows.forEach(r => { r._new = silent && r.id > lastId; });
            state.lastId = rows.reduce((max, r) => Math.max(max, r.id), lastId);
            state.rows = rows;
            renderTable();
            renderPager(data);
            if (state.openId !== null && state.openId !== undefined) {
                const ridx = rows.findIndex(r => r.id === state.openId);
                state.openId = null;
                if (ridx >= 0) {
                    selectRow(ridx, true);
                }
            }
        });
    }

    /* -- details panel */

    /* record keys per details section, keys not listed go to "Other" */
    const DETAIL_SECTIONS = [
        {id: 'general', keys: ['time', 'start_time', 'end_time', 'duration', 'status', 'action', 'sec_summary', 'kind',
            'policy_name', 'policy_seq', 'policy_uuid', 'rule_label', 'type', 'category', 'subtype', 'severity', 'logdesc',
            'reason', 'object', 'user', 'message', 'repeat', 'last_time',
            'ipver', 'proto', 'profile_name', 'profile_uuid', 'session_id']},
        {id: 'source', keys: ['src_ip', 'src_port', 'src_device', 'src_mac', 'src_country', 'in_intf', 'interface', 'client',
            'client_ip', 'user', 'user_groups', 'user_source']},
        {id: 'destination', keys: ['dst_ip', 'dst_port', 'hostname', 'dst_device', 'dst_country', 'out_intf']},
        {id: 'application', keys: ['application', 'app_category', 'service', 'app', 'signature', 'sid', 'class', 'url']},
        {id: 'nat', keys: ['nat_src_ip', 'nat_src_port', 'nat_dst_ip', 'nat_dst_port']},
        {id: 'data', keys: ['bytes_out', 'bytes_in', 'pkts_out', 'pkts_in']}
    ];
    /* keys that can be filtered on from the details panel */
    const KEY_FIELDS = {
        src_ip: 'src', dst_ip: 'dst', src_port: 'srcport', dst_port: 'dstport', src_device: 'srcdevice',
        dst_device: 'dstdevice', hostname: 'hostname', in_intf: 'srcintf', out_intf: 'dstintf', service: 'service',
        app: 'app', policy_name: 'policy', action: 'action', proto: 'proto', src_country: 'srccountry',
        dst_country: 'dstcountry', src_mac: 'srcmac', category: 'category', severity: 'severity',
        signature: 'signature', user: 'user', subtype: 'subtype', interface: 'intf', status: 'status',
        profile_name: 'profile', sec_action: 'secaction', application: 'application', app_category: 'appcat',
        client_ip: 'client', type: 'type', object: 'object', logdesc: 'logdesc', reason: 'reason'
    };
    /* record keys with a hover card */
    const KEY_CARDS = {
        src_ip: 'ip', dst_ip: 'ip', nat_src_ip: 'ip', nat_dst_ip: 'ip', client: 'ip',
        in_intf: 'intf', out_intf: 'intf', interface: 'intf'
    };
    const collapsedSections = new Set(['raw']);

    function detailsOpen() {
        return $('#pl-root').hasClass('pl-details-open');
    }

    function setDetailsOpen(open) {
        $('#pl-root').toggleClass('pl-details-open', open);
        $('#pl-details-toggle').toggleClass('pl-on', open);
        if (!open) {
            $('#pl-details').empty();
        }
    }

    function formatKey(key, value) {
        if (/time$/.test(key)) {
            return fmtTime(value);
        } else if (/^bytes/.test(key)) {
            return `${fmtBytes(value)} (${Number(value).toLocaleString()})`;
        } else if (key === 'duration') {
            return fmtDuration(value);
        } else if (/_intf$/.test(key) || key === 'interface') {
            return fmtIntf(value);
        }
        return String(value);
    }

    function section(id, title, $content) {
        const $section = $('<div class="pl-section"/>').toggleClass('pl-collapsed', collapsedSections.has(id));
        const $icon = $('<i class="fa"/>').toggleClass('fa-plus-square-o', collapsedSections.has(id))
            .toggleClass('fa-minus-square-o', !collapsedSections.has(id));
        $section.append(
            $('<div class="pl-section-head" role="button" tabindex="0"/>').append($icon, $('<span/>').text(title))
                .on('click keydown', function (e) {
                    if (e.type === 'keydown' && e.key !== 'Enter' && e.key !== ' ') {
                        return;
                    }
                    e.preventDefault();
                    const collapsed = !$section.hasClass('pl-collapsed');
                    $section.toggleClass('pl-collapsed', collapsed);
                    $icon.toggleClass('fa-plus-square-o', collapsed).toggleClass('fa-minus-square-o', !collapsed);
                    collapsed ? collapsedSections.add(id) : collapsedSections.delete(id);
                }),
            $('<div class="pl-section-body"/>').append($content)
        );
        return $section;
    }

    /* login sources of a record's user mapping */
    const userSource = (value) => String(value || '').split(',').filter(Boolean)
        .map(s => (L.sources || {})[s] || s).join(', ');

    /* details rows of the firewall user: name (card, filter), groups (each a filter), login source */
    function userDetail(table, key, record) {
        const value = record[key];
        const filterable = (field) => fieldSpec(field, table);
        if (key === 'user') {
            const ip = record.src_ip || record.client_ip;
            const $span = $('<span/>').html(userHtml(value));
            if (filterable('user')) {
                $span.addClass('pl-val').data('items', [['user', value]]);
            }
            return applyCard($span, userCard(value, ip, record.start_time || record.time));
        }
        if (key === 'user_groups') {
            const $dd = $('<span/>');
            String(value).split(',').filter(Boolean).forEach((group, idx) => {
                $dd.append(idx ? ', ' : '', filterable('group') ? $('<span class="pl-val"/>').text(group).data('items', [['group', group]])
                    : $('<span/>').text(group));
            });
            return $dd;
        }
        return $('<span/>').text(userSource(value));
    }

    function detailSections(table, record) {
        const used = new Set(['id']);
        /* sessions / security / DNS: the firewall user belongs to the source (events: the administrator, general) */
        const sections = table === 'events' ? DETAIL_SECTIONS : DETAIL_SECTIONS.map(sec => sec.id === 'general'
            ? Object.assign({}, sec, {keys: sec.keys.filter(k => k !== 'user')}) : sec);
        const groups = sections.map(sec => ({id: sec.id, keys: sec.keys.filter(k => k in record)}));
        groups.forEach(g => g.keys.forEach(k => used.add(k)));
        groups.push({id: 'other', keys: Object.keys(record).filter(k => !used.has(k))});
        return groups.map(group => {
            const $dl = $('<dl class="pl-kv"/>');
            group.keys.forEach(key => {
                const value = record[key];
                if (!present(value)) {
                    return;
                }
                const $dd = $('<dd/>');
                const field = KEY_FIELDS[key];
                const card = KEY_CARDS[key] ? {type: KEY_CARDS[key], value: String(value)} : null;
                if (table !== 'events' && ['user', 'user_groups', 'user_source'].includes(key)) {
                    $dd.append(userDetail(table, key, record));
                } else if (field && fieldSpec(field, table)) {
                    $dd.append(applyCard($('<span class="pl-val"/>').text(formatKey(key, value)).data('items', [[field, value]]), card));
                } else if (card && hasCards()) {
                    $dd.append(applyCard($('<span/>').text(formatKey(key, value)), card));
                } else {
                    $dd.text(formatKey(key, value));
                }
                $dl.append($('<dt/>').text(L.keys[key] || L.fields[key] || key.replace(/_/g, ' ')), $dd);
            });
            return $dl.children().length ? section(group.id, L.text['sec_' + group.id] || group.id, $dl) : null;
        }).filter(Boolean);
    }

    /*
     * Internet service of the destination (Internet Service Database, when installed): the services whose
     * address lists hold dst_ip, the ones whose ports include dst_port first, linked to the database page.
     */
    function addInternetService($panel, record) {
        const ip = String(record.dst_ip || '');
        if (!/^[0-9a-f:.]+$/i.test(ip)) {
            return;
        }
        $.ajax({url: '/api/policy_report/ipinfo/services', data: {ip: ip}, dataType: 'json', global: false}).done(function (data) {
            const services = (data && data.status === 'ok' && Array.isArray(data.services)) ? data.services : [];
            if (!services.length || !$.contains(document, $panel[0])) {
                return;
            }
            const port = String(record.dst_port || '');
            const proto = String(record.proto || '').toLowerCase();
            const portMatch = (svc) => (svc.ports || []).some(function (spec) {
                const [p, list] = String(spec).split('/');
                return (!proto || p === proto) && (list || '').split(',').some(function (range) {
                    const [lo, hi] = range.split('-').map(Number);
                    return port !== '' && Number(port) >= lo && Number(port) <= (hi || lo);
                });
            });
            services.sort((a, b) => Number(portMatch(b)) - Number(portMatch(a)));
            const $dd = $('<dd/>');
            services.slice(0, 6).forEach(function (svc, idx) {
                const url = '/ui/policy_isdb/database?' + new URLSearchParams({highlight: svc.name}).toString() + (svc.custom ? '#custom' : '');
                $dd.append(idx ? ', ' : '', $('<a/>').attr('href', url).attr('title', [svc.vendor, (svc.ports || []).join(' '),
                    svc.match].filter(Boolean).join('\n')).text(svc.name).css('font-weight', portMatch(svc) ? 600 : 'normal'));
            });
            if (services.length > 6) {
                $dd.append(' +' + (services.length - 6));
            }
            let $dl = $panel.find('.pl-section[data-section="destination"] dl.pl-kv').first();
            if (!$dl.length) {
                $dl = $panel.find('dl.pl-kv').filter(function () {
                    return $(this).find('dt').filter((i, dt) => $(dt).text() === (L.keys.dst_ip || 'Destination')).length > 0;
                }).first();
            }
            if ($dl.length) {
                $dl.append($('<dt/>').text(L.keys.internet_service || 'Internet service'), $dd);
            }
        });
    }

    function relatedList(rows, table, label) {
        if (!rows.length) {
            return $('<p class="text-muted" style="margin: 0;"/>').text(L.text.no_data);
        }
        const $list = $('<table class="pl-related"/>');
        rows.forEach(row => {
            const $tr = $('<tr/>').append($('<td class="pl-nowrap"/>').text(fmtTime(row.time || row.start_time)),
                $('<td/>').text(label(row)));
            if (table) {
                $tr.addClass('pl-link').on('click', () => showDetails(table, row.id));
            }
            $list.append($tr);
        });
        return $list;
    }

    function sessionUrl(id) {
        return '/ui/policy_report/forward#' + new URLSearchParams({q: 'sessionid:' + id, t: 'all', open: String(id)}).toString();
    }

    function eventsUrl(sessionId) {
        return '/ui/policy_report/security#' + new URLSearchParams({q: 'session:' + sessionId, t: 'all'}).toString();
    }

    function link(href, iconClass, text, title) {
        return $('<a class="pl-link-item"/>').attr('href', href).attr('title', title || text)
            .append($('<i class="fa fa-fw"/>').addClass(iconClass), $('<span/>').text(' ' + text))
            .on('click', e => e.stopPropagation());
    }

    /* Security Profiles > Diagnostics, prefilled with the event's URL / host / address, client and policy */
    function lookupUrl(rec) {
        const url = /^https?:\/\//i.test(rec.url || '') ? rec.url : '';
        const target = url || rec.hostname || rec.qname || rec.dst_ip || '';
        if (!target) {
            return null;
        }
        const params = new URLSearchParams({target: String(target).replace(/\.$/, '')});
        if (rec.src_ip || rec.client_ip) {
            params.set('source', rec.src_ip || rec.client_ip);
        }
        if (/^[0-9a-f-]{36}$/i.test(rec.policy_uuid || '')) {
            params.set('policy', rec.policy_uuid);
        }
        return '/ui/policy_security/diagnostics#' + params.toString();
    }

    /* Security Profiles > Web Category Overrides, a new override prefilled with the event's URL / host (web filter
       and DNS filter events that were not plainly allowed) */
    function ratingUrl(rec) {
        if (['webfilter', 'dnsfilter', 'dnsbl'].indexOf(rec.category) === -1 || rec.action === 'allow' || rec.action === 'pass') {
            return null;
        }
        let target = rec.category === 'webfilter' ? (rec.url || rec.hostname || '') : (rec.qname || rec.hostname || '');
        target = String(target).replace(/^https?:\/\//i, '').replace(/\.$/, '').replace(/^\[|\]$/g, '');
        if (!target || /^[0-9a-f:.]+$/i.test(target) && target.indexOf('.') === -1) {
            return null;
        }
        return '/ui/policy_rating/overrides#new=' + encodeURIComponent(target);
    }

    /* security events of a session (or the one record of the security table): verdict, profile, policy */
    function securityList(rows, sessionId) {
        const $box = $('<div class="pl-seclist"/>');
        if (!rows.length) {
            $box.append($('<p class="text-muted" style="margin: 0;"/>').text(L.text.no_security));
        }
        rows.forEach(row => {
            const $item = $('<div class="pl-secitem"/>');
            const $head = $('<div class="pl-secitem-head"/>').append(
                $(secBadge(row.action)),
                $('<span class="pl-secitem-engine"/>').append($('<i class="fa fa-fw"/>').addClass(ENGINE_ICONS[row.category] || 'fa-shield'),
                    ' ', esc(engineLabel(row.category))),
                $('<span class="pl-secitem-time"/>').text(fmtTime(row.time))
            );
            const $text = $('<div class="pl-secitem-text pl-link"/>').text(row.signature || '')
                .attr('title', L.text.details).on('click', () => showDetails('security', row.id));
            const $meta = $('<div class="pl-secitem-links"/>');
            const purl = profileUrl(row);
            if (row.profile_name || purl) {
                $meta.append(purl ? link(purl, 'fa-pencil', row.profile_name || L.text.profile, L.text.edit_profile)
                    : $('<span/>').text(row.profile_name));
            }
            const polUrl = policyUrl(row.policy_uuid);
            if (row.policy_name && polUrl) {
                $meta.append(link(polUrl, 'fa-list-ol', row.policy_name, L.text.show_policy));
            }
            if (row.url || (row.hostname && row.category !== 'dnsfilter')) {
                $meta.append($('<span class="pl-secitem-url"/>').text(row.url || row.hostname).attr('title', row.url || row.hostname));
            }
            if (ratingUrl(row)) {
                $meta.append(link(ratingUrl(row), 'fa-tags', L.text.override_rating || 'Override rating', L.text.override_rating_hint));
            }
            $box.append($item.append($head, $text, $meta));
        });
        if (sessionId) {
            $box.append($('<div class="pl-secitem-foot"/>').append(
                link(eventsUrl(sessionId), 'fa-external-link', L.text.all_security, L.text.all_security)));
        }
        return $box;
    }

    /* implicit deny: why no policy matched, as far as the log tells, with a policy lookup and a create link */
    function explainSection(explain, record) {
        const $box = $('<div class="pl-explain"/>');
        const fam = explain.family === 'inet6' ? 'IPv6' : 'IPv4';
        const pair = `${fmtIntf(explain.in_intf) || '?'} → ${fmtIntf(explain.out_intf) || '?'} (${fam})`;
        $box.append($('<p class="pl-explain-pair"/>').append($('<strong/>').text(L.text.evaluated + ': '), $('<span/>').text(pair)));
        const $list = $('<ul class="pl-explain-list"/>');
        (explain.reasons || []).forEach(code => {
            let text = L.text['why_' + code] || code;
            text = text.replace('%flags', explain.tcpflags || '').replace('%pair', pair)
                .replace('%age', explain.reload_age !== null ? String(explain.reload_age) : '');
            const $li = $('<li/>').text(text);
            if (code === 'no_match' && explain.policies && explain.policies.length) {
                const $pol = $('<div class="pl-explain-policies"/>');
                explain.policies.forEach(p => $pol.append(link(policyUrl(p.uuid), 'fa-list-ol',
                    `${p.name || p.uuid}${p.seq !== null ? ' (' + p.seq + ')' : ''}`, L.text.show_policy)));
                $li.append($pol);
            }
            $list.append($li);
        });
        $box.append($list);
        const $actions = $('<div class="pl-explain-actions"/>');
        if (explain.in_key && explain.out_key) {
            const $check = $('<button type="button" class="btn btn-default btn-xs"/>')
                .append('<i class="fa fa-search"></i> ', esc(L.text.check_match));
            const $result = $('<div class="pl-explain-result"/>');
            $check.on('click', function () {
                $result.text(L.text.loading);
                ajaxCall('/api/policy/policy/match_policy', {match: {
                    srcintf: explain.in_key, dstintf: explain.out_key, protocol: record.proto || 'tcp',
                    source: record.src_ip || '', source_port: record.src_port ? String(record.src_port) : '',
                    destination: record.dst_ip || '', destination_port: record.dst_port ? String(record.dst_port) : ''
                }}, function (data) {
                    if (!data || data.status !== 'ok') {
                        $result.text(L.text.match_failed);
                        return;
                    }
                    const match = (data.trace || []).find(t => t.uuid === data.match);
                    if (match && match.implicit === 'intrazone') {
                        /* no policy matches, intra-zone traffic of a zone that does not block it passes */
                        $result.empty().append($('<span/>').text(L.text.match_now + ' ' + (L.text.intrazone || 'intra-zone') + ' ' + match.name));
                    } else if (match && data.match !== 'implicit_deny') {
                        $result.empty().append($('<span/>').text((match.action === 'accept' ? L.text.match_now
                            : L.text.match_now_deny) + ' '),
                            link(policyUrl(data.match), 'fa-list-ol', `${match.name || data.match} (${match.sequence})`, L.text.show_policy),
                            $('<span class="text-muted"/>').text(match.action === 'accept' ? ' ' + L.text.match_now_hint : ''));
                    } else {
                        $result.text(L.text.match_none);
                    }
                });
            });
            const params = {
                srcintf: explain.in_key, dstintf: explain.out_key, ipprotocol: explain.family,
                source: record.src_ip || '', destination: record.dst_ip || '',
                protocol: record.proto || '', destination_port: record.dst_port ? String(record.dst_port) : ''
            };
            $actions.append($check, ' ', link('/ui/policy/policy_edit?' + new URLSearchParams(params).toString(),
                'fa-plus', L.text.create_policy, L.text.create_policy_hint), $result);
        }
        $box.append($actions);
        return $box;
    }

    function stepRecord(delta) {
        const ridx = state.rows.findIndex(r => r.id === state.selected);
        if (ridx >= 0 && state.rows[ridx + delta]) {
            selectRow(ridx + delta, true);
        }
    }

    function showDetails(table, id) {
        setDetailsOpen(true);
        const inList = table === state.table && state.rows.some(r => r.id === id);
        const $nav = $('<span class="pl-details-nav"/>');
        if (inList) {
            $nav.append(
                $('<button type="button" class="btn btn-default"><i class="fa fa-chevron-up"></i></button>')
                    .attr('title', L.text.previous).on('click', () => stepRecord(-1)),
                $('<button type="button" class="btn btn-default"><i class="fa fa-chevron-down"></i></button>')
                    .attr('title', L.text.next).on('click', () => stepRecord(1))
            );
        }
        const $panel = $('#pl-details').empty().append(
            $('<div class="pl-details-head"/>').append(
                $('<span/>').text(L.text.log_details), $nav,
                $('<button type="button" class="btn btn-default"><i class="fa fa-times"></i></button>')
                    .attr('title', L.text.close).on('click', () => setDetailsOpen(false))
            ),
            $('<p class="text-muted" style="padding: 0.6em 0.8em; margin: 0;"/>').text(L.text.loading)
        );
        api('details', {table: table, id: id}, function (data) {
            if (!data) {
                return;
            }
            $panel.children('p').remove();
            $panel.append(detailSections(table, data.record || {}));
            addInternetService($panel, data.record || {});
            const related = data.related || {};
            if (related.dns) {
                $panel.append(section('dns', `${L.text.dns} (${related.dns.length})`, relatedList(related.dns, null,
                    r => `${r.qname} ${r.qtype || ''} ${r.action !== 'pass' ? '(' + r.action + ')' : ''}` +
                        (r.user ? ` · ${r.user === MULTI_USER ? (L.text.multiple_users || 'multiple users') : r.user}` : ''))));
            }
            if (data.explain) {
                $panel.children('.pl-section').first().after(section('explain', L.text.why_denied,
                    explainSection(data.explain, data.record || {})));
            }
            if (related.security) {
                const $sec = section('security', `${L.text.sec_security} (${related.security.length})`,
                    securityList(related.security, table === 'sessions' ? id : null));
                /* verdicts first: right after the general section */
                if (related.security.length) {
                    $panel.children('.pl-section').first().after($sec);
                } else {
                    $panel.append($sec);
                }
            }
            if (table === 'dns' && data.record && lookupUrl(data.record)) {
                $panel.children('.pl-section').first().before($('<div class="pl-sec-headline"/>').append(
                    $('<span/>').text(data.record.qname || ''), $('<div class="pl-seclinks"/>').append(
                        link(lookupUrl(data.record), 'fa-stethoscope', L.text.lookup || 'Look up', L.text.lookup_hint))));
            }
            if (table === 'security' && data.record) {
                const rec = data.record;
                const $links = $('<div class="pl-seclinks"/>');
                const purl = profileUrl(rec);
                if (purl) {
                    $links.append(link(purl, 'fa-pencil', `${engineLabel(rec.category)}: ${rec.profile_name || ''}`, L.text.edit_profile));
                }
                if (policyUrl(rec.policy_uuid)) {
                    $links.append(link(policyUrl(rec.policy_uuid), 'fa-list-ol', rec.policy_name || rec.policy_uuid, L.text.show_policy));
                }
                if (lookupUrl(rec)) {
                    $links.append(link(lookupUrl(rec), 'fa-stethoscope', L.text.lookup || 'Look up', L.text.lookup_hint));
                }
                if (ratingUrl(rec)) {
                    $links.append(link(ratingUrl(rec), 'fa-tags', L.text.override_rating || 'Override rating', L.text.override_rating_hint));
                }
                if (rec.session_id) {
                    $links.append(link(sessionUrl(rec.session_id), 'fa-exchange', L.text.open_session));
                }
                $panel.children('.pl-section').first().before($('<div class="pl-sec-headline"/>').append(
                    $(secBadge(rec.action)), $('<span/>').text(' ' + (rec.signature || '')), $links));
            }
            if (related.sessions) {
                $panel.append(section('sessions', `${L.text.sessions} (${related.sessions.length})`,
                    relatedList(related.sessions, 'sessions', r =>
                        `${r.action} ${r.src_ip} → ${r.hostname || r.dst_ip}:${r.dst_port || ''} ${r.service || ''} ${r.policy_name || ''}` +
                        (r.id === (data.record || {}).session_id ? ' ✓' : ''))));
            }
            if (data.raw) {
                $panel.append(section('raw', L.text.raw,
                    $('<pre/>').text(typeof data.raw === 'string' ? data.raw : JSON.stringify(data.raw, null, 2))));
            }
        });
    }

    /* -- top views */

    function currentTable() {
        if (state.mode !== 'top') {
            return state.table;
        }
        return (TOP_DIMENSIONS.find(d => d.id === state.dimension) || TOP_DIMENSIONS[0]).table;
    }

    function renderTopTabs() {
        const $tabs = $('#pl-top-tabs').empty().show();
        TOP_DIMENSIONS.forEach(dim => {
            $tabs.append($('<li/>').toggleClass('active', dim.id === state.dimension).append(
                $('<a style="cursor: pointer;"/>').text(L.text['dim_' + dim.id] || dim.id).on('click', () => {
                    state.dimension = dim.id;
                    renderTopTabs();
                    renderChips();
                    writeHash();
                    reload();
                })
            ));
        });
        const metrics = topMetrics(currentTable());
        if (!metrics.includes(state.metric)) {
            state.metric = metrics[0];
        }
        const $metric = $('#pl-metric').empty();
        metrics.forEach(m => $metric.append($('<option/>').val(m)
            .text(m === 'count' && currentTable() !== 'sessions' ? L.text.events : L.text[m] || m)));
        $metric.val(state.metric);
        $('#pl-kind').toggle(currentTable() === 'sessions');
    }

    /* metrics of the table plus the ones of the current dimension (Top Users: security events) */
    function topMetrics(table) {
        const spec = catalog[table] || {};
        return (spec.metrics || ['count']).concat(((spec.dimension_metrics || {})[state.dimension]) || []);
    }

    function topLabel(row) {
        const extras = [];
        for (const key of ['src_device', 'hostname', 'dst_country', 'src_country', 'policy_seq', 'class', 'category',
            'user_groups']) {
            if (row[key] !== undefined && row[key] !== null && row[key] !== '') {
                extras.push(key === 'user_groups' ? String(row[key]).split(',').join(', ') : row[key]);
            }
        }
        let value = esc(row.value);
        if (state.dimension === 'user') {
            const card = userCard(String(row.value), '', 0);
            value = card ? OSPolicyCard.wrap('user', card.value, userHtml(String(row.value))) : userHtml(String(row.value));
        } else if (state.dimension === 'src' || state.dimension === 'dst') {
            value = hasCards() ? OSPolicyCard.wrap('ip', String(row.value), fmtIp(String(row.value)).replace(/ title="[^"]*"/, ''))
                : fmtIp(String(row.value));
        }
        return value + (extras.length ? ` <span class="text-muted">${esc(extras.join(' · '))}</span>` : '');
    }

    function logsUrl(filters) {
        const table = currentTable();
        const page = table === 'security' ? 'security' : ($('#pl-kind').val() === 'local' ? 'local' : 'forward');
        const params = new URLSearchParams();
        params.set('q', formatQuery(filters));
        params.set('t', state.range);
        return `/ui/policy_report/${page}#${params.toString()}`;
    }

    function loadTop() {
        const table = currentTable();
        api('aggregate', request(table, {dimension: state.dimension, metric: state.metric, limit: 25,
                                         internal: state.showInternal ? '1' : '0'}), function (data) {
            const $head = $('#pl-top-table thead').empty();
            const $body = $('#pl-top-table tbody').empty();
            if (!data) {
                return;
            }
            const metrics = data.metrics || topMetrics(table);
            const $tr = $('<tr/>').append('<th>#</th>', $('<th/>').text(L.text['dim_' + state.dimension] || state.dimension));
            metrics.forEach(m => $tr.append($('<th class="text-right"/>')
                .text(m === 'count' && table !== 'sessions' ? L.text.events : L.text[m] || m)));
            $head.append($tr.append('<th></th>'));
            const totals = data.totals || {};
            $('#pl-top-totals').text(metrics.map(m => `${L.text[m] || m}: ` +
                (m === 'bytes' ? fmtBytes(totals[m]) : Number(totals[m] || 0).toLocaleString())).join(' · '));
            const rows = data.rows || [];
            /* loopback / proxy inspection hop addresses: left out of address rankings unless asked for */
            const internalNote = () => !data.internal ? null : $('<tr class="pl-top-internal"/>').append(
                $(`<td colspan="${metrics.length + 3}" class="text-muted"/>`).append(
                    $('<span/>').text((L.text.internal || 'Internal (proxy inspection)') + ': ' +
                        Number(data.internal).toLocaleString() + ' '),
                    $('<a href="#"/>').text(state.showInternal ? (L.text.hide_internal || 'hide')
                                                               : (L.text.show_internal || 'show'))
                        .on('click', e => {
                            e.preventDefault();
                            state.showInternal = !state.showInternal;
                            loadTop();
                        })));
            if (!rows.length) {
                $body.append($('<tr/>').append($(`<td colspan="${metrics.length + 3}" class="text-muted"/>`).text(L.text.no_data)),
                    internalNote());
                return;
            }
            const max = Math.max(...rows.map(r => Number(r[state.metric]) || 0), 1);
            rows.forEach((row, idx) => {
                const filter = {field: data.filter_field, op: equalityOp(data.filter_field, [String(row.value)], table),
                    values: [String(row.value)], negate: false};
                const $row = $('<tr class="pl-top-row"/>').append(
                    $('<td class="pl-top-rank"/>').text(idx + 1),
                    $('<td/>').html(topLabel(row)).append($('<div class="pl-bar"/>')
                        .toggleClass('pl-bar-deny', state.metric === 'denied' || state.metric === 'blocked')
                        .css('width', Math.round(100 * (Number(row[state.metric]) || 0) / max) + '%'))
                );
                metrics.forEach(m => $row.append($('<td class="text-right"/>')
                    .text(m === 'bytes' ? fmtBytes(row[m]) : Number(row[m] || 0).toLocaleString())));
                $row.append($('<td class="text-right"/>').append(
                    $('<a/>').attr('href', logsUrl(activeFilters(table).concat([filter]))).attr('title', L.text.show_logs)
                        .html('<i class="fa fa-list fa-fw"></i>').on('click', e => e.stopPropagation())
                ));
                /* drill down in place: the value becomes a filter, the other tabs then show its breakdown */
                $row.css('cursor', 'pointer').on('click', () => addValueFilter(filter.field, filter.op, filter.values[0], false));
                $body.append($row);
            });
            $body.append(internalNote());
        });
    }

    /* -- saved filters */

    function loadSaved() {
        ajaxCall('/api/policy_report/filters/search_item', {current: 1, rowCount: -1}, function (data) {
            const $list = $('#pl-saved').empty();
            const rows = (data && data.rows || []).filter(r => r.view === state.mode);
            rows.forEach(row => {
                $list.append($('<li/>').append($('<a style="display: flex; justify-content: space-between; gap: 10px;"/>').append(
                    $('<span/>').text(row.name).attr('title', row.query),
                    $('<i class="fa fa-trash text-muted"/>').on('click', e => {
                        e.stopPropagation();
                        ajaxCall('/api/policy_report/filters/del_item/' + encodeURIComponent(row.uuid), {}, loadSaved);
                    })
                ).on('click', () => {
                    const params = new URLSearchParams();
                    params.set('q', row.query);
                    params.set('t', row.timerange || state.range);
                    window.location.hash = params.toString();
                })));
            });
            if (!rows.length) {
                $list.append($('<li class="disabled"/>').append($('<a/>').text(L.text.no_saved)));
            }
            $list.append($('<li class="divider"/>'), $('<li/>').append($('<a/>').text(L.text.save_filter).on('click', saveFilter)));
        });
    }

    function saveFilter() {
        const name = window.prompt(L.text.filter_name);
        if (!name) {
            return;
        }
        ajaxCall('/api/policy_report/filters/add_item', {filter: {
            name: name.substring(0, 64), view: state.mode, query: formatQuery(state.filters), timerange: state.range
        }}, function (data) {
            if (data && data.validations) {
                showError(Object.values(data.validations).join(', '));
            }
            loadSaved();
        });
    }

    /* -- misc */

    function exportCsv() {
        const payload = JSON.stringify(request(currentTable(), {sort: state.sort, order: state.order}));
        const encoded = btoa(unescape(encodeURIComponent(payload)));
        window.location = API + 'export?q=' + encodeURIComponent(encoded);
    }

    function reload(silent = false) {
        closePopups();
        if (state.mode === 'top') {
            loadTop();
        } else {
            loadList(silent);
        }
    }

    function setLive(on) {
        state.live = on;
        $('#pl-live').toggleClass('pl-on', on).find('i').toggleClass('fa-play', !on).toggleClass('fa-pause', on);
        clearInterval(liveTimer);
        if (on) {
            liveTimer = setInterval(() => {
                if (!loading && state.offset === 0 && !$('#pl-editor').is(':visible')) {
                    reload(true);
                }
            }, 5000);
        }
    }

    function parseInput() {
        const parsed = parseQuery($('#pl-query').val(), currentTable());
        state.filters = state.filters.concat(parsed.filters);
        $('#pl-query').val(parsed.rest);
        showError(parsed.errors.join(', '));
        if (parsed.filters.length) {
            filtersChanged();
        }
    }

    function bind() {
        $('#pl-range').on('change', function () {
            state.range = $(this).val();
            state.offset = 0;
            writeHash();
            reload();
        });
        $('#pl-kind').on('change', () => { writeHash(); reload(); });
        $('#pl-evtype').on('change', function () {
            const type = $(this).val() || '';
            if (type === eventType()) {
                return;
            }
            state.filters = state.filters.filter(f => f.field !== 'type');
            if (type) {
                state.filters.unshift({field: 'type', op: 'eq', values: [type], negate: false});
            }
            filtersChanged();
        });
        $('#pl-metric').on('change', function () {
            state.metric = $(this).val();
            writeHash();
            reload();
        });
        $('#pl-limit').on('change', function () {
            state.limit = Number($(this).val());
            state.offset = 0;
            reload();
        });
        $('#pl-prev').on('click', () => { state.offset = Math.max(0, state.offset - state.limit); reload(); });
        $('#pl-next').on('click', () => { state.offset += state.limit; reload(); });
        $('#pl-refresh').on('click', () => reload());
        $('#pl-live').on('click', () => setLive(!state.live));
        $('#pl-export').on('click', exportCsv);
        $('#pl-add').on('click', function (e) {
            e.stopPropagation();
            openFieldList($('#pl-filterbar'));
        });
        $('#pl-helpbtn').on('click', () => $('#pl-help').toggle());
        $('#pl-details-toggle').on('click', function (e) {
            e.stopPropagation();
            if (detailsOpen()) {
                setDetailsOpen(false);
                return;
            }
            const ridx = Math.max(0, state.rows.findIndex(r => r.id === state.selected));
            if (state.rows.length) {
                selectRow(ridx, true);
            } else {
                setDetailsOpen(true);
            }
        });
        $('#pl-query').on('keydown', function (e) {
            if (e.key === 'Enter') {
                e.preventDefault();
                parseInput();
            } else if (e.key === 'Backspace' && $(this).val() === '' && state.filters.length) {
                state.filters.pop();
                filtersChanged();
            }
        });
        $('#pl-text').on('click', function () {
            /* move all chips into the text field for editing, enter turns them back into chips */
            const text = formatQuery(state.filters);
            state.filters = [];
            filtersChanged();
            $('#pl-query').val((text + ' ' + $('#pl-query').val()).trim()).focus();
        });
        $('#pl-clear').on('click', () => { state.filters = []; $('#pl-query').val(''); showError(''); filtersChanged(); });
        $('#pl-chips').on('click', '.pl-chip-remove', function (e) {
            e.stopPropagation();
            state.filters.splice($(this).closest('.pl-chip').data('idx'), 1);
            filtersChanged();
        }).on('click', '.pl-chip-negate', function (e) {
            e.stopPropagation();
            const filter = state.filters[$(this).closest('.pl-chip').data('idx')];
            filter.negate = !filter.negate;
            filtersChanged();
        }).on('click', '.pl-chip-text', function (e) {
            e.stopPropagation();
            openEditor($(this).closest('.pl-chip').data('idx'), $(this).closest('.pl-chip'));
        });
        $('#pl-table tbody, #pl-details').on('click', '.pl-val', function (e) {
            e.stopPropagation();
            closePopups();
            openCellMenu($(this).data('items'), e);
        });
        $('#pl-table tbody').on('click', 'a.pl-session-link', e => e.stopPropagation());
        $('#pl-table thead').on('mousedown', 'th', headerDragStart)
            .on('mousedown', '.pl-col-resize', startResize).on('click', '.pl-col-resize', e => e.stopPropagation())
            .on('dblclick', '.pl-col-resize', function (e) {
                e.preventDefault();
                e.stopPropagation();
                const th = $(this).closest('th')[0];
                saveWidth($(th).data('column'), setColumnWidth(th, fitColumn(th)));
            });
        $('#pl-table tbody').on('click', 'tr', function () {
            selectRow($(this).data('ridx'), true);
        }).on('contextmenu', 'td', function (e) {
            /* right-click: filter by any value of the cell */
            const items = $(this).data('items') || [];
            if (items.length) {
                e.preventDefault();
                closePopups();
                selectRow($(this).closest('tr').data('ridx'), false);
                openCellMenu(items, e);
            }
        });
        $('#pl-editor, #pl-cellmenu').on('click', e => e.stopPropagation());
        $(document).on('click', closePopups).on('keydown', e => {
            if (e.key === 'Escape') {
                if ($('#pl-editor').is(':visible') || $('#pl-cellmenu').is(':visible')) {
                    closePopups();
                } else {
                    setDetailsOpen(false);
                }
            } else if ((e.key === 'ArrowDown' || e.key === 'ArrowUp') && detailsOpen() &&
                    !$(e.target).is('input, select, textarea') && !$('#pl-editor').is(':visible')) {
                e.preventDefault();
                stepRecord(e.key === 'ArrowDown' ? 1 : -1);
            }
        });
        $(window).on('hashchange', () => {
            readHash();
            renderChips();
            if (state.mode === 'top') {
                renderTopTabs();
            }
            reload();
        });
    }

    /* hover card actions of an address: filter the records by it */
    function registerUserCardActions() {
        OSPolicyCard.actions.user = function (user) {
            const table = currentTable();
            return fieldSpec('user', table) ? [{label: L.text.card_filter_user || 'Filter by user', icon: 'fa-filter',
                run: () => addValueFilter('user', 'eq', user, false)}] : [];
        };
    }

    function registerCardActions() {
        if (!hasCards()) {
            return;
        }
        registerUserCardActions();
        OSPolicyCard.actions.ip = function (ip) {
            const table = currentTable();
            const result = [];
            [['src', L.text.card_filter_src], ['dst', L.text.card_filter_dst]].forEach(([field, label]) => {
                if (fieldSpec(field, table)) {
                    result.push({label: label, icon: 'fa-filter', run: () => addValueFilter(field, 'eq', ip, false)});
                }
            });
            if (!result.length && fieldSpec('ip', table)) {
                result.push({label: L.text.filter_by, icon: 'fa-filter', run: () => addValueFilter('ip', 'eq', ip, false)});
            }
            return result;
        };
    }

    function init(options) {
        L = options.labels;
        registerCardActions();
        /* popups are positioned on the document */
        $('#pl-editor, #pl-cellmenu').appendTo('body');
        $('.pl-perpage-text').text(L.text.per_page);
        if (L.placeholders && L.placeholders[options.mode]) {
            $('#pl-query').attr('placeholder', L.placeholders[options.mode]);
        }
        state.mode = MODES[options.mode] ? options.mode : 'forward';
        state.table = MODES[state.mode].table;
        state.view = MODES[state.mode].view;
        ['forward', 'local', 'all'].forEach(kind =>
            $('#pl-kind').append($('<option/>').val(kind).text(L.text['kind_' + kind])));
        if (state.mode === 'events') {
            EVENT_TYPES.forEach(type => $('#pl-evtype').append($('<option/>').val(type)
                .attr('data-icon', EVENT_ICONS[type]).text(L.text['evtype_' + (type || 'all')] || type)));
            $('#pl-evtype').show();
        }
        const names = loadInterfaceNames();
        ajaxGet(API + 'fields', {}, function (data) {
            catalog = (data && data.tables) || {};
            /* "any": the union of all tables, used to parse top view filters for either table */
            catalog.any = {fields: Object.assign({}, ...Object.values(catalog).map(t => t.fields || {}))};
            readHash();
            if (state.mode === 'top') {
                $('#pl-list, #pl-columns-group, #pl-details-toggle').hide();
                $('#pl-top').show();
                renderTopTabs();
            } else {
                loadColumns();
            }
            bind();
            /* columns collapse by the width of the table frame (container queries), refit when it changes */
            const frame = $('#pl-table').closest('.pl-scroll')[0];
            if (frame && window.ResizeObserver) {
                new ResizeObserver(() => fitTable()).observe(frame);
            }
            renderChips();
            loadSaved();
            writeHash();
            /* interface names only change the labels, wait for them (they fail fast when missing) */
            names.always(() => reload());
        });
    }

    return {init: init, parseQuery: parseQuery, formatQuery: formatQuery};
})();
