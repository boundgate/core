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
 * os-policy list: one toolbar row, Tabulator table without pager or per-row buttons, row selection by
 * click / shift / cmd(ctrl), double click edits, context menu, optional grouping views and drag and drop
 * reordering, a pinned bottom row (implicit deny), object chips and an "unapplied changes" banner.
 *
 * Load after ospolicy_form.js (and ospolicy_picker.js for OSPolicy.Slideout).
 *
 *   const list = new OSPolicy.List('#target', {
 *       id: 'policy',                           storage key prefix
 *       load: () => Promise<rows>,              rows in display order, each with a unique `uuid`
 *       columns: [{id, title, visible, minWidth, width, align, render(row) => Node|string|Array,
 *                  text(row) => string (search, CSV, "Filter by"), fixed (not in the column chooser),
 *                  resizable: false (no drag handle; columns are resized at the header edge, the width is kept
 *                  per page, list and column in localStorage, see _setUserWidth),
 *                  movable: false (keeps its place: not dragged at the header nor in the column chooser; `fixed`
 *                  columns never move either), searchKeys: ['profile'] (search "profile:value" besides the
 *                  column id and title)}],
 *       Columns are reordered by dragging a header or in the column chooser; the order is kept per page and list
 *       in localStorage next to the widths (see _applyOrder). The selection, drag handle and collapse columns stay
 *       in front.
 *       views: [{id, label, groupBy(row) => key, groupLabel(key, rows) => string, movable}],
 *       defaultView: 'pair',
 *       primaryColumn: 'name',                  gets the "disabled" marker
 *       pinned: (rows) => row | null,           extra row pinned at the bottom (not selectable / movable)
 *       isDisabled: (row) => bool,
 *       canRemove: (row) => bool,               optional, false greys out Delete (predefined or used objects)
 *       removeBlocked: (rows) => string|null    optional, a reason greys out Delete (still clickable: the click calls
 *       onRemoveBlocked: (rows) => void         onRemoveBlocked, e.g. the "Where used" panel), see OSPolicy.Refs.tracker()
 *       label: (row) => string,                 used in confirmations and the move dialog
 *       actions: {create(), edit(row), clone(row), insert(row, 'above'|'below'), remove(rows) => Promise,
 *                 toggle(rows, enable) => Promise, move(uuids, beforeUuid) => Promise, moveEnd(uuids) => Promise},
 *       logsUrl: (row) => url,                  "Show matching logs"
 *       tools: [{icon, title, onClick, write}], extra toolbar buttons on the right (e.g. settings); write: true
 *                                               marks a button that changes something (hidden when read only)
 *       pending: {keys: ['ospolicy.pending.x'], applyUrl, clearKeys: [...], onApplied()},
 *       empty: {text, createLabel}
 *   });
 *
 * Optional (all off by default, the policy list enables them):
 *       leftTools: [{icon, label, title, onClick, write, area}]  buttons next to "Create New" (e.g. Policy match);
 *                                               area: 'network' etc. (Areas::AREAS key), the button changes that
 *                                               area (Dashboard monitors): left out unless the administrator
 *                                               profile has Read-Write there (OSPolicy.mayWriteArea)
 *       selectionToolbar: false                 no Edit / Clone / Delete group in the toolbar
 *       inlineActions: true                     action bar (Edit, Clone, Enable/Disable, Delete, More) below the
 *                                               last selected row (rows are rendered without virtual DOM)
 *       inlineTools: (rows) => [{icon, label, title, menu, onClick(button, rows)}]  extra buttons of that bar
 *                                               before "More" (menu: true adds a caret, e.g. a dropdown opened
 *                                               with list._menuPopup(button, items, {align: 'left'}))
 *       rowDetail: (row) => Node|null           full width block below the row's cells (e.g. expanded child
 *                                               rows), rebuilt on every redraw; needs inlineActions (basic render)
 *       viewSwitch: 'dropdown'                  views as a dropdown instead of a button group
 *       exportFormats: ['csv', 'json']          "Export" dropdown
 *       filterBuilder: true                     "+" in the search box, per column filters (funnel in the header,
 *                                               "Filter by <column>" in the context menu), tokens in the search box;
 *                                               column option values(row) => [strings] (default: the cell text)
 *       headerMenu: true                        context menu on the column headers
 *       menuStyle: 'grouped'                    grouped row menu with submenus (Insert, Set Status, Paste)
 *       statusBar: true                         count (and selection) below the table
 *       columns[].shrink, fitMax, fitMin, fit   column widths from content (see _columnMinima)
 *       responsive: true                        columns collapse by `priority` (higher first, 0 never) into an
 *                                               expandable row part when the table is too narrow
 *       pinnedGroupLabel: 'Implicit'            grouped views show the pinned row in its own group
 *       pinnedEdit: (row) => ...               the pinned row opens its own editor (double click, menu "Edit")
 *   pinned groups (several read-only rows, e.g. the implicit Local-In rules):
 *       pinned: (rows) => [row, ...]            an array instead of one row; each row may carry `_pinGroup` (key)
 *                                               and a unique `uuid` (generated when missing)
 *       pinnedGroupLabel: (key, rows) => label  label of the pinned group `key` ('' for rows without _pinGroup)
 *       filterPinned: true                      search and column filters apply to the pinned rows as well
 *       checkboxes: true                        selection checkbox column (select all in the header), none on
 *                                               pinned rows
 *       groupCountBadge: true                   group count as a plain number (styled as a badge)
 *       views[].hiddenColumns: ['srcintf']      columns not shown in that view
 *       actions.paste(sourceUuid, beforeUuid|null) => Promise   enables Copy / Paste in the menu
 *   list.highlight(uuid)                        select, reveal and mark a row (e.g. a policy match result)
 *   list.reload();
 */

(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;

    /*
     * may the administrator change things in this area (System > Admin Profiles: Read-Write there); true without
     * an area, for super_admin / users without an administrator record (no areas) and without the plugin. The API
     * checks it too ($ospWriteAlso), this only hides the buttons.
     */
    OSP.mayWriteArea = OSP.mayWriteArea || function (area) {
        const areas = window.OSPolicyAccess && window.OSPolicyAccess.areas;
        return !area || !areas || areas[area] === 'rw';
    };
    if (!OSP || !OSP.util) {
        throw new Error('ospolicy_list.js requires ospolicy_form.js');
    }
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const append = util.append;

    OSP.i18n = Object.assign({
        createNew: 'Create New',
        edit: 'Edit',
        clone: 'Clone',
        delete: 'Delete',
        search: 'Search',
        columns: 'Columns',
        exportCsv: 'Export CSV',
        insertAbove: 'Insert above',
        insertBelow: 'Insert below',
        enable: 'Enable',
        disable: 'Disable',
        moveTo: 'Move to...',
        moveTitle: 'Move',
        moveBefore: 'Before',
        moveAfter: 'After',
        moveTarget: 'Target',
        moveSelected: '%s selected',
        move: 'Move',
        filterBy: 'Filter by "%s"',
        clearFilter: 'Clear filter',
        showLogs: 'Show matching logs',
        unapplied: 'Unapplied changes',
        unappliedHelp: 'Saved changes are not active until they are applied.',
        apply: 'Apply',
        applying: 'Applying...',
        applyFailed: 'Applying the changes failed.',
        deleteTitle: 'Delete',
        deleteMessage: 'Delete the following %s item(s)?',
        disabledItem: 'Disabled',
        noItems: 'Nothing here yet.',
        noMatches: 'No matching entries.',
        not: 'NOT',
        all: 'all',
        resetColumns: 'Reset columns',
        resetWidths: 'Reset column widths',
        fixedColumns: 'Fixed columns',
        activeColumns: 'Active columns',
        inactiveColumns: 'Inactive columns',
        moveUp: 'Move up',
        moveDown: 'Move down',
        dragColumn: 'Drag to change the column order',
        searchHint: 'Search all columns; column:value searches one column, e.g. profile:default or source:"my network"',
        resizeColumn: 'Drag to resize, double-click to fit the content',
        dragToReorder: 'Drag to reorder',
        selectRow: 'Select',
        selectAll: 'Select all',
        groupCount: '(%s)',
        exportTitle: 'Export',
        exportJson: 'Export JSON',
        addFilter: 'Add filter',
        filterableColumns: 'Filterable Columns',
        filter: 'Filter',
        filterColumn: 'Filter...',
        contains: 'Contains',
        exactMatch: 'Exact Match',
        suggestions: 'Suggestions',
        noSuggestions: 'No values',
        applyFilter: 'Apply',
        removeFilter: 'Remove filter',
        filterValues: 'Value',
        addValue: 'Add value',
        filterByColumn: 'Filter by %s',
        hideColumn: 'Hide column',
        insert: 'Insert',
        setStatus: 'Set Status',
        copy: 'Copy',
        paste: 'Paste',
        pasteAbove: 'Paste above',
        pasteBelow: 'Paste below',
        more: 'More',
        view: 'View',
        selectedCount: '%s selected',
        countOf: '%1 of %2',
        expandRow: 'Show hidden columns',
        refEdit: 'Edit',
        refShow: 'Show in list',
        refOpen: 'Open page',
        refAddress: 'Address',
        refService: 'Service',
        refServiceGroup: 'Service group',
        refInterface: 'Interface',
        refThreatFeed: 'Threat feed',
        refCountry: 'Country',
        refAny: 'any'
    }, OSP.i18n || {});
    const t = OSP.i18n;
    /* narrowest width a column can be dragged to */
    const RESIZE_MIN = 32;
    const internalOf = (column) => (column && typeof column._getSelf === 'function' ? column._getSelf() : null);

    /* ------------------------------------------------------------------------------------ */
    /* formatting helpers, shared by the list pages                                         */
    /* ------------------------------------------------------------------------------------ */

    function fmtBytes(bytes) {
        const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
        let value = Number(bytes) || 0;
        let unit = 0;
        while (value >= 1024 && unit < units.length - 1) {
            value /= 1024;
            unit++;
        }
        return (unit === 0 ? String(value) : value.toFixed(1)) + ' ' + units[unit];
    }

    function fmtNumber(value) {
        return Number(value || 0).toLocaleString();
    }

    /**
     * cell text of a server string: alias summaries use <br/> separators. The answers are decoded once on
     * receipt (List.api, OSPolicy.util.decodeResponse), so "<", ">" and "&" here are the stored text: no
     * further entity decoding or tag stripping (a description "a <b> &amp; c" shows as typed).
     */
    function plainText(value) {
        if (value === undefined || value === null) {
            return '';
        }
        return String(value).replace(/<br\s*\/?>/gi, '\n');
    }

    function splitList(raw) {
        return String(raw === undefined || raw === null ? '' : raw).split(',').map((s) => s.trim()).filter((s) => s !== '');
    }

    /**
     * raw keys and their descriptions ("%field" of searchBase, joined with ", "),
     * paired when the counts match, otherwise the description list is used as is
     */
    function pairs(row, field) {
        const keys = splitList(row[field]);
        const labelRaw = row['%' + field];
        if (labelRaw === undefined || labelRaw === null || labelRaw === '') {
            return keys.map((k) => ({value: k, label: k}));
        }
        const labels = String(labelRaw).split(', ').map((s) => plainText(s.trim())).filter((s) => s !== '');
        if (labels.length === keys.length) {
            return keys.map((k, i) => ({value: k, label: labels[i]}));
        }
        return labels.map((l) => ({value: l, label: l}));
    }

    /* ------------------------------------------------------------------------------------ */
    /* chips                                                                                */
    /* ------------------------------------------------------------------------------------ */

    const ALIAS_TYPES = {
        host: {icon: 'fa-list-alt', kind: 'Address'},
        network: {icon: 'fa-list-alt', kind: 'Address'},
        networkgroup: {icon: 'fa-list-alt', kind: 'Address group'},
        dynipv6host: {icon: 'fa-list-alt', kind: 'Dynamic IPv6 host'},
        url: {icon: 'fa-rss', kind: 'Feed (URL)'},
        urltable: {icon: 'fa-rss', kind: 'Feed (URL table)'},
        urljson: {icon: 'fa-rss', kind: 'Feed (JSON)'},
        geoip: {icon: 'fa-flag', kind: 'Country'},
        mac: {icon: 'fa-laptop', kind: 'Device (MAC)'},
        asn: {icon: 'fa-cloud', kind: 'ASN'},
        external: {icon: 'fa-external-link', kind: 'External'},
        authgroup: {icon: 'fa-users', kind: 'User group'},
        port: {icon: 'fa-plug', kind: 'Port'},
        interface_net: {icon: 'fa-sitemap', kind: 'Interface network'}
    };

    /**
     * @param {string} label full name, never truncated
     * @param {string} iconCls font awesome class
     * @param {object} opts {title, cls, kind}
     */
    function chip(label, iconCls, opts) {
        opts = opts || {};
        const ref = opts.ref && (opts.ref.edit || opts.ref.list) ? opts.ref : null;
        /* shared hover card (ospolicy_hovercard.js, opts.card = [type, value]): it replaces the tooltip */
        const card = Array.isArray(opts.card) && opts.card[0] && opts.card[1] ? opts.card : null;
        /*
         * A reference: a real link (new tab / keyboard). A plain click opens the reference card (see _refCard),
         * on chips with a hover card (which has the details) it follows the link.
         */
        return el(ref ? 'a' : 'span', {
            class: ['ospl-chip', opts.cls, ref ? 'ospl-ref' : ''],
            title: card ? undefined : (opts.title || label || undefined),
            href: ref ? (ref.edit || ref.list) : undefined,
            tabindex: card && !ref ? '0' : undefined,
            /* data-value is the card's value then, "Filter by" uses data-label */
            dataset: Object.assign({value: label, label: label}, card ? {osplCard: card[0], value: String(card[1])} : {},
                ref ? {refKind: ref.kind || '', refName: ref.name || label, refEdit: ref.edit || '', refList: ref.list || ''} : {})
        }, [
            iconCls ? icon(iconCls + ' ospl-chip-icon') : null,
            el('span', {class: 'ospl-chip-label', text: label})
        ]);
    }

    function chipList(chips, negate) {
        const node = el('div', {class: ['ospl-chips', negate ? 'ospl-chips--negated' : '']});
        if (negate) {
            node.appendChild(el('span', {class: 'ospl-not', title: t.not, text: t.not}));
        }
        append(node, chips);
        return node;
    }

    /* ------------------------------------------------------------------------------------ */
    /* references: where an object is edited (edit) and where it is listed (list, ?highlight=)  */
    /* ------------------------------------------------------------------------------------ */

    const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

    /** list page url that selects and flashes the entry `value` (uuid, name, ...) */
    function listUrl(page, value) {
        return page + '?' + new URLSearchParams({highlight: String(value)}).toString();
    }

    function refInterface(key) {
        key = String(key || '');
        if (key === '' || key === 'any' || !/^[A-Za-z0-9_]{1,32}$/.test(key)) {
            return null;
        }
        return {kind: t.refInterface, edit: '/ui/policy_net/interfaces/edit/' + encodeURIComponent(key),
            list: listUrl('/ui/policy_net/interfaces', key)};
    }

    /** alias_meta_<field> item (FilterBaseController) */
    function refAddress(item) {
        const value = String(item.value || '');
        if (value === '' || value === 'any' || value === '(self)') {
            return null;
        }
        if (item.isAlias) {
            if (value.indexOf('pol_rep_') === 0) {
                return {kind: t.refThreatFeed, list: listUrl('/ui/policy_threat/feeds', value.substring(8))};
            }
            if (value.indexOf('pol_geo_') === 0) {
                return {kind: t.refCountry, list: listUrl('/ui/policy_threat/geo', value.substring(8))};
            }
            if (value.indexOf('pol_fqdn_') === 0) {
                return null;
            }
            const uuid = String(item.uuid || '');
            return {
                kind: t.refAddress,
                edit: UUID_RE.test(uuid) ? '/ui/policy/address#edit=' + uuid : '',
                list: listUrl('/ui/policy/address', UUID_RE.test(uuid) ? uuid : value)
            };
        }
        /* interface networks / addresses ("lan", "lanip") */
        const label = plainText(item['%value'] || value);
        if (label !== value && /^[a-z][a-z0-9_]*$/.test(value)) {
            return refInterface(/ip$/.test(value) ? value.slice(0, -2) : value);
        }
        return null;
    }

    /** services_meta entry (ListSupport::serviceMeta) */
    function refService(item) {
        const uuid = String(item.uuid || '');
        if (!UUID_RE.test(uuid)) {
            return null;
        }
        const group = item.type === 'group';
        return {kind: group ? t.refServiceGroup : t.refService, edit: '/ui/policy/service#edit' + (group ? '-group' : '') + '=' + uuid,
            list: group ? '/ui/policy/service?' + new URLSearchParams({highlight: uuid}).toString() + '#groups' : listUrl('/ui/policy/service', uuid)};
    }

    /** chip for an alias_meta_<field> entry of a FilterBaseController search result */
    function addressChip(item) {
        const value = String(item.value || '');
        const label = plainText(item['%value'] || value);
        if (value === 'any' || value === '') {
            return chip(t.all, 'fa-asterisk', {cls: 'ospl-chip--any'});
        }
        if (item.isAlias) {
            let type = ALIAS_TYPES[item.aliasType] || {icon: 'fa-list-alt', kind: item.aliasType || 'Alias'};
            if (value.indexOf('pol_rep_') === 0) {
                type = {icon: 'fa-shield', kind: 'Threat feed'};
            } else if (value.indexOf('pol_geo_') === 0) {
                type = ALIAS_TYPES.geoip;
            } else if (value.indexOf('pol_fqdn_') === 0) {
                type = {icon: 'fa-globe', kind: 'FQDN'};
            }
            /* summaries may arrive escaped twice ("&lt;br/&gt;"): line breaks either way */
            const title = [type.kind + ': ' + value, plainText(item.description), plainText(item.summary).replace(/<br\s*\/?>/gi, '\n')]
                .filter((s) => s && s.trim() !== '').join('\n');
            const node = chip(label, type.icon, {title: title, ref: refAddress(item)});
            /* colour dot of the address object (ListSupport::annotateAliasMeta), like the Addresses page */
            const dot = OSP.Addresses && OSP.Addresses.dot(item.color);
            if (dot) {
                node.insertBefore(dot, node.querySelector('.ospl-chip-label'));
            }
            return node;
        }
        if (item.isFqdn || util.isFqdn(value)) {
            return chip(value, 'fa-globe', {title: 'FQDN: ' + value});
        }
        if (label !== value) {
            /* interface networks / addresses and "This Firewall" */
            const isAddr = value === '(self)' || /ip$/.test(value);
            return chip(label, isAddr ? 'fa-dot-circle-o' : 'fa-sitemap', {title: label + ' (' + value + ')', ref: refAddress(item)});
        }
        const family = util.addressFamily(value);
        if (family) {
            const parts = value.split('/');
            const host = parts.length === 1 || (family === 'inet' ? parts[1] === '32' : parts[1] === '128');
            return chip(value, host ? 'fa-desktop' : 'fa-sitemap', {title: (host ? 'Host: ' : 'Network: ') + value, card: host ? ['ip', parts[0]] : null});
        }
        return chip(label, 'fa-list-alt', {title: label});
    }

    function addressChips(row, field) {
        const meta = row['alias_meta_' + field];
        const items = Array.isArray(meta) && meta.length ? meta : splitList(row[field] || 'any').map((v) => ({value: v, '%value': v}));
        return chipList(items.map(addressChip), String(row[field + '_not']) === '1');
    }

    function addressText(row, field) {
        const meta = row['alias_meta_' + field];
        const items = Array.isArray(meta) && meta.length ? meta : splitList(row[field] || 'any').map((v) => ({value: v, '%value': v}));
        const names = items.map((item) => (item.value === 'any' ? t.all : plainText(item['%value'] || item.value)));
        return (String(row[field + '_not']) === '1' ? t.not + ' ' : '') + names.join(', ');
    }

    /* interface "any" (every interface) or no interface at all */
    function interfaceChips(row, field, anyLabel) {
        const items = pairs(row, field);
        if (!items.length) {
            return chipList([chip(anyLabel || t.all, 'fa-asterisk', {cls: 'ospl-chip--any'})]);
        }
        return chipList(items.map((it) => (it.value === 'any'
            ? chip(t.refAny, 'fa-asterisk', {cls: 'ospl-chip--any', title: t.refInterface + ': ' + t.refAny})
            : chip(it.label, 'fa-exchange', {title: it.label + (it.value !== it.label ? ' (' + it.value + ')' : ''), ref: refInterface(it.value),
                card: ['intf', it.value]}))));
    }

    function interfaceText(row, field, anyLabel) {
        const items = pairs(row, field);
        return items.length ? items.map((it) => (it.value === 'any' ? t.refAny : it.label)).join(', ') : (anyLabel || t.all);
    }

    /** services_meta (ListSupport::serviceMeta) or the "%services" description */
    function serviceChips(row, field, allLabel) {
        const meta = row[field + '_meta'];
        if (Array.isArray(meta) && meta.length) {
            return chipList(meta.map((s) => chip(s.name, s.type === 'group' ? 'fa-folder-o' : 'fa-plug', {
                title: (s.type === 'group' ? t.refServiceGroup : t.refService) + ': ' + s.name + (s.summary ? '\n' + s.summary : ''),
                ref: refService(s)
            })));
        }
        const items = pairs(row, field);
        if (!items.length) {
            return chipList([chip(allLabel || 'ALL', 'fa-plug', {cls: 'ospl-chip--any'})]);
        }
        return chipList(items.map((it) => chip(it.label, 'fa-plug')));
    }

    function serviceText(row, field, allLabel) {
        const meta = row[field + '_meta'];
        if (Array.isArray(meta) && meta.length) {
            return meta.map((s) => s.name).join(', ');
        }
        const items = pairs(row, field);
        return items.length ? items.map((it) => it.label).join(', ') : (allLabel || 'ALL');
    }

    function actionBadge(action, label) {
        const accept = String(action) === 'accept';
        return el('span', {class: ['ospl-badge', accept ? 'ospl-badge--accept' : 'ospl-badge--deny']}, [
            icon(accept ? 'fa-check' : 'fa-ban'),
            el('span', {text: label || (accept ? 'ACCEPT' : 'DENY')})
        ]);
    }

    function boolIcon(on, onTitle, offTitle, onIcon, offIcon) {
        return el('span', {class: ['ospl-bool', on ? 'is-on' : 'is-off'], title: on ? onTitle : offTitle},
            icon(on ? (onIcon || 'fa-check') : (offIcon || 'fa-minus')));
    }

    /** "33.4 KB · 214" (bytes · packets), tooltip with all counters */
    function counters(hit, labels) {
        labels = labels || {};
        if (!hit) {
            return el('span', {class: 'ospl-counters ospl-muted', text: '0 B · 0'});
        }
        const title = [
            (labels.packets || 'Packets') + ': ' + fmtNumber(hit.packets),
            (labels.bytes || 'Bytes') + ': ' + fmtNumber(hit.bytes),
            (labels.states || 'Active sessions') + ': ' + fmtNumber(hit.states),
            (labels.evaluations || 'Evaluations') + ': ' + fmtNumber(hit.evaluations)
        ].join('\n');
        return el('span', {class: 'ospl-counters', title: title, text: fmtBytes(hit.bytes) + ' · ' + fmtNumber(hit.packets)});
    }

    function countersText(hit) {
        return hit ? fmtBytes(hit.bytes) + ' · ' + fmtNumber(hit.packets) : '';
    }

    /* ------------------------------------------------------------------------------------ */
    /* small API helpers                                                                    */
    /* ------------------------------------------------------------------------------------ */

    /*
     * The answers are decoded once (OSPolicy.util.decodeResponse: the framework HTML-escapes every array a
     * GUI API action returns), so rows, records and messages hold the stored text; insert them as text.
     * raw: true for an action that returns an unescaped string.
     */
    const decode = (data, raw) => (raw ? (data || {}) : util.decodeResponse(data || {}));

    function post(url, payload, raw) {
        return new Promise(function (resolve) {
            ajaxCall(url, payload || {}, (data, status) => resolve({ok: status === 'success', data: decode(data, raw)}));
        });
    }

    function get(url, params, silent, raw) {
        return new Promise(function (resolve) {
            $.ajax({
                type: 'GET',
                url: url,
                data: params || {},
                dataType: 'json',
                global: !silent,
                complete: (xhr, status) => resolve({ok: status === 'success', data: decode(xhr.responseJSON, raw)})
            });
        });
    }

    /** searchBase endpoint, all rows */
    function search(url, silent, raw) {
        return new Promise(function (resolve) {
            $.ajax({
                type: 'POST',
                url: url,
                dataType: 'json',
                contentType: 'application/json',
                global: !silent,
                data: JSON.stringify({current: 1, rowCount: -1, sort: {}, searchPhrase: ''}),
                complete: (xhr, status) => resolve(status === 'success' && xhr.responseJSON && Array.isArray(xhr.responseJSON.rows)
                    ? decode(xhr.responseJSON.rows, raw) : null)
            });
        });
    }

    /** run calls one after another (config writes take a lock), resolves with all results */
    function sequential(items, fn) {
        const results = [];
        return items.reduce((p, item) => p.then(() => fn(item).then((r) => { results.push(r); })), Promise.resolve())
            .then(() => results);
    }

    function foreignModalOpen() {
        return $('.modal.in:visible, .bootstrap-dialog:visible').length > 0;
    }

    function isTyping(target) {
        if (!target) {
            return false;
        }
        const tag = target.tagName;
        return tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || target.isContentEditable;
    }

    /* ------------------------------------------------------------------------------------ */
    /* popup menu for the column chooser                                                    */
    /* ------------------------------------------------------------------------------------ */

    let openPopup = null;
    function closePopup() {
        if (openPopup) {
            openPopup.node.remove();
            openPopup.anchor.setAttribute('aria-expanded', 'false');
            openPopup = null;
        }
    }
    document.addEventListener('mousedown', function (e) {
        if (openPopup && !openPopup.node.contains(e.target) && !openPopup.anchor.contains(e.target)) {
            closePopup();
        }
    });
    document.addEventListener('keydown', function (e) {
        if (openPopup && e.key === 'Escape') {
            closePopup();
        }
    });

    /**
     * @param {Element} anchor
     * @param {Node|Node[]} content
     * @param {object} opts {align: 'left'|'right' (default), replace: keep open when the anchor is the same, cls}
     */
    function popup(anchor, content, opts) {
        opts = opts || {};
        const wasOpen = openPopup && openPopup.anchor === anchor;
        closePopup();
        if (wasOpen && !opts.replace) {
            return null;
        }
        const node = el('div', {class: ['ospl-popup', opts.cls], role: opts.role || 'menu'}, content);
        document.body.appendChild(node);
        const rect = anchor.getBoundingClientRect();
        const width = node.offsetWidth;
        const maxLeft = window.scrollX + document.documentElement.clientWidth - width - 8;
        const wanted = opts.align === 'left' ? rect.left + window.scrollX : rect.right + window.scrollX - width;
        node.style.top = (rect.bottom + window.scrollY + 4) + 'px';
        node.style.left = Math.max(8, Math.min(wanted, maxLeft)) + 'px';
        anchor.setAttribute('aria-expanded', 'true');
        openPopup = {node: node, anchor: anchor};
        return node;
    }

    /**
     * "+N" button of a collapsed multi value cell: opens a popover with all values.
     * @param {number} count hidden values
     * @param {Function} content () => Node|Node[] popover content (built when opened)
     * @param {string} title accessible label of the button and the popover
     */
    function moreChip(count, content, title) {
        const button = el('button', {type: 'button', class: 'ospl-more', text: '+' + count, title: title || '',
            'aria-label': title || ('+' + count), 'aria-haspopup': 'dialog', 'aria-expanded': 'false'});
        const open = (e) => {
            e.preventDefault();
            e.stopPropagation();
            const node = popup(button, el('div', {class: 'ospl-more-pop'}, content()), {align: 'left', role: 'dialog', cls: 'ospl-popup--more'});
            if (node && title) {
                node.setAttribute('aria-label', title);
            }
        };
        button.addEventListener('click', open);
        /* the row must not take the click (selection, double click edit) */
        button.addEventListener('dblclick', (e) => e.stopPropagation());
        button.addEventListener('mousedown', (e) => e.stopPropagation());
        return button;
    }

    /** "%1 of %2" */
    function fmt2(template, a, b) {
        return String(template).replace('%1', String(a)).replace('%2', String(b));
    }

    /* ------------------------------------------------------------------------------------ */
    /* List                                                                                 */
    /* ------------------------------------------------------------------------------------ */

    let listSeq = 0;

    class List {
        constructor(target, opts) {
            this.root = typeof target === 'string' ? document.querySelector(target) : (target.jquery ? target[0] : target);
            this.opts = Object.assign({
                id: 'list' + (++listSeq),
                columns: [],
                views: [{id: 'flat', label: ''}],
                primaryColumn: 'name',
                actions: {},
                tools: [],
                empty: {},
                isDisabled: (row) => row.enabled !== undefined && String(row.enabled) === '0',
                label: (row) => String(row.name || row.uuid || '')
            }, opts || {});
            this.actions = this.opts.actions;
            /* read only page (System: Admin Profiles, Read access): view only, no create / delete / move / apply */
            this.readOnly = !!(OSP.isReadOnly && OSP.isReadOnly());
            if (this.readOnly) {
                const a = this.opts.actions || {};
                this.actions = a.edit ? {edit: a.edit} : {};
                this.opts.pending = null;
                this.opts.pinnedEdit = this.opts.pinnedEdit || null;
                t.edit = t.view || 'View';
            }
            this.rows = [];
            this.byUuid = {};
            this.table = null;
            this.query = '';
            this.loaded = false;
            this.store = 'ospolicy.list.' + this.opts.id + '.';
            const views = this.opts.views;
            const savedView = localStorage.getItem(this.store + 'view');
            this.view = views.find((v) => v.id === savedView) || views.find((v) => v.id === this.opts.defaultView) || views[0];
            this.collapsed = this._readJson('collapsed', {});
            this.visibility = this._readJson('columns', {});
            /* column widths set by dragging a header edge: per page, list and column (field => px) */
            this.widthsKey = 'widths:' + window.location.pathname;
            this.userWidths = this._readJson(this.widthsKey, {});
            /* column order (dragged at the header or set in the column chooser): same scheme, ids of movable columns */
            this.orderKey = 'order:' + window.location.pathname;
            /* columns of a turned off IP version (System > Settings, "family: 'inet' | 'inet6'") are left out */
            this.opts.columns = this.opts.columns.filter((c) => !c.family || !window.OSPolicyIpVersions || window.OSPolicyIpVersions[c.family] !== false);
            this.baseColumns = this.opts.columns.slice();
            this.order = this._readJson(this.orderKey, []);
            this._applyOrder();
            this.filters = [];
            this.matched = null;
            this.colFilterBtns = {};
            OSP.applyTheme();
            this._build();
            this._bindKeys();
            this._bindDrag();
            this._bindResize();
            this._bindColumnMove();
            this._bindRefs();
            this._initPending();
        }

        _readJson(key, fallback) {
            try {
                const value = JSON.parse(localStorage.getItem(this.store + key) || 'null');
                return value && typeof value === 'object' ? value : fallback;
            } catch (e) {
                return fallback;
            }
        }

        _writeJson(key, value) {
            localStorage.setItem(this.store + key, JSON.stringify(value));
        }

        /* chrome ------------------------------------------------------------------------ */

        _btn(cls, iconCls, label, onClick, title) {
            return el('button', {
                type: 'button',
                class: 'btn btn-sm ' + cls,
                title: title || undefined,
                'aria-label': title || label || undefined,
                on: {click: onClick}
            }, [iconCls ? icon(iconCls) : null, label ? el('span', {text: label}) : null]);
        }

        _build() {
            const a = this.actions;
            clear(this.root);
            this.root.classList.add('ospl-root');

            /* pending banner */
            this.applyBtn = this._btn('btn-primary ospl-apply', 'fa-check', t.apply, () => this.apply());
            this.banner = el('div', {class: 'ospl-banner', role: 'status', hidden: true}, [
                icon('fa-exclamation-circle'),
                el('strong', {text: t.unapplied}),
                el('span', {class: 'ospl-banner-help', text: t.unappliedHelp}),
                el('span', {class: 'ospl-banner-sep', text: '·'}),
                this.applyBtn
            ]);

            /* toolbar: actions | search | views, columns, export, tools */
            const o = this.opts;
            const left = el('div', {class: 'ospl-toolbar-left'});
            if (a.create) {
                append(left, this._btn('btn-primary ospl-create', 'fa-plus', t.createNew, () => a.create()));
            }
            /* tool.write: the button changes something (hidden on read only pages, css [data-osp-write]) */
            const toolBtn = (tool) => {
                const btn = this._btn('btn-default', tool.icon, tool.label || null, () => tool.onClick(this), tool.title);
                if (tool.write) {
                    btn.setAttribute('data-osp-write', '1');
                }
                return btn;
            };
            (o.leftTools || []).filter((tool) => OSP.mayWriteArea(tool.area)).forEach((tool) => append(left, toolBtn(tool)));
            if (o.selectionToolbar !== false) {
                this.editBtn = a.edit ? this._btn('btn-default', 'fa-pencil', t.edit, () => this._withSelection((rows) => a.edit(rows[0]), 1)) : null;
                this.cloneBtn = a.clone ? this._btn('btn-default', 'fa-clone', t.clone, () => this._withSelection((rows) => a.clone(rows[0]), 1)) : null;
                this.deleteBtn = a.remove ? this._btn('btn-default', 'fa-trash-o', t.delete, () => this.confirmDelete(this.selected())) : null;
                append(left, el('div', {class: 'btn-group ospl-selection-actions'}, [this.editBtn, this.cloneBtn, this.deleteBtn]));
            }

            this.searchInput = el('input', {
                type: 'search',
                class: 'form-control input-sm ospl-search-input',
                placeholder: t.search,
                'aria-label': t.search,
                title: t.searchHint,
                on: {
                    input: () => this.setQuery(this.searchInput.value, true),
                    keydown: (e) => {
                        /* backspace in an empty search removes the last column filter */
                        if (e.key === 'Backspace' && this.searchInput.value === '' && this.filters.length) {
                            this.removeFilter(this.filters[this.filters.length - 1].col);
                        }
                    }
                }
            });
            this.filterTokens = el('span', {class: 'ospl-filter-tokens'});
            let addFilterBtn = null;
            if (o.filterBuilder) {
                addFilterBtn = el('button', {
                    type: 'button',
                    class: 'ospl-search-add',
                    title: t.addFilter,
                    'aria-label': t.addFilter,
                    'aria-haspopup': 'true',
                    'aria-expanded': 'false',
                    on: {click: () => this._columnPicker(addFilterBtn)}
                }, icon('fa-plus-circle'));
            }
            this.addFilterBtn = addFilterBtn;
            const searchBox = el('div', {class: ['ospl-search', o.filterBuilder ? 'ospl-search--builder' : '']},
                [addFilterBtn, icon('fa-search ospl-search-icon'), this.filterTokens, this.searchInput]);

            const right = el('div', {class: 'ospl-toolbar-right'});
            const dropdown = o.viewSwitch === 'dropdown';
            if (o.exportFormats && o.exportFormats.length) {
                const exportBtn = this._btn('btn-default ospl-export', 'fa-download', t.exportTitle, () => this._exportMenu(exportBtn));
                exportBtn.appendChild(el('span', {class: 'caret'}));
                exportBtn.setAttribute('aria-haspopup', 'true');
                exportBtn.setAttribute('aria-expanded', 'false');
                right.appendChild(exportBtn);
            }
            if (this.opts.views.length > 1 && dropdown) {
                this.viewBtn = this._btn('btn-default ospl-view-switch', null, this.view.label, () => this._viewMenu());
                this.viewBtn.appendChild(el('span', {class: 'caret'}));
                this.viewBtn.setAttribute('aria-haspopup', 'true');
                this.viewBtn.setAttribute('aria-expanded', 'false');
                this.viewBtn.setAttribute('aria-label', t.view);
                right.appendChild(this.viewBtn);
            } else if (this.opts.views.length > 1) {
                this.viewButtons = {};
                const group = el('div', {class: 'btn-group ospl-views', role: 'group'});
                this.opts.views.forEach((v) => {
                    const btn = this._btn('btn-default', v.icon || null, v.label, () => this.setView(v.id));
                    this.viewButtons[v.id] = btn;
                    group.appendChild(btn);
                });
                right.appendChild(group);
            }
            this.columnsBtn = this._btn('btn-default', 'fa-columns', null, () => this._columnMenu(this.columnsBtn), t.columns);
            this.columnsBtn.setAttribute('aria-haspopup', 'true');
            this.columnsBtn.setAttribute('aria-expanded', 'false');
            const csvBtn = o.exportFormats ? null : this._btn('btn-default', 'fa-download', null, () => this.exportCsv(), t.exportCsv);
            const tools = (this.opts.tools || []).filter((tool) => OSP.mayWriteArea(tool.area)).map(toolBtn);
            append(right, el('div', {class: 'btn-group'}, [this.columnsBtn, csvBtn].concat(tools)));

            this.toolbar = el('div', {class: 'ospl-toolbar'}, [left, searchBox, right]);

            this.notice = el('div', {class: 'ospl-notice', hidden: true});
            this.emptyNode = el('div', {class: 'ospl-empty', hidden: true}, [
                el('div', {class: 'ospl-empty-text', text: (this.opts.empty && this.opts.empty.text) || t.noItems}),
                a.create ? this._btn('btn-primary', 'fa-plus', (this.opts.empty && this.opts.empty.createLabel) || t.createNew, () => a.create()) : null
            ]);
            this.noMatchNode = el('div', {class: 'ospl-nomatch', hidden: true}, [
                el('span', {text: t.noMatches}),
                el('button', {type: 'button', class: 'btn btn-link btn-xs', text: t.clearFilter, on: {click: () => this.setQuery('')}})
            ]);
            /* the empty and no-match messages live INSIDE the table (its placeholder row), not as boxes above it
               (user: the box above the table was wasted space next to the table's own "no results" row) */
            this.placeholderText = el('div', {class: 'ospl-placeholder-text'});
            this.placeholderAction = el('div', {class: 'ospl-placeholder-action'});
            this.placeholderNode = el('div', {class: 'ospl-placeholder'}, [this.placeholderText, this.placeholderAction]);
            this._paintPlaceholder('empty');
            this.tableNode = el('div', {class: 'ospl-table'});
            this.footNode = el('div', {class: 'ospl-foot', hidden: true});
            this.statusNode = null;
            if (o.statusBar) {
                this.statusSelection = el('span', {class: 'ospl-status-selection'});
                this.statusCount = el('span', {class: 'ospl-status-count', 'aria-live': 'polite'});
                this.statusNode = el('div', {class: 'ospl-status'}, [this.statusSelection, this.statusCount]);
            }

            append(this.root, [this.banner, this.toolbar, this.notice, this.tableNode,
                this.statusNode, this.footNode]);
            this._paintViewButtons();
            this._paintSelection();
        }

        /** a message line between toolbar and table, Node / string, null hides it */
        setNotice(content, level) {
            clear(this.notice);
            this.notice.className = 'ospl-notice' + (level ? ' ospl-notice--' + level : '');
            if (content === null || content === undefined || content === '') {
                this.notice.hidden = true;
                return;
            }
            append(this.notice, content);
            this.notice.hidden = false;
        }

        /** a muted help line below the table */
        setFooter(content) {
            clear(this.footNode);
            this.footNode.hidden = !content;
            if (content) {
                append(this.footNode, content);
            }
        }

        _paintViewButtons() {
            if (this.viewBtn) {
                this.viewBtn.querySelector('span:not(.caret)').textContent = this.view.label;
            }
            Object.keys(this.viewButtons || {}).forEach((id) => {
                const on = id === this.view.id;
                this.viewButtons[id].classList.toggle('active', on);
                this.viewButtons[id].setAttribute('aria-pressed', on ? 'true' : 'false');
            });
        }

        _paintChecks() {
            if (!this.opts.checkboxes || !this.table) {
                return;
            }
            const selected = new Set(this.selected().map((row) => row.uuid));
            this.root.querySelectorAll('.tabulator-row').forEach((rowEl) => {
                const box = rowEl.querySelector('input.ospl-check');
                if (box) {
                    box.checked = rowEl.classList.contains('tabulator-selected');
                }
            });
            if (this.checkAll) {
                const rows = this.built ? this.table.getData('active').filter((row) => !row._pinned) : [];
                const count = rows.filter((row) => selected.has(row.uuid)).length;
                this.checkAll.checked = rows.length > 0 && count === rows.length;
                this.checkAll.indeterminate = count > 0 && count < rows.length;
            }
        }

        _paintSelection() {
            this._paintChecks();
            const count = this.selected().length;
            if (this.editBtn) {
                this.editBtn.disabled = count !== 1;
            }
            if (this.cloneBtn) {
                this.cloneBtn.disabled = count !== 1;
            }
            if (this.deleteBtn) {
                this.deleteBtn.disabled = !this._removable(this.selected());
                this._markBlocked(this.deleteBtn, this.selected());
            }
            this._paintStatus();
            this._paintBar();
        }

        /* toolbar menus ------------------------------------------------------------------ */

        /** popup with menu items [{icon, label, checked, onClick}] or {separator} / {header} */
        _menuPopup(anchor, items, opts) {
            const nodes = items.map((item) => {
                if (item.separator) {
                    return el('div', {class: 'ospl-popup-sep'});
                }
                if (item.header) {
                    return el('div', {class: 'ospl-popup-header', text: item.header});
                }
                return el('button', {
                    type: 'button',
                    class: ['ospl-popup-item', item.checked ? 'is-checked' : '', item.indent ? 'ospl-popup-item--indent' : ''],
                    role: 'menuitem',
                    disabled: !!item.disabled,
                    on: {click: () => {
                        closePopup();
                        item.onClick();
                    }}
                }, [
                    icon((item.checked ? 'fa-check' : (item.icon || 'fa-fw')) + ' ospl-popup-icon'),
                    el('span', {text: item.label})
                ]);
            });
            return popup(anchor, nodes, opts);
        }

        _exportMenu(anchor) {
            const formats = this.opts.exportFormats || ['csv'];
            this._menuPopup(anchor, formats.map((f) => (f === 'json'
                ? {icon: 'fa-file-code-o', label: t.exportJson, onClick: () => this.exportJson()}
                : {icon: 'fa-file-text-o', label: t.exportCsv, onClick: () => this.exportCsv()})));
        }

        _viewMenu() {
            this._menuPopup(this.viewBtn, this.opts.views.map((v) => ({
                label: v.label,
                checked: v.id === this.view.id,
                onClick: () => this.setView(v.id)
            })));
        }

        /* column filters ---------------------------------------------------------------- */

        _column(id) {
            return this.opts.columns.find((c) => c.id === id) || null;
        }

        _filterable() {
            return this.opts.columns.filter((c) => c.filterable !== false);
        }

        /** values a column filter compares against */
        colValues(col, row) {
            if (typeof col.values === 'function') {
                return (col.values(row) || []).map((v) => String(v ?? '').trim()).filter((v) => v !== '');
            }
            const text = this.cellText(col, row).trim();
            return text === '' ? [] : [text];
        }

        _filterMatch(filter, row) {
            const col = this._column(filter.col);
            if (!col) {
                return true;
            }
            const values = this.colValues(col, row).map((v) => v.toLowerCase());
            const wanted = filter.values.map((v) => v.toLowerCase());
            const hit = filter.exact
                ? values.some((v) => wanted.indexOf(v) !== -1)
                : values.some((v) => wanted.some((w) => v.indexOf(w) !== -1));
            return filter.not ? !hit : hit;
        }

        /** add or replace the filter of a column, empty values remove it */
        addFilter(colId, values, exact, not) {
            values = (values || []).map((v) => String(v).trim()).filter((v) => v !== '');
            this.filters = this.filters.filter((f) => f.col !== colId);
            if (values.length) {
                this.filters.push({col: colId, values: values, exact: !!exact, not: !!not});
            }
            this._applyFilter();
        }

        removeFilter(colId) {
            this.addFilter(colId, []);
        }

        clearFilters() {
            this.filters = [];
            this.setQuery('');
        }

        _paintFilters() {
            if (!this.filterTokens) {
                return;
            }
            clear(this.filterTokens);
            this.filters.forEach((f) => {
                const col = this._column(f.col);
                if (!col) {
                    return;
                }
                const token = el('span', {class: ['ospl-filter-token', f.not ? 'is-not' : '']}, [
                    el('button', {
                        type: 'button',
                        class: 'ospl-filter-token-edit',
                        title: t.filter + ': ' + col.title,
                        on: {click: () => this._filterEditor(col, token, {align: 'left'})}
                    }, [
                        el('span', {class: 'ospl-filter-token-col', text: col.title + (f.not ? ' \u2260' : (f.exact ? ' =' : ':'))}),
                        el('span', {class: 'ospl-filter-token-val', text: f.values.join(', ')})
                    ]),
                    el('button', {
                        type: 'button',
                        class: 'ospl-filter-token-remove',
                        title: t.removeFilter,
                        'aria-label': t.removeFilter + ': ' + col.title,
                        on: {click: () => this.removeFilter(f.col)}
                    }, icon('fa-times'))
                ]);
                this.filterTokens.appendChild(token);
            });
            Object.keys(this.colFilterBtns).forEach((id) => {
                const active = this.filters.some((f) => f.col === id);
                this.colFilterBtns[id].classList.toggle('is-active', active);
                const header = this.colFilterBtns[id].closest('.tabulator-col');
                if (header) {
                    header.classList.toggle('ospl-col--filtered', active);
                }
            });
        }

        /** "Filterable Columns" list (the "+" in the search box) */
        _columnPicker(anchor) {
            const cols = this._filterable().filter((c) => this.isColumnVisible(c));
            const items = [el('div', {class: 'ospl-popup-title', text: t.filterableColumns})];
            cols.forEach((col) => items.push(el('button', {
                type: 'button',
                class: ['ospl-popup-item', this.filters.some((f) => f.col === col.id) ? 'is-checked' : ''],
                role: 'menuitem',
                on: {click: () => this._filterEditor(col, anchor, {align: 'left', replace: true})}
            }, [icon('fa-filter ospl-popup-icon'), el('span', {text: col.title})])));
            popup(anchor, items, {align: 'left', cls: 'ospl-popup--columns'});
        }

        /** Filter popover of one column: Contains / Exact Match, NOT, values, suggestions with counts, Apply */
        _filterEditor(col, anchor, opts) {
            const current = this.filters.find((f) => f.col === col.id) || {values: [], exact: false, not: false};
            const state = {exact: current.exact, not: current.not};
            /* the values one per row (shared multitext field); Enter applies, "+" adds a row */
            const valuesId = util.uniqueId('ospl_filter');
            const valueList = OSP.widgets.multitext({id: 'values', label: t.filter + ': ' + col.title, hint: t.filterValues, addLabel: t.addValue},
                {inputId: () => valuesId, changed: () => {}});
            valueList.set(current.values);
            valueList.node.classList.add('ospl-filter-input');
            valueList.node.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' && e.target.tagName === 'INPUT') {
                    e.preventDefault();
                    e.stopPropagation();
                    apply();
                }
            }, true);
            const parse = () => valueList.get();
            const modeBtn = (exact, label) => el('button', {
                type: 'button',
                class: ['btn', 'btn-default', 'btn-sm', state.exact === exact ? 'active' : ''],
                'aria-pressed': state.exact === exact ? 'true' : 'false',
                text: label,
                on: {click: (e) => {
                    state.exact = exact;
                    Array.from(e.currentTarget.parentNode.children).forEach((b) => {
                        const on = b === e.currentTarget;
                        b.classList.toggle('active', on);
                        b.setAttribute('aria-pressed', on ? 'true' : 'false');
                    });
                }}
            });
            const notInput = el('input', {type: 'checkbox', checked: state.not, on: {change: () => { state.not = notInput.checked; }}});

            /* suggestions: distinct values of all rows with their counts */
            const counts = new Map();
            this.rows.concat(this.opts.filterPinned ? (this.pinnedRows || []) : []).forEach((row) => {
                const seen = {};
                this.colValues(col, row).forEach((v) => {
                    if (!seen[v]) {
                        seen[v] = true;
                        counts.set(v, (counts.get(v) || 0) + 1);
                    }
                });
            });
            const suggestions = Array.from(counts.entries())
                .sort((x, y) => y[1] - x[1] || x[0].localeCompare(y[0]))
                .slice(0, 50)
                .map(([value, count]) => el('button', {
                    type: 'button',
                    class: ['ospl-suggestion', parse().indexOf(value) !== -1 ? 'is-selected' : ''],
                    on: {click: (e) => {
                        const values = parse();
                        const idx = values.indexOf(value);
                        if (idx === -1) {
                            values.push(value);
                        } else {
                            values.splice(idx, 1);
                        }
                        valueList.set(values);
                        e.currentTarget.classList.toggle('is-selected', idx === -1);
                        valueList.focusNode.focus();
                    }}
                }, [el('span', {class: 'ospl-suggestion-label', text: value}), el('span', {class: 'ospl-suggestion-count', text: String(count)})]));

            const apply = () => {
                closePopup();
                this.addFilter(col.id, parse(), state.exact, state.not);
            };
            const content = el('div', {class: 'ospl-filter'}, [
                el('div', {class: 'ospl-popup-title', text: t.filter + ': ' + col.title}),
                el('div', {class: 'ospl-filter-body'}, [
                    el('div', {class: 'ospl-filter-mode'}, [
                        el('div', {class: 'btn-group ospl-segmented', role: 'group'}, [modeBtn(false, t.contains), modeBtn(true, t.exactMatch)]),
                        el('label', {class: 'ospl-filter-not'}, [notInput, el('span', {text: t.not})])
                    ]),
                    valueList.node
                ]),
                el('div', {class: 'ospl-popup-header', text: t.suggestions}),
                el('div', {class: 'ospl-suggestions'}, suggestions.length ? suggestions : el('div', {class: 'ospl-muted ospl-suggestion-empty', text: t.noSuggestions})),
                el('div', {class: 'ospl-filter-foot'}, [
                    el('button', {type: 'button', class: 'btn btn-primary btn-sm', text: t.applyFilter, on: {click: apply}}),
                    current.values.length ? el('button', {type: 'button', class: 'btn btn-link btn-sm', text: t.removeFilter, on: {click: () => {
                        closePopup();
                        this.removeFilter(col.id);
                    }}}) : null
                ])
            ]);
            const node = popup(anchor, content, Object.assign({cls: 'ospl-popup--filter', role: 'dialog'}, opts || {}));
            if (node) {
                valueList.focusNode.focus();
            }
        }

        /* status bar / inline actions ------------------------------------------------------ */

        _paintStatus() {
            if (!this.statusNode) {
                return;
            }
            const total = this.rows.length + (this.pinnedRows ? this.pinnedRows.length : 0);
            const shown = this.table && (this.query !== '' || this.filters.length) ? this.table.getDataCount('active') : total;
            this.statusCount.textContent = shown === total ? String(total) : fmt2(t.countOf, shown, total);
            const selected = this.table ? this.selected().length : 0;
            this.statusSelection.textContent = selected ? OSP.fmt(t.selectedCount, selected) : '';
        }

        /** the table holder keeps its height when rows grow outside Tabulator (inline bar) */
        _resizeHolder() {
            const manager = this.table && this.table.rowManager;
            /* not while a rebuilt table is still being set up (no renderer yet) */
            if (manager && manager.renderer && typeof manager.adjustTableSize === 'function') {
                manager.adjustTableSize();
            }
        }

        _paintBar() {
            /* remove every bar, not only the last one we remember: row redraws can lose that reference */
            const holder = this.root;
            const stale = holder ? holder.querySelectorAll('.ospl-rowbar') : [];
            if (this.barNode || stale.length) {
                stale.forEach((node) => node.remove());
                if (this.barNode) {
                    this.barNode.remove();
                }
                this.barNode = null;
                this._resizeHolder();
            }
            if (!this.opts.inlineActions || !this.table) {
                return;
            }
            const rows = this.selected();
            if (!rows.length) {
                return;
            }
            const row = this.table.getRow(rows[rows.length - 1].uuid);
            const element = row ? row.getElement() : null;
            if (!element) {
                return;
            }
            const a = this.actions;
            const single = rows.length === 1 ? rows[0] : null;
            const anyDisabled = rows.some((r) => this.opts.isDisabled(r));
            const btn = (iconCls, label, fn) => el('button', {type: 'button', class: 'btn btn-default btn-sm', on: {click: fn}},
                [icon(iconCls), el('span', {text: label})]);
            const moreBtn = btn('fa-chevron-down', t.more, () => this._menuPopup(moreBtn, this._flatMenu(rows[rows.length - 1], null), {align: 'left'}));
            moreBtn.setAttribute('aria-haspopup', 'true');
            moreBtn.setAttribute('aria-expanded', 'false');
            /* page specific buttons before "More" (opts.inlineTools(rows) => [{icon, label, title, onClick(button, rows)}]) */
            const extra = typeof this.opts.inlineTools === 'function' ? (this.opts.inlineTools(rows) || []).map((tool) => {
                const node = btn(tool.icon, tool.label, () => tool.onClick(node, rows));
                if (tool.title) {
                    node.title = tool.title;
                }
                if (tool.menu) {
                    node.appendChild(el('span', {class: 'caret'}));
                    node.setAttribute('aria-haspopup', 'true');
                    node.setAttribute('aria-expanded', 'false');
                }
                return node;
            }) : [];
            const bar = el('div', {class: 'ospl-rowbar', role: 'toolbar'}, [
                single && a.edit ? btn('fa-pencil', t.edit, () => a.edit(single)) : null,
                single && a.clone ? btn('fa-clone', t.clone, () => a.clone(single)) : null,
                a.toggle ? btn(anyDisabled ? 'fa-check-circle-o' : 'fa-ban', anyDisabled ? t.enable : t.disable,
                    () => this.toggle(rows, anyDisabled)) : null,
                a.remove ? this._markBlocked(Object.assign(btn('fa-trash-o', t.delete, () => this.confirmDelete(rows)), {disabled: !this._removable(rows)}), rows) : null,
                ...extra,
                moreBtn,
                rows.length > 1 ? el('span', {class: 'ospl-rowbar-count', text: OSP.fmt(t.selectedCount, rows.length)}) : null
            ]);
            /* keep clicks in the bar away from the row selection and the table's menus */
            ['click', 'mousedown', 'dblclick', 'contextmenu'].forEach((type) => bar.addEventListener(type, (e) => e.stopPropagation()));
            /* rows can be detached and re-attached on redraw: clear the target row as well */
            element.querySelectorAll('.ospl-rowbar').forEach((node) => node.remove());
            element.appendChild(bar);
            this.barNode = bar;
            this._resizeHolder();
        }

        /* references ------------------------------------------------------------------- */

        /*
         * A plain click on a reference chip (a.ospl-ref) opens a small reference card: the object,
         * "Edit" (its editor) and "Show in list" (its list page, the entry selected and flashed). Modified
         * clicks (new tab / window) and the middle button follow the link itself.
         */
        _bindRefs() {
            this.root.addEventListener('click', (e) => {
                const link = e.target && e.target.closest ? e.target.closest('a.ospl-ref') : null;
                if (!link || !this.root.contains(link) || e.button !== 0 || e.ctrlKey || e.metaKey || e.shiftKey || e.altKey ||
                    link.dataset.osplCard) {
                    return;
                }
                e.preventDefault();
                this._refCard(link);
            });
        }

        _refCard(link) {
            const d = link.dataset;
            const item = (href, iconCls, label) => el('a', {class: 'ospl-popup-item ospl-ref-action', role: 'menuitem', href: href},
                [icon(iconCls + ' ospl-popup-icon'), el('span', {text: label})]);
            const details = String(link.getAttribute('title') || '').split('\n').slice(1).filter((s) => s.trim() !== '').slice(0, 6);
            const node = popup(link, [
                el('div', {class: 'ospl-ref-head'}, [
                    d.refKind ? el('span', {class: 'ospl-ref-kind', text: d.refKind}) : null,
                    el('strong', {class: 'ospl-ref-name', text: d.refName || link.textContent})
                ]),
                details.length ? el('div', {class: 'ospl-ref-details'}, details.map((s) => el('div', {text: s}))) : null,
                el('div', {class: 'ospl-popup-sep'}),
                d.refEdit ? item(d.refEdit, 'fa-pencil', t.refEdit) : null,
                d.refList ? item(d.refList, 'fa-external-link', d.refEdit ? t.refShow : t.refOpen) : null
            ], {align: 'left', cls: 'ospl-popup--ref'});
            if (node) {
                const first = node.querySelector('a');
                if (first) {
                    first.focus();
                }
            }
        }

        /*
         * ?highlight=<uuid|name|id> (or #highlight=...): after the first load the matching row is selected,
         * revealed (filters cleared, group expanded) and flashed; the parameter is removed from the address
         * so a reload does not repeat it. Lists on the same page without such a row ignore it.
         */
        static highlightTarget() {
            const fromQuery = new URLSearchParams(window.location.search).get('highlight');
            if (fromQuery) {
                return fromQuery;
            }
            const hash = window.location.hash.replace(/^#/, '');
            return /(^|&)highlight=/.test(hash) ? new URLSearchParams(hash).get('highlight') : null;
        }

        static clearHighlightTarget() {
            const url = new URL(window.location.href);
            url.searchParams.delete('highlight');
            const hash = url.hash.replace(/^#/, '');
            if (/(^|&)highlight=/.test(hash)) {
                const params = new URLSearchParams(hash);
                params.delete('highlight');
                url.hash = params.toString();
            }
            window.history.replaceState(window.history.state, '', url.pathname + url.search + (url.hash && url.hash !== '#' ? url.hash : ''));
        }

        /** a row by uuid, name (exact, then case-insensitive), sequence / id or address */
        findRow(want) {
            want = String(want || '').trim();
            if (want === '') {
                return null;
            }
            const lower = want.toLowerCase();
            const fields = ['name', 'descr', 'description', 'address', 'subnet'];
            const strip = (v) => String(v || '').split('/')[0];
            return this.rows.find((r) => r.uuid === want) ||
                this.rows.find((r) => fields.some((f) => r[f] !== undefined && String(r[f]) === want)) ||
                this.rows.find((r) => fields.some((f) => r[f] !== undefined && String(r[f]).toLowerCase() === lower)) ||
                this.rows.find((r) => r.sequence !== undefined && String(r.sequence) === want) ||
                this.rows.find((r) => ['address', 'subnet'].some((f) => r[f] !== undefined && strip(r[f]) === strip(want))) || null;
        }

        _consumeHighlight() {
            if (this.highlightDone) {
                return;
            }
            this.highlightDone = true;
            const row = this.findRow(List.highlightTarget());
            if (!row) {
                return;
            }
            const run = () => {
                if (this.query !== '' || this.filters.length) {
                    this.filters = [];
                    this.setQuery('');
                }
                /* the table may be rebuilt once more (fonts, column fit): mark the row again after that */
                this.highlightUntil = Date.now() + 3000;
                window.setTimeout(() => this.highlight(row.uuid), 60);
                List.clearHighlightTarget();
            };
            if (this.built) {
                run();
            } else {
                this.table.on('tableBuilt', run);
            }
        }

        /** select, reveal and mark a row; null clears the mark */
        highlight(uuid) {
            const previous = this.matched;
            this.matched = uuid || null;
            if (!this.table) {
                return;
            }
            [previous, this.matched].forEach((id) => {
                const row = id ? this.table.getRow(id) : false;
                if (row) {
                    row.getElement().classList.toggle('ospl-row--matched', id === this.matched);
                }
            });
            if (!this.matched) {
                return;
            }
            const row = this.table.getRow(this.matched);
            if (!row) {
                return;
            }
            const group = typeof row.getGroup === 'function' ? row.getGroup() : null;
            if (group && !group.isVisible()) {
                group.show();
            }
            this.table.deselectRow();
            if (!row.getData()._pinned) {
                row.select();
            }
            this.table.scrollToRow(row, 'center', false).catch(() => null);
            const element = row.getElement();
            element.classList.add('ospl-row--matched');
            element.classList.remove('ospl-row--flash');
            void element.offsetWidth;
            element.classList.add('ospl-row--flash');
        }

        _withSelection(fn, exactly) {
            const rows = this.selected();
            if (!rows.length || (exactly && rows.length !== exactly)) {
                return;
            }
            fn(rows);
        }

        /* columns ----------------------------------------------------------------------- */

        isColumnVisible(col) {
            if (col.fixed) {
                return true;
            }
            if (Object.prototype.hasOwnProperty.call(this.visibility, col.id)) {
                return !!this.visibility[col.id];
            }
            return col.visible !== false;
        }

        _viewHidden(col) {
            return (this.view.hiddenColumns || []).indexOf(col.id) !== -1;
        }

        _setColumnVisible(col, visible) {
            this.visibility[col.id] = visible;
            this._writeJson('columns', this.visibility);
            if (this.table && !this._viewHidden(col)) {
                const column = this.table.getColumn(col.id);
                if (column) {
                    visible ? column.show() : column.hide();
                }
                this.table.redraw();
            }
            this._applyFilter();
        }

        /*
         * Column chooser: the fixed columns, the shown columns in their current order (drag a row or use the
         * arrows to reorder, untick to hide) and the hidden ones A-Z (tick to show, the column comes back at its
         * place in the order). Changes apply at once, "Reset columns" restores shown columns, order and widths.
         */
        _columnMenu(anchor) {
            let node = null;
            const render = () => {
                const cols = this.opts.columns.filter((c) => !this._viewHidden(c));
                const pinned = cols.filter((c) => !this._isMovable(c));
                const active = cols.filter((c) => this._isMovable(c) && this.isColumnVisible(c));
                const inactive = cols.filter((c) => this._isMovable(c) && !this.isColumnVisible(c))
                    .sort((x, y) => String(x.title).localeCompare(String(y.title)));
                const check = (col) => {
                    const input = el('input', {type: 'checkbox', checked: this.isColumnVisible(col), disabled: !!col.fixed,
                        on: {change: () => {
                            this._setColumnVisible(col, input.checked);
                            refresh();
                        }}});
                    return el('label', {class: 'ospl-colrow-label'}, [input, el('span', {text: col.title})]);
                };
                const arrow = (iconCls, title, disabled, fn) => el('button', {type: 'button', class: 'ospl-colrow-arrow', title: title,
                    'aria-label': title, disabled: disabled, on: {click: (e) => {
                        e.stopPropagation();
                        fn();
                        refresh(e.currentTarget.classList.contains('is-up') ? 'up' : 'down');
                    }}}, icon(iconCls));
                const rows = active.map((col, i) => {
                    const up = arrow('fa-chevron-up', t.moveUp + ': ' + col.title, i === 0, () => this.moveColumn(col.id, active[i - 1].id, false));
                    const down = arrow('fa-chevron-down', t.moveDown + ': ' + col.title, i === active.length - 1,
                        () => this.moveColumn(col.id, active[i + 1].id, true));
                    up.classList.add('is-up');
                    return el('div', {class: 'ospl-colrow', dataset: {col: col.id}}, [
                        el('span', {class: 'ospl-colrow-grip', title: t.dragColumn, 'aria-hidden': 'true'}, icon('fa-bars')),
                        check(col),
                        el('span', {class: 'ospl-colrow-arrows'}, [up, down])
                    ]);
                });
                const activeList = el('div', {class: 'ospl-collist ospl-collist--active'}, rows);
                activeList.addEventListener('mousedown', (e) => this._chooserDragStart(e, activeList, refresh));
                return [
                    pinned.length ? el('div', {class: 'ospl-colfixed'}, [
                        el('span', {class: 'ospl-colfixed-label', text: t.fixedColumns}),
                        ...pinned.map((c) => el('span', {class: 'ospl-colfixed-chip', text: c.title}))
                    ]) : null,
                    el('div', {class: 'ospl-popup-header', text: t.activeColumns + ' (' + active.length + ')'}),
                    activeList,
                    inactive.length ? el('div', {class: 'ospl-popup-header', text: t.inactiveColumns + ' (' + inactive.length + ')'}) : null,
                    inactive.length ? el('div', {class: 'ospl-collist'}, inactive.map((col) => el('div', {class: 'ospl-colrow ospl-colrow--off'}, check(col)))) : null,
                    el('div', {class: 'ospl-popup-sep'}),
                    el('button', {type: 'button', class: 'ospl-popup-item ospl-popup-link', text: t.resetColumns, on: {click: () => {
                        closePopup();
                        this.resetColumns();
                    }}})
                ].filter(Boolean);
            };
            /* rebuild the content in place, keeping the scroll position and the focused arrow */
            const refresh = (focus) => {
                if (!node || !node.isConnected) {
                    return;
                }
                const scroll = node.scrollTop;
                const active = document.activeElement && node.contains(document.activeElement) ? document.activeElement.closest('.ospl-colrow') : null;
                const id = active ? active.dataset.col : null;
                node.replaceChildren(...render());
                node.scrollTop = scroll;
                if (id) {
                    const row = node.querySelector('.ospl-colrow[data-col="' + CSS.escape(id) + '"]');
                    const target = row ? (row.querySelector(focus === 'up' ? '.is-up:not([disabled])' : '.ospl-colrow-arrow:not(.is-up):not([disabled])') ||
                        row.querySelector('input')) : null;
                    if (target) {
                        target.focus();
                    }
                }
            };
            node = popup(anchor || this.columnsBtn, render(), {cls: 'ospl-popup--columns ospl-popup--chooser'});
        }

        /* drag a row of the chooser's active list to another place (mouse); the arrows do the same by keyboard */
        _chooserDragStart(e, listNode, refresh) {
            const row = e.target.closest ? e.target.closest('.ospl-colrow') : null;
            if (e.button !== 0 || !row || e.target.closest('input, button')) {
                return;
            }
            e.preventDefault();
            const rows = Array.from(listNode.querySelectorAll('.ospl-colrow'));
            const startY = e.clientY;
            let dragging = false;
            let target = null;
            const mark = (y) => {
                target = null;
                rows.forEach((r) => r.classList.remove('is-drop-before', 'is-drop-after'));
                for (const r of rows) {
                    const box = r.getBoundingClientRect();
                    if (y < box.top + box.height / 2) {
                        target = {row: r, after: false};
                        break;
                    }
                    target = {row: r, after: true};
                }
                if (target && target.row !== row) {
                    target.row.classList.add(target.after ? 'is-drop-after' : 'is-drop-before');
                }
            };
            const move = (ev) => {
                if (!dragging && Math.abs(ev.clientY - startY) < 4) {
                    return;
                }
                dragging = true;
                row.classList.add('is-dragging');
                listNode.classList.add('is-sorting');
                mark(ev.clientY);
            };
            const up = () => {
                document.removeEventListener('mousemove', move);
                document.removeEventListener('mouseup', up);
                row.classList.remove('is-dragging');
                listNode.classList.remove('is-sorting');
                rows.forEach((r) => r.classList.remove('is-drop-before', 'is-drop-after'));
                if (dragging && target && target.row !== row) {
                    this.moveColumn(row.dataset.col, target.row.dataset.col, target.after);
                    refresh();
                }
            };
            document.addEventListener('mousemove', move);
            document.addEventListener('mouseup', up);
        }

        /* column order --------------------------------------------------------------------- */

        /* fixed columns and columns with movable: false keep their place */
        _isMovable(col) {
            return !!col && !col.fixed && col.movable !== false;
        }

        /*
         * opts.columns in the saved order: the movable columns fill the places of movable columns in the saved
         * order, the others keep their own. A column the saved order does not know (new in a later version)
         * follows the column it follows in the definition.
         */
        _applyOrder() {
            const base = this.baseColumns;
            const movable = base.filter((c) => this._isMovable(c));
            const known = new Set(movable.map((c) => c.id));
            const saved = Array.isArray(this.order) ? this.order : [];
            const ordered = saved.filter((id, i) => known.has(id) && saved.indexOf(id) === i);
            movable.forEach((col, i) => {
                if (ordered.indexOf(col.id) !== -1) {
                    return;
                }
                let pos = 0;
                for (let j = i - 1; j >= 0; j--) {
                    const k = ordered.indexOf(movable[j].id);
                    if (k !== -1) {
                        pos = k + 1;
                        break;
                    }
                }
                ordered.splice(pos, 0, col.id);
            });
            const queue = ordered.map((id) => movable.find((c) => c.id === id));
            const result = base.map((c) => (this._isMovable(c) ? queue.shift() : c));
            /* in place: the page keeps its reference to the column array */
            this.opts.columns.splice(0, this.opts.columns.length, ...result);
        }

        _setOrder(ids, rebuild) {
            this.order = ids;
            this._writeJson(this.orderKey, ids);
            this._applyOrder();
            if (rebuild && this.table) {
                this._rebuildKeepSelection();
            }
        }

        /** move column `id` before (after: true behind) column `targetId` */
        moveColumn(id, targetId, after) {
            const ids = this.opts.columns.filter((c) => this._isMovable(c)).map((c) => c.id);
            const from = ids.indexOf(id);
            if (from === -1 || id === targetId) {
                return;
            }
            ids.splice(from, 1);
            let to = ids.indexOf(targetId);
            if (to === -1) {
                return;
            }
            ids.splice(after ? to + 1 : to, 0, id);
            this._setOrder(ids, true);
        }

        /* shown columns, order and widths back to the defaults */
        resetColumns() {
            this.visibility = {};
            this._writeJson('columns', this.visibility);
            this.order = [];
            localStorage.removeItem(this.store + this.orderKey);
            this._applyOrder();
            this.userWidths = {};
            localStorage.removeItem(this.store + this.widthsKey);
            if (this.table) {
                this._createTable();
            }
        }

        _rebuildKeepSelection() {
            const keep = this.selected().map((r) => r.uuid);
            this._createTable();
            if (keep.length) {
                this.table.on('tableBuilt', () => {
                    const rows = keep.filter((uuid) => this.byUuid[uuid]);
                    if (rows.length) {
                        this.table.selectRow(rows);
                    }
                    this._paintSelection();
                });
            }
        }

        /*
         * Header drag (Tabulator movableColumns): the utility columns (selection, drag handle, collapse) and
         * pinned columns can neither be picked up nor be a drop target.
         */
        _bindColumnMove() {
            this.tableNode.addEventListener('mousedown', (e) => {
                const header = e.target.closest ? e.target.closest('.tabulator-header .tabulator-col') : null;
                if (header && !this._isMovable(this._columnSpec(header.getAttribute('tabulator-field')))) {
                    /* before Tabulator's own listener on the header cell (its click still works) */
                    e.stopPropagation();
                }
            }, true);
        }

        _pinColumns() {
            if (!this.table) {
                return;
            }
            this.table.getColumns().forEach((column) => {
                const internal = internalOf(column);
                if (internal && internal.modules && internal.modules.moveColumn && !this._isMovable(this._columnSpec(column.getField()))) {
                    internal.modules.moveColumn.mousemove = null;
                }
            });
        }

        /* a header was dropped elsewhere: keep the new order (pinned columns back in their place if needed) */
        _columnMoved() {
            if (!this.table) {
                return;
            }
            const ids = this.table.getColumns().map((c) => c.getField()).filter((f) => this._columnSpec(f));
            this._setOrder(ids.filter((id) => this._isMovable(this._columnSpec(id))), false);
            const table = this.table;
            const misplaced = this.opts.columns.map((c) => c.id).join('\n') !== ids.join('\n');
            /* after Tabulator has finished the drop */
            window.setTimeout(() => {
                if (this.table !== table) {
                    return;
                }
                if (misplaced) {
                    this._rebuildKeepSelection();
                } else {
                    this._refitColumns();
                }
            }, 0);
        }

        /* column widths ----------------------------------------------------------------- */

        _userWidth(col) {
            const width = this.userWidths[col.id];
            return typeof width === 'number' && isFinite(width) && width >= RESIZE_MIN ? Math.round(width) : 0;
        }

        _columnSpec(field) {
            return this.opts.columns.find((c) => c.id === field) || null;
        }

        /* double-click on a header edge fits the column to its content; handles get a tooltip on hover */
        _bindResize() {
            this.tableNode.addEventListener('dblclick', (e) => {
                const handle = e.target.closest ? e.target.closest('.tabulator-header .tabulator-col-resize-handle') : null;
                if (!handle || !this.table) {
                    return;
                }
                /* before Tabulator's own handler (its fit-to-data ignores our cell renderers) */
                e.stopPropagation();
                e.preventDefault();
                const header = handle.previousElementSibling;
                const col = header ? this._columnSpec(header.getAttribute('tabulator-field')) : null;
                if (col) {
                    this._setUserWidth(col, this._fitWidth(col, header));
                }
            }, true);
            this.tableNode.addEventListener('mouseover', (e) => {
                const handle = e.target.closest ? e.target.closest('.tabulator-header .tabulator-col-resize-handle') : null;
                if (handle && !handle.title) {
                    handle.title = t.resizeColumn;
                }
            });
        }

        /* a drag started: the column may go below its content width (names then end in an ellipsis) */
        _resizeStart(column) {
            const col = this._columnSpec(column.getField());
            const internal = internalOf(column);
            if (!col || !internal) {
                return;
            }
            const min = internal.minWidth;
            internal.setMinWidth(RESIZE_MIN);
            const done = () => {
                document.removeEventListener('mouseup', done);
                document.removeEventListener('touchend', done);
                /* a click without a drag: the column keeps its automatic width */
                if (!this._userWidth(col) && this.table && internalOf(this.table.getColumn(col.id)) === internal) {
                    internal.setMinWidth(min);
                }
            };
            document.addEventListener('mouseup', done);
            document.addEventListener('touchend', done);
        }

        _resizeEnd(column) {
            const col = this._columnSpec(column.getField());
            if (col) {
                this._setUserWidth(col, column.getWidth());
            }
        }

        /* store the width (page + list + column) and keep it fixed through every later layout */
        _setUserWidth(col, width) {
            width = Math.max(RESIZE_MIN, Math.round(width));
            this.userWidths[col.id] = width;
            this._writeJson(this.widthsKey, this.userWidths);
            const internal = this.table ? internalOf(this.table.getColumn(col.id)) : null;
            if (!internal) {
                return;
            }
            /* fitColumns treats a column with a definition width as fixed, the others share the rest */
            internal.definition.width = width;
            internal.setMinWidth(RESIZE_MIN);
            internal.setWidth(width);
            this.table.redraw(true);
            this._refitColumns();
        }

        /* width of the widest rendered cell (and the title), as _contentWidths but without its cap */
        _fitWidth(col, header) {
            const fontSize = parseFloat(window.getComputedStyle(this.root).fontSize) || 13;
            const extra = Math.ceil(1.2 * fontSize + 4);
            let widest = 0;
            const box = el('div', {class: 'ospl-measure', 'aria-hidden': 'true'});
            this.root.appendChild(box);
            try {
                const nodes = this._displayRows().slice(0, 500).map((row) => {
                    try {
                        return this._renderCell(col, row);
                    } catch (e) {
                        return null;
                    }
                }).filter((n) => n);
                append(box, el('div', {class: ['ospl-measure-col', 'ospl-cell-' + col.id]}, nodes));
                nodes.forEach((n) => { widest = Math.max(widest, n.getBoundingClientRect().width); });
            } finally {
                box.remove();
            }
            /* the header title (and filter funnel) in full: scrollWidth ignores the ellipsis */
            const title = header ? header.querySelector('.tabulator-col-title') : null;
            const titleWidth = title ? title.scrollWidth : 0;
            return Math.min(Math.max(widest, titleWidth) + extra, 60 * fontSize);
        }

        resetWidths() {
            this.userWidths = {};
            localStorage.removeItem(this.store + this.widthsKey);
            if (this.table) {
                this._createTable();
            }
        }

        _tabulatorColumns() {
            const cols = [];
            const o = this.opts;
            if (o.responsive) {
                cols.push({
                    field: '_collapse',
                    title: '',
                    formatter: 'responsiveCollapse',
                    headerSort: false,
                    resizable: false,
                    width: 30,
                    minWidth: 30,
                    responsive: 0,
                    hozAlign: 'center',
                    cssClass: 'ospl-collapse-cell'
                });
            }
            if (this._canDrag()) {
                cols.push({
                    field: '_handle',
                    /* dragged by the list itself (see _dragStart), not by Tabulator's movableRows */
                    formatter: (cell) => (cell.getData()._pinned ? '' : el('span', {class: 'ospl-handle', title: t.dragToReorder}, icon('fa-ellipsis-v'))),
                    headerSort: false,
                    resizable: false,
                    width: 28,
                    minWidth: 28,
                    responsive: 0,
                    hozAlign: 'center',
                    cssClass: 'ospl-handle-cell'
                });
            }
            if (o.checkboxes) {
                const stop = (e) => e.stopPropagation();
                cols.push({
                    field: '_check',
                    title: '',
                    headerSort: false,
                    resizable: false,
                    width: 32,
                    minWidth: 32,
                    responsive: 0,
                    hozAlign: 'center',
                    headerHozAlign: 'center',
                    cssClass: 'ospl-check-cell',
                    titleFormatter: () => {
                        this.checkAll = el('input', {type: 'checkbox', class: 'ospl-check-all', title: t.selectAll, 'aria-label': t.selectAll,
                            on: {mousedown: stop, click: (e) => {
                                e.stopPropagation();
                                const rows = this.table ? this.table.getRows('active').filter((r) => !r.getData()._pinned) : [];
                                if (e.target.checked) {
                                    this.table.selectRow(rows);
                                } else {
                                    this.table.deselectRow(rows);
                                }
                            }}});
                        return this.checkAll;
                    },
                    formatter: (cell) => (cell.getData()._pinned ? '' : el('input', {
                        type: 'checkbox', class: 'ospl-check', tabindex: -1, title: t.selectRow, 'aria-label': t.selectRow,
                        checked: cell.getRow().isSelected(),
                        /* the row click handler would replace the selection: the box adds / removes this row only */
                        on: {mousedown: stop, click: (e) => {
                            e.stopPropagation();
                            cell.getRow().toggleSelect();
                        }}
                    }))
                });
            }
            this.colFilterBtns = {};
            /* header titles never break inside a word: room for the title (and the filter funnel) at the list's font size */
            const minima = this._columnMinima();
            o.columns.forEach((col) => {
                const minWidth = minima[col.id];
                const userWidth = this._userWidth(col);
                const def = {
                    field: col.id,
                    title: col.title,
                    visible: this.isColumnVisible(col) && !this._viewHidden(col),
                    headerSort: false,
                    headerWordWrap: true,
                    /* dragged at the header edge only; a width set by the user is fixed (fitColumns keeps it) */
                    resizable: col.resizable === false ? false : 'header',
                    minWidth: minWidth,
                    width: userWidth || col.width,
                    widthGrow: col.grow || 1,
                    hozAlign: col.align || 'left',
                    headerHozAlign: col.headerAlign || col.align || 'left',
                    vertAlign: 'top',
                    cssClass: 'ospl-cell-' + col.id,
                    formatter: (cell) => this._renderCell(col, cell.getData())
                };
                if (o.responsive) {
                    def.responsive = col.priority === undefined ? 1 : col.priority;
                }
                if (o.filterBuilder && col.filterable !== false) {
                    def.titleFormatter = () => {
                        const btn = el('button', {
                            type: 'button',
                            class: 'ospl-col-filter',
                            title: t.filter + ': ' + col.title,
                            'aria-label': t.filter + ': ' + col.title,
                            'aria-haspopup': 'true',
                            'aria-expanded': 'false',
                            on: {
                                click: (e) => {
                                    e.stopPropagation();
                                    this._filterEditor(col, btn);
                                },
                                mousedown: (e) => e.stopPropagation()
                            }
                        }, icon('fa-filter'));
                        this.colFilterBtns[col.id] = btn;
                        return el('span', {class: 'ospl-col-title'}, [el('span', {class: 'ospl-col-title-text', text: col.title}), btn]);
                    };
                }
                if (o.headerMenu) {
                    def.headerContextMenu = (e, column) => this._headerMenu(col, column);
                }
                cols.push(def);
            });
            return cols;
        }

        /*
         * Column widths from content: the widest rendered cell of each column (one object per line) plus cell
         * padding and the object icon, capped at `fitMax` em (default 20) so long names still give up space
         * (with an ellipsis) instead of pushing other columns out. fitColumns hands out what is left by `grow`;
         * when the minima do not fit, responsive columns collapse by priority.
         * Column options: fitMax (em, default 20, `shrink` columns 40), fit: false (no content sizing),
         * shrink: true (gives up space first when the list is narrow, down to fitMin em, default 10).
         */
        /* floor of a column: its configured minWidth and the longest word of its title (+ filter funnel) */
        _columnFloor(col, fontSize) {
            const titleExtra = this.opts.filterBuilder ? 2.6 : 1.8;
            const longest = String(col.title || '').split(/\s+/).reduce((m, w) => Math.max(m, w.length), 0);
            return Math.max(col.minWidth || 60, Math.round((longest * 0.58 + titleExtra) * fontSize));
        }

        /*
         * Minimum width per column: its content width (never below its floor). When the columns do not fit the
         * list, the `shrink` columns (policy name, source, destination) give up space first, down to `fitMin` em
         * (default 10) where their names end in an ellipsis; what still does not fit collapses by priority.
         */
        _columnMinima(available) {
            const fontSize = parseFloat(window.getComputedStyle(this.root).fontSize) || 13;
            if (this.contentCache === undefined || this.contentCacheFont !== fontSize) {
                this.contentCache = this._contentWidths(fontSize);
                this.contentCacheFont = fontSize;
            }
            const content = this.contentCache;
            const minima = {};
            const shown = [];
            this.opts.columns.forEach((col, index) => {
                const floor = this._columnFloor(col, fontSize);
                const userWidth = this._userWidth(col);
                /* a width the user dragged wins over the content: the column keeps it and only its floor stays */
                const min = userWidth || Math.max(floor, content[col.id] || 0);
                minima[col.id] = userWidth ? RESIZE_MIN : min;
                if (this.isColumnVisible(col) && !this._viewHidden(col)) {
                    const low = col.shrink && !userWidth ? Math.min(min, Math.max(floor, Math.round((col.fitMin || 10) * fontSize))) : min;
                    shown.push({col: col, index: index, min: min, low: low,
                        priority: col.priority === undefined ? 1 : col.priority});
                }
            });
            if (available === undefined) {
                available = this._availableWidth();
            }
            if (!(available > 0)) {
                return minima;
            }
            /*
             * Same order as the responsive collapse (highest priority number first, the rightmost of equals first):
             * with the shrinkable columns at their low, drop columns until the rest fits. What is left over goes
             * back to the shrinkable columns, so a long name never pushes another column out.
             */
            const kept = shown.slice();
            const sum = (list, key) => list.reduce((total, c) => total + c[key], 0);
            while (this.opts.responsive && sum(kept, 'low') > available) {
                let drop = null;
                kept.forEach((c) => {
                    if (c.priority > 0 && (!drop || c.priority >= drop.priority)) {
                        drop = c;
                    }
                });
                if (!drop) {
                    break;
                }
                kept.splice(kept.indexOf(drop), 1);
            }
            const shrinkable = kept.filter((c) => c.min > c.low);
            const spare = sum(shrinkable, 'min') - sum(shrinkable, 'low');
            const over = sum(kept, 'min') - available;
            if (over > 0 && spare > 0) {
                const ratio = Math.min(1, over / spare);
                shrinkable.forEach((c) => {
                    minima[c.col.id] = Math.floor(c.low + (c.min - c.low) * (1 - ratio));
                });
            }
            return minima;
        }

        /* width the data columns share: the table body minus the collapse toggle and drag handle columns */
        _availableWidth() {
            const holder = this.tableNode ? this.tableNode.querySelector('.tabulator-tableholder') : null;
            let width = (holder && holder.clientWidth) || (this.tableNode && this.tableNode.clientWidth) || this.root.clientWidth;
            if (this.opts.responsive) {
                width -= 30;
            }
            if (this.view && this.view.movable && this.actions.move) {
                width -= 28;
            }
            /* sub-pixel rounding of the column widths */
            return width - 4;
        }

        /* the list was resized: shrinkable columns give back / take space, then Tabulator lays out again */
        _refitColumns() {
            if (!this.table || !this.built) {
                return;
            }
            const minima = this._columnMinima();
            let changed = false;
            this.table.getColumns().forEach((column) => {
                const internal = internalOf(column);
                const min = minima[column.getField()];
                if (min !== undefined && internal && typeof internal.setMinWidth === 'function' && internal.minWidth !== min) {
                    internal.setMinWidth(min);
                    changed = true;
                }
            });
            if (changed) {
                this.table.redraw(true);
            }
            /* room left by columns the responsive layout collapsed goes back to the shrunk columns */
            const table = this.table;
            window.requestAnimationFrame(() => {
                if (this.table !== table || !this.contentCache) {
                    return;
                }
                let left = this._availableWidth();
                const grow = [];
                this.opts.columns.forEach((col) => {
                    const column = table.getColumn(col.id);
                    const internal = internalOf(column);
                    if (!internal || !column.isVisible()) {
                        return;
                    }
                    const userWidth = this._userWidth(col);
                    if (userWidth) {
                        left -= userWidth;
                        return;
                    }
                    left -= internal.minWidth || 0;
                    const need = (this.contentCache[col.id] || 0) - (internal.minWidth || 0);
                    if (col.shrink && need > 0) {
                        grow.push({internal: internal, need: need});
                    }
                });
                const need = grow.reduce((total, g) => total + g.need, 0);
                if (left > 0 && need > 0) {
                    const ratio = Math.min(1, left / need);
                    grow.forEach((g) => g.internal.setMinWidth(g.internal.minWidth + Math.floor(g.need * ratio)));
                    table.redraw(true);
                }
            });
        }

        _contentWidths(fontSize) {
            const result = {};
            const rows = this._displayRows().slice(0, 200);
            if (!rows.length || !this.root.isConnected) {
                return result;
            }
            /* render the cells off screen with the list's own styles (fonts, icons, policy box) and measure them */
            const box = el('div', {class: 'ospl-measure', 'aria-hidden': 'true'});
            this.root.appendChild(box);
            /* cell padding (2 x --ospl-pad-x) and a little air for sub-pixel rounding */
            const extra = Math.ceil(1.2 * fontSize + 4);
            try {
                this.opts.columns.forEach((col) => {
                    if (col.fit === false || col.width) {
                        return;
                    }
                    const nodes = rows.map((row) => {
                        try {
                            return this._renderCell(col, row);
                        } catch (e) {
                            return null;
                        }
                    }).filter((n) => n);
                    clear(box);
                    /* the cell class carries column styles (e.g. the bold policy name) */
                    append(box, el('div', {class: ['ospl-measure-col', 'ospl-cell-' + col.id]}, nodes));
                    let widest = 0;
                    nodes.forEach((n) => { widest = Math.max(widest, n.getBoundingClientRect().width); });
                    const bump = (this.widthBump && this.widthBump[col.id]) || 0;
                    if (widest > 0) {
                        result[col.id] = Math.ceil(Math.min(widest + extra + bump, (col.fitMax || (col.shrink ? 40 : 20)) * fontSize));
                    }
                });
            } finally {
                box.remove();
            }
            return result;
        }

        _headerMenu(col, column) {
            const items = [];
            const header = column && column.getElement ? column.getElement() : null;
            if (this.opts.filterBuilder && col.filterable !== false) {
                items.push({label: this._menuLabel('fa-filter', t.filterColumn), action: () => this._filterEditor(col, header || this.searchInput)});
                if (this.filters.some((f) => f.col === col.id)) {
                    items.push({label: this._menuLabel('fa-times', t.removeFilter), action: () => this.removeFilter(col.id)});
                }
            }
            if (!col.fixed) {
                items.push({label: this._menuLabel('fa-eye-slash', t.hideColumn), action: () => this._setColumnVisible(col, false)});
            }
            if (items.length) {
                items.push({separator: true});
            }
            items.push({label: this._menuLabel('fa-columns', t.columns), action: () => this._columnMenu(header || this.columnsBtn)});
            items.push({label: this._menuLabel('fa-undo', t.resetColumns), action: () => this.resetColumns()});
            return items;
        }

        _renderCell(col, row) {
            const node = el('div', {class: ['ospl-cell', col.align ? 'ospl-cell--' + col.align : '']});
            if (col.id === this.opts.primaryColumn && !row._pinned && this.opts.isDisabled(row)) {
                node.appendChild(el('span', {class: 'ospl-disabled-mark', title: t.disabledItem}, icon('fa-ban')));
            }
            let content;
            if (typeof col.render === 'function') {
                content = col.render(row, this);
            } else {
                content = col.text ? col.text(row) : (row[col.id] === undefined || row[col.id] === null ? '' : String(row[col.id]));
            }
            append(node, content);
            return node;
        }

        cellText(col, row) {
            if (typeof col.text === 'function') {
                return String(col.text(row) ?? '');
            }
            const value = row[col.id];
            return value === undefined || value === null || typeof value === 'object' ? '' : plainText(value);
        }

        /* table ------------------------------------------------------------------------- */

        _tableHeight() {
            const top = this.tableNode.getBoundingClientRect().top + window.scrollY;
            /* room for the page footer below the table */
            const offset = Math.max(200, Math.min(460, Math.round(top) + 90));
            return 'max(320px, calc(100vh - ' + offset + 'px))';
        }

        _displayRows() {
            const pinned = typeof this.opts.pinned === 'function' ? this.opts.pinned(this.rows) : null;
            const list = (Array.isArray(pinned) ? pinned : [pinned]).filter((row) => row && typeof row === 'object');
            const stripes = {};
            this.pinnedRows = list.map((row, i) => {
                const group = row._pinGroup ? String(row._pinGroup) : '';
                stripes[group] = (stripes[group] || 0) + 1;
                return Object.assign({_pinned: true}, row, {
                    uuid: row.uuid !== undefined && row.uuid !== '' ? row.uuid : '\u0000pinned' + i,
                    _stripe: stripes[group] % 2 === 0
                });
            });
            this.pinnedRow = this.pinnedRows[0] || null;
            return this.rows.concat(this.pinnedRows);
        }

        _groupKey(row) {
            if (row._pinned) {
                return '\u0000pinned' + (row._pinGroup ? ':' + row._pinGroup : '');
            }
            return String(this.view.groupBy(row));
        }

        _pinnedLabel(value, data) {
            const label = this.opts.pinnedGroupLabel;
            if (typeof label === 'function') {
                return label(value.indexOf(':') !== -1 ? value.slice(value.indexOf(':') + 1) : '', data);
            }
            return label;
        }

        _createTable() {
            /* rows, fonts or column set may have changed: measure the content again */
            this._remeasure();
            if (this.table) {
                this.table.destroy();
                this.table = null;
            }
            clear(this.tableNode);
            const holder = el('div');
            this.tableNode.appendChild(holder);
            const view = this.view;
            const grouped = typeof view.groupBy === 'function';
            const options = {
                data: this._displayRows(),
                index: 'uuid',
                layout: 'fitColumns',
                /* the table grows with its rows and the page scrolls (no inner vertical scrollbar);
                   opts.maxHeight: true keeps the old fit-to-window behaviour for very long lists */
                maxHeight: this.opts.maxHeight === true ? this._tableHeight() : undefined,
                /* the inline action bar and collapsed columns change row heights, without virtual DOM that is free */
                renderVertical: this.opts.inlineActions ? 'basic' : 'virtual',
                placeholder: this.placeholderNode,
                selectableRows: true,
                selectableRowsRangeMode: 'click',
                selectableRowsRollingSelection: false,
                selectableRowsCheck: (row) => !row.getData()._pinned,
                movableRows: false,
                /* headers can be dragged to reorder the columns (see _bindColumnMove / _columnMoved) */
                movableColumns: true,
                columnDefaults: {headerSort: false, tooltip: false},
                columns: this._tabulatorColumns(),
                rowFormatter: (row) => {
                    /* a redrawn row may still carry an old action bar: keep only the current one */
                    row.getElement().querySelectorAll('.ospl-rowbar').forEach((node) => {
                        if (node !== this.barNode) {
                            node.remove();
                        }
                    });
                    const data = row.getData();
                    const node = row.getElement();
                    /* full width details below the cells (opts.rowDetail(row) => Node|null, e.g. expanded child rows),
                       built again on every redraw, kept above the inline action bar */
                    if (typeof this.opts.rowDetail === 'function') {
                        node.querySelectorAll('.ospl-rowdetail').forEach((old) => old.remove());
                        const detail = data._pinned ? null : this.opts.rowDetail(data);
                        if (detail) {
                            detail.classList.add('ospl-rowdetail');
                            ['click', 'mousedown', 'dblclick'].forEach((type) => detail.addEventListener(type, (e) => e.stopPropagation()));
                            const bar = node.querySelector('.ospl-rowbar');
                            node.insertBefore(detail, bar);
                        }
                    }
                    node.classList.toggle('ospl-row--disabled', !data._pinned && this.opts.isDisabled(data));
                    node.classList.toggle('ospl-row--pinned', !!data._pinned);
                    node.classList.toggle('ospl-row--pingroup', !!data._pinned && !!data._pinGroup);
                    node.classList.toggle('ospl-row--stripe', !!data._pinned && !!data._stripe);
                    node.classList.toggle('ospl-row--matched', !!this.matched && data.uuid === this.matched);
                    /* page specific state classes (opts.rowClass(row) => 'class names'), replaced on every redraw */
                    if (typeof this.opts.rowClass === 'function') {
                        (node.dataset.osplRowClass || '').split(' ').filter(Boolean).forEach((c) => node.classList.remove(c));
                        const extra = data._pinned ? '' : String(this.opts.rowClass(data) || '');
                        extra.split(' ').filter(Boolean).forEach((c) => node.classList.add(c));
                        node.dataset.osplRowClass = extra;
                    }
                },
                rowContextMenu: (e, row) => this._contextMenu(e, row)
            };
            if (this.opts.responsive) {
                options.responsiveLayout = 'collapse';
                options.responsiveLayoutCollapseStartOpen = false;
                options.responsiveLayoutCollapseFormatter = (data) => this._collapsedList(data);
            }
            if (grouped) {
                options.groupBy = (data) => this._groupKey(data);
                options.groupStartOpen = (value) => !this.collapsed[view.id + ':' + value];
                options.groupToggleElement = 'header';
                options.groupHeader = (value, count, data, group) => {
                    const isPinned = String(value).indexOf('\u0000pinned') === 0;
                    const pinnedLabel = isPinned ? this._pinnedLabel(String(value), data) : null;
                    if (isPinned && !pinnedLabel) {
                        const element = group && group.getElement ? group.getElement() : null;
                        if (element) {
                            element.classList.add('ospl-group--hidden');
                        }
                        return el('span', {class: 'ospl-group-hidden-marker'});
                    }
                    let label = isPinned ? pinnedLabel : value;
                    if (!isPinned && typeof view.groupLabel === 'function') {
                        label = view.groupLabel(value, data);
                    }
                    return el('span', {class: 'ospl-group-head'}, [
                        el('span', {class: 'ospl-group-label'}, typeof label === 'string' ? document.createTextNode(label) : label),
                        el('span', {
                            class: ['ospl-group-count', this.opts.groupCountBadge ? 'ospl-group-count--badge' : ''],
                            text: this.opts.groupCountBadge ? String(count) : OSP.fmt(t.groupCount, count)
                        })
                    ]);
                };
            }
            this.built = false;
            this.widthKey = JSON.stringify(this.contentCache || {});
            this.table = new Tabulator(holder, options);
            this.table.on('columnResizing', (column) => this._resizeStart(column));
            this.table.on('columnResized', (column) => this._resizeEnd(column));
            this.table.on('columnMoved', () => this._columnMoved());
            this.table.on('tableBuilt', () => {
                this.built = true;
                this._pinColumns();
                this._applyFilter();
                if (this.matched && this.highlightUntil && Date.now() < this.highlightUntil) {
                    window.setTimeout(() => this.highlight(this.matched), 60);
                }
                /* row heights are measured once: again after responsive column changes and web fonts */
                window.requestAnimationFrame(() => this.redraw());
                if (window.ResizeObserver && !this.widthObserver) {
                    let lastWidth = this.tableNode.clientWidth;
                    let queued = false;
                    this.widthObserver = new ResizeObserver(() => {
                        const width = this.tableNode.clientWidth;
                        if (queued || Math.abs(width - lastWidth) < 2) {
                            return;
                        }
                        queued = true;
                        window.requestAnimationFrame(() => {
                            queued = false;
                            lastWidth = this.tableNode.clientWidth;
                            this._refitColumns();
                        });
                    });
                    this.widthObserver.observe(this.tableNode);
                }
                const table = this.table;
                window.setTimeout(() => {
                    if (this.table === table) {
                        /* columns collapsed by the responsive layout leave room for the shrunk ones */
                        this._refitColumns();
                        window.requestAnimationFrame(() => this._checkOverflow());
                    }
                }, 300);
                if (document.fonts && document.fonts.ready) {
                    document.fonts.ready.then(() => {
                        /* the web font changes the measured content widths: size the columns again */
                        if (this.table && this._widthKey() !== this.widthKey) {
                            this._createTable();
                        } else {
                            this.redraw();
                            window.requestAnimationFrame(() => this._checkOverflow());
                        }
                    });
                }
                /* rows growing outside Tabulator (inline bar, wrapped text) keep the holder in step */
                const tableEl = holder.querySelector('.tabulator-table');
                if (this.opts.inlineActions && tableEl && window.ResizeObserver) {
                    if (this.sizeObserver) {
                        this.sizeObserver.disconnect();
                    }
                    let pending = false;
                    this.sizeObserver = new ResizeObserver(() => {
                        if (!pending) {
                            pending = true;
                            window.requestAnimationFrame(() => {
                                pending = false;
                                this._resizeHolder();
                            });
                        }
                    });
                    this.sizeObserver.observe(tableEl);
                }
            });
            /* replaceData wipes the rows and clears the selection on the way: painting (and resizing for) the
               inline bar then redraws a table without rows; reload() repaints the selection afterwards */
            this.table.on('rowSelectionChanged', () => {
                if (!this.replacing) {
                    this._paintSelection();
                }
            });
            this.table.on('dataFiltered', () => window.setTimeout(() => {
                this._paintStatus();
                this._paintChecks();
            }, 0));
            if (this.opts.inlineActions) {
                /* rows may have been re-rendered (filter, group toggle, data reload) */
                this.table.on('renderComplete', () => {
                    if (!this.barNode || !this.barNode.isConnected || !this.barNode.closest('.tabulator-row')) {
                        this._paintBar();
                    }
                });
            }
            this.table.on('rowDblClick', (e, row) => {
                const data = row.getData();
                if (!data._pinned && this.actions.edit) {
                    this.actions.edit(data);
                } else if (data._pinned && typeof this.opts.pinnedEdit === 'function') {
                    this.opts.pinnedEdit(data);
                }
            });
            if (grouped) {
                this.table.on('groupVisibilityChanged', (group, visible) => {
                    const key = view.id + ':' + group.getKey();
                    if (visible) {
                        delete this.collapsed[key];
                    } else {
                        this.collapsed[key] = true;
                    }
                    this._writeJson('collapsed', this.collapsed);
                });
            }
        }

        /*
         * Safety net for the measurement: an object name that still ends in an ellipsis although its column
         * is below its cap widens that column once more (styles the off-screen copy did not see).
         */
        _checkOverflow() {
            if (!this.table || !this.built || (this.overflowPasses || 0) >= 2) {
                return;
            }
            const bump = {};
            this.root.querySelectorAll('.tabulator-row:not(.tabulator-group) > .tabulator-cell').forEach((cell) => {
                const field = cell.getAttribute('tabulator-field');
                cell.querySelectorAll('.ospl-chip-label, .ospl-policy-name-text').forEach((label) => {
                    const over = label.scrollWidth - label.clientWidth;
                    if (over > 0 && field) {
                        bump[field] = Math.max(bump[field] || 0, over + 2);
                    }
                });
            });
            const fontSize = parseFloat(window.getComputedStyle(this.root).fontSize) || 13;
            let changed = false;
            this.opts.columns.forEach((col) => {
                const column = bump[col.id] ? this.table.getColumn(col.id) : null;
                const cap = (col.fitMax || (col.shrink ? 40 : 20)) * fontSize;
                const internal = column && typeof column._getSelf === 'function' ? column._getSelf() : null;
                /* a shrunk column ends in an ellipsis on purpose */
                const shrunk = internal && this.contentCache && internal.minWidth < (this.contentCache[col.id] || 0);
                /* the user's width wins: an ellipsis there is their choice */
                if (column && !shrunk && !this._userWidth(col) && column.getWidth() < cap) {
                    this.widthBump = this.widthBump || {};
                    this.widthBump[col.id] = (this.widthBump[col.id] || 0) + bump[col.id];
                    changed = true;
                }
            });
            if (changed) {
                this.overflowPasses = (this.overflowPasses || 0) + 1;
                this._createTable();
            }
        }

        _widthKey() {
            const fontSize = parseFloat(window.getComputedStyle(this.root).fontSize) || 13;
            return JSON.stringify(this._contentWidths(fontSize));
        }

        _remeasure() {
            this.contentCache = undefined;
        }

        redraw() {
            if (this.table) {
                this.table.redraw(true);
            }
        }

        /* data -------------------------------------------------------------------------- */

        reload() {
            const keep = this.table ? this.selected().map((r) => r.uuid) : [];
            /* the table grows with its rows: while it is rebuilt the page must not shrink, else the
               browser scrolls back to the top (periodic refreshes would keep throwing the user up) */
            const scrollY = window.scrollY;
            const node = this.tableNode;
            if (this.table && node) {
                node.style.minHeight = node.offsetHeight + 'px';
            }
            const settle = () => {
                window.requestAnimationFrame(() => {
                    if (node) {
                        node.style.minHeight = '';
                    }
                    if (Math.abs(window.scrollY - scrollY) > 1) {
                        window.scrollTo(window.scrollX, scrollY);
                    }
                });
            };
            return Promise.resolve(this.opts.load(this)).then((rows) => {
                this.rows = Array.isArray(rows) ? rows : [];
                this.overflowPasses = 0;
                this.byUuid = {};
                this.rows.forEach((row) => { this.byUuid[row.uuid] = row; });
                this.loaded = true;
                this.emptyNode.hidden = this.rows.length > 0;
                this._paintPlaceholder(this.rows.length || (this.pinnedRows || []).length ? 'nomatch' : 'empty');
                window.setTimeout(() => this._consumeHighlight(), 0);
                if (!this.table) {
                    this._createTable();
                } else if (this._widthKey() !== this.widthKey) {
                    /* a longer (or shorter) name changes the column minima: rebuild, keep the selection */
                    this._createTable();
                    this.table.on('tableBuilt', settle);
                    if (keep.length) {
                        this.table.on('tableBuilt', () => {
                            const rows = keep.filter((uuid) => this.byUuid[uuid]);
                            if (rows.length) {
                                this.table.selectRow(rows);
                            }
                            this._paintSelection();
                        });
                    }
                } else {
                    this.replacing = true;
                    this.table.replaceData(this._displayRows()).then(() => {
                        this.replacing = false;
                        this._applyFilter();
                        settle();
                        const rows = keep.filter((uuid) => this.byUuid[uuid]);
                        if (rows.length) {
                            this.table.selectRow(rows);
                        }
                        this._paintSelection();
                    }).catch(() => {
                        this.replacing = false;
                    });
                }
                return this.rows;
            });
        }

        /** policies only, the pinned row is never part of a selection */
        selected() {
            if (!this.table || !this.built) {
                return [];
            }
            return this.table.getSelectedData().filter((row) => !row._pinned)
                .sort((x, y) => this.rows.indexOf(this.byUuid[x.uuid]) - this.rows.indexOf(this.byUuid[y.uuid]));
        }

        setView(id) {
            const view = this.opts.views.find((v) => v.id === id);
            if (!view || view === this.view) {
                return;
            }
            this.view = view;
            localStorage.setItem(this.store + 'view', id);
            this._paintViewButtons();
            if (this.loaded) {
                this._createTable();
            }
        }

        /* search ------------------------------------------------------------------------ */

        setQuery(text, fromInput) {
            this.query = String(text || '');
            if (this.query === '' && !fromInput && this.filters.length) {
                /* "Clear filter" also drops the column filters */
                this.filters = [];
            }
            if (!fromInput) {
                this.searchInput.value = this.query;
            }
            window.clearTimeout(this._filterTimer);
            this._filterTimer = window.setTimeout(() => this._applyFilter(), fromInput ? 120 : 0);
        }

        /*
         * Search words (lower case): "a b" both anywhere, "\"a b\"" as a phrase, key:value / key:"a b" in one
         * column, the key being the column id, its title without spaces or one of its searchKeys. An unknown key
         * (an IPv6 address, a time) is an ordinary word.
         */
        _searchTerms(query) {
            const result = [];
            const re = /(?:([^\s:"]+):)?(?:"([^"]*)"?|(\S+))/g;
            let m;
            while ((m = re.exec(String(query || ''))) !== null) {
                if (m[0] === '') {
                    re.lastIndex++;
                    continue;
                }
                const col = m[1] ? this._searchColumn(m[1].toLowerCase()) : null;
                const value = col ? (m[2] !== undefined ? m[2] : (m[3] || '')) : (m[1] ? m[0].replace(/"/g, '') : (m[2] !== undefined ? m[2] : m[3]));
                const lower = String(value || '').toLowerCase().trim();
                if (lower !== '') {
                    result.push({col: col, value: lower});
                }
            }
            return result;
        }

        _searchColumn(key) {
            return this.opts.columns.find((c) => String(c.id).toLowerCase() === key ||
                (c.searchKeys || []).some((k) => String(k).toLowerCase() === key) ||
                String(c.title || '').toLowerCase().replace(/\s+/g, '') === key) || null;
        }

        _applyFilter() {
            this._paintFilters();
            if (!this.table) {
                return;
            }
            const parsed = this._searchTerms(this.query);
            const terms = parsed.filter((term) => !term.col).map((term) => term.value);
            const colTerms = parsed.filter((term) => term.col);
            const filters = this.filters.filter((f) => f.values.length);
            if (!parsed.length && !filters.length) {
                this.table.clearFilter(true);
                this.noMatchNode.hidden = true;
                this._paintStatus();
                return;
            }
            const cols = this.opts.columns.filter((c) => this.isColumnVisible(c));
            const cache = new Map();
            const haystack = (row) => {
                if (!cache.has(row.uuid)) {
                    cache.set(row.uuid, cols.map((c) => this.cellText(c, row)).join('\n').toLowerCase());
                }
                return cache.get(row.uuid);
            };
            /* "column:value": that column only (shown or not), its filter values and its text */
            const colMatch = (term, row) => this.colValues(term.col, row).concat([this.cellText(term.col, row)])
                .some((v) => String(v).toLowerCase().indexOf(term.value) !== -1);
            const pass = (row) => terms.every((term) => haystack(row).indexOf(term) !== -1) &&
                colTerms.every((term) => colMatch(term, row)) &&
                filters.every((f) => this._filterMatch(f, row));
            const filterPinned = !!this.opts.filterPinned;
            this.table.setFilter((row) => (row._pinned && !filterPinned) || pass(row));
            this.noMatchNode.hidden = this.rows.some(pass) || (filterPinned && (this.pinnedRows || []).some(pass)) ||
                (this.rows.length === 0 && !(filterPinned && (this.pinnedRows || []).length));
            this._paintStatus();
        }

        /** text (and button) of the table's placeholder row: 'empty' = the list has no entries, 'nomatch' = filtered out */
        _paintPlaceholder(kind) {
            const a = this.actions || {};
            const empty = kind === 'empty';
            this.placeholderText.textContent = empty ? ((this.opts.empty && this.opts.empty.text) || t.noItems) : t.noMatches;
            this.placeholderAction.replaceChildren();
            if (empty && a.create && !this.readOnly) {
                this.placeholderAction.appendChild(this._btn('btn-primary btn-sm', 'fa-plus',
                    (this.opts.empty && this.opts.empty.createLabel) || t.createNew, () => a.create()));
            } else if (!empty) {
                this.placeholderAction.appendChild(el('button', {type: 'button', class: 'btn btn-link btn-xs', text: t.clearFilter,
                    on: {click: () => this.setQuery('')}}));
            }
        }

        _collapsedList(data) {
            const list = el('dl', {class: 'ospl-collapsed'});
            (data || []).forEach((item) => {
                const value = el('dd');
                if (item.value instanceof Node) {
                    value.appendChild(item.value);
                } else {
                    value.textContent = item.value === undefined || item.value === null ? '' : String(item.value);
                }
                append(list, [el('dt', {text: item.title}), value]);
            });
            return list;
        }

        /* actions ----------------------------------------------------------------------- */

        /** rows that may be deleted: opts.canRemove(row) (predefined objects say no), all of them */
        _removable(rows) {
            return rows.length > 0 && (typeof this.opts.canRemove !== 'function' || rows.every((row) => this.opts.canRemove(row)));
        }

        /** reason the rows can not be deleted (references), null when they can */
        _blocked(rows) {
            return rows.length > 0 && typeof this.opts.removeBlocked === 'function' ? (this.opts.removeBlocked(rows) || null) : null;
        }

        /** greyed out but clickable Delete button with the reason as tooltip */
        _markBlocked(button, rows) {
            const reason = this._blocked(rows);
            button.classList.toggle('ospl-btn-blocked', !!reason);
            button.title = reason || t.delete;
            return button;
        }

        confirmDelete(rows) {
            if (!rows.length || !this.actions.remove || !this._removable(rows)) {
                return;
            }
            if (this._blocked(rows) && typeof this.opts.onRemoveBlocked === 'function') {
                this.opts.onRemoveBlocked(rows);
                return;
            }
            const list = el('ul', {class: 'ospl-confirm-list'}, rows.slice(0, 15).map((row) => el('li', {text: this.opts.label(row)})));
            if (rows.length > 15) {
                list.appendChild(el('li', {text: '…'}));
            }
            const message = el('div', {}, [el('p', {text: OSP.fmt(t.deleteMessage, rows.length)}), list]);
            BootstrapDialog.confirm({
                title: t.deleteTitle,
                message: $(message),
                type: BootstrapDialog.TYPE_DANGER,
                btnCancelLabel: OSP.i18n.cancel || 'Cancel',
                btnOKLabel: t.delete,
                btnOKClass: 'btn-danger',
                callback: (result) => {
                    if (result) {
                        Promise.resolve(this.actions.remove(rows)).then(() => this.changed());
                    }
                }
            });
        }

        toggle(rows, enable) {
            if (rows.length && this.actions.toggle) {
                Promise.resolve(this.actions.toggle(rows, enable)).then(() => this.changed());
            }
        }

        /** move `rows` before `before` (row) or to the end (null) */
        moveRows(rows, before) {
            const uuids = rows.filter((r) => !r._pinned).map((r) => r.uuid);
            if (!uuids.length) {
                return Promise.resolve();
            }
            let call;
            if (before && !before._pinned) {
                if (uuids.indexOf(before.uuid) !== -1) {
                    return this.reload();
                }
                call = this.actions.move(uuids, before.uuid);
            } else if (this.actions.moveEnd) {
                call = this.actions.moveEnd(uuids);
            } else {
                return this.reload();
            }
            return Promise.resolve(call).then(() => this.changed());
        }

        /* drag and drop reordering ---------------------------------------------------------
         * Grab the handle of a row (or of one of the selected rows: the selection moves) and drop it above or
         * below another row. In grouped views (e.g. interface pairs) rows only move within their own group,
         * dropping into another group is refused. The result goes through actions.move / actions.moveEnd.
         */

        _canDrag() {
            return !!(this.view.movable && this.actions.move);
        }

        _bindDrag() {
            this.tableNode.addEventListener('pointerdown', (e) => this._dragStart(e));
            /* the click that ends a drag must not change the selection */
            this.tableNode.addEventListener('click', (e) => {
                if (this.dragJustEnded) {
                    this.dragJustEnded = false;
                    e.stopPropagation();
                    e.preventDefault();
                }
            }, true);
        }

        _rowOf(element) {
            const rowEl = element ? element.closest('.tabulator-row') : null;
            if (!rowEl || rowEl.classList.contains('tabulator-group') || !this.table) {
                return null;
            }
            return this.table.getRows('active').find((r) => r.getElement() === rowEl) || null;
        }

        _dragStart(e) {
            if (e.button !== 0 || !this.table || !this.built || !this._canDrag() || !e.target.closest('.ospl-handle-cell')) {
                return;
            }
            const row = this._rowOf(e.target);
            const data = row ? row.getData() : null;
            if (!data || data._pinned || !this.byUuid[data.uuid]) {
                return;
            }
            e.preventDefault();
            const grouped = typeof this.view.groupBy === 'function';
            const group = grouped ? this._groupKey(data) : null;
            const selection = this.selected();
            let rows = selection.length > 1 && selection.some((r) => r.uuid === data.uuid) ? selection : [data];
            if (grouped && rows.some((r) => this._groupKey(r) !== group)) {
                rows = [data];
            }
            /* in list order, whatever order they were selected in */
            const ids = rows.map((r) => r.uuid);
            rows = this.rows.filter((r) => ids.indexOf(r.uuid) !== -1);
            const state = {
                x: e.clientX, y: e.clientY, started: false, rows: rows, uuids: rows.map((r) => r.uuid), group: group,
                grouped: grouped, drop: null, lastY: e.clientY, timer: null
            };
            const move = (ev) => this._dragMove(state, ev);
            const up = (ev) => {
                document.removeEventListener('pointermove', move);
                document.removeEventListener('pointerup', up);
                document.removeEventListener('pointercancel', up);
                document.removeEventListener('keydown', esc, true);
                this._dragEnd(state, ev.type === 'pointerup');
            };
            const esc = (ev) => {
                if (ev.key === 'Escape') {
                    ev.preventDefault();
                    ev.stopPropagation();
                    state.drop = null;
                    up({type: 'pointercancel'});
                }
            };
            document.addEventListener('pointermove', move);
            document.addEventListener('pointerup', up);
            document.addEventListener('pointercancel', up);
            document.addEventListener('keydown', esc, true);
        }

        _dragMove(state, e) {
            state.lastY = e.clientY;
            if (!state.started) {
                if (Math.abs(e.clientX - state.x) < 4 && Math.abs(e.clientY - state.y) < 4) {
                    return;
                }
                this._dragBegin(state);
            }
            state.ghost.style.left = (e.clientX + 14) + 'px';
            state.ghost.style.top = (e.clientY + 10) + 'px';
            this._dragTarget(state, e.clientX, e.clientY);
        }

        _dragBegin(state) {
            state.started = true;
            state.holder = this.tableNode.querySelector('.tabulator-tableholder');
            state.line = el('div', {class: 'ospl-drop-line', hidden: true});
            state.holder.appendChild(state.line);
            const label = state.rows.length === 1 ? this.opts.label(state.rows[0]) : OSP.fmt(t.moveSelected, state.rows.length);
            state.ghost = el('div', {class: 'ospl-drag-ghost'}, [icon('fa-arrows-v'), el('span', {text: label})]);
            document.body.appendChild(state.ghost);
            this.root.classList.add('ospl-dragging');
            this.table.getRows('active').forEach((r) => {
                if (state.uuids.indexOf(r.getData().uuid) !== -1) {
                    r.getElement().classList.add('ospl-row--dragged');
                }
            });
            /* scroll the table while the pointer rests near its top or bottom edge */
            state.timer = window.setInterval(() => {
                const rect = state.holder.getBoundingClientRect();
                const edge = 36;
                if (state.lastY < rect.top + edge && state.holder.scrollTop > 0) {
                    state.holder.scrollTop -= 14;
                } else if (state.lastY > rect.bottom - edge) {
                    state.holder.scrollTop += 14;
                }
            }, 30);
        }

        _dragTarget(state, x, y) {
            const under = document.elementFromPoint(x, y);
            const row = under && this.tableNode.contains(under) ? this._rowOf(under) : null;
            state.drop = null;
            state.line.hidden = true;
            this.root.classList.remove('ospl-dragging--refused');
            state.ghost.classList.remove('is-refused');
            if (!row) {
                return;
            }
            const data = row.getData();
            const rowEl = row.getElement();
            const rect = rowEl.getBoundingClientRect();
            let after = y > rect.top + rect.height / 2;
            if (state.uuids.indexOf(data.uuid) !== -1) {
                return;
            }
            if (data._pinned) {
                /* the pinned row (implicit deny) stays last: dropping on it means "to the end" */
                if (state.grouped || !this.actions.moveEnd) {
                    this._dragRefused(state);
                    return;
                }
                after = false;
            } else if (state.grouped && this._groupKey(data) !== state.group) {
                this._dragRefused(state);
                return;
            }
            state.drop = {data: data, after: after};
            const holderRect = state.holder.getBoundingClientRect();
            state.line.style.top = Math.round((after ? rect.bottom : rect.top) - holderRect.top + state.holder.scrollTop - 1) + 'px';
            state.line.style.width = Math.max(state.holder.clientWidth, rowEl.offsetWidth) + 'px';
            state.line.hidden = false;
        }

        _dragRefused(state) {
            this.root.classList.add('ospl-dragging--refused');
            state.ghost.classList.add('is-refused');
        }

        _dragEnd(state, dropped) {
            window.clearInterval(state.timer);
            if (!state.started) {
                return;
            }
            this.dragJustEnded = true;
            window.setTimeout(() => { this.dragJustEnded = false; }, 0);
            state.line.remove();
            state.ghost.remove();
            this.root.classList.remove('ospl-dragging', 'ospl-dragging--refused');
            this.root.querySelectorAll('.ospl-row--dragged').forEach((node) => node.classList.remove('ospl-row--dragged'));
            const drop = dropped ? state.drop : null;
            if (!drop) {
                return;
            }
            let before = null;
            if (!drop.data._pinned) {
                const target = this.byUuid[drop.data.uuid];
                if (!drop.after) {
                    before = target;
                } else {
                    const idx = this.rows.indexOf(target);
                    before = this.rows.slice(idx + 1).find((r) => state.uuids.indexOf(r.uuid) === -1) || null;
                }
            }
            /* nothing changes when the rows already sit right before the drop position */
            const order = this.rows.filter((r) => state.uuids.indexOf(r.uuid) === -1);
            const at = before ? order.indexOf(before) : order.length;
            const current = this.rows.map((r) => r.uuid).join();
            const wanted = order.slice(0, at).concat(state.rows, order.slice(at)).map((r) => r.uuid).join();
            if (current === wanted) {
                return;
            }
            this.moveRows(state.rows, before);
        }

        openMoveDialog(rows) {
            if (!OSP.Slideout || !rows.length) {
                return;
            }
            const moving = {};
            rows.forEach((r) => { moving[r.uuid] = true; });
            const targets = this.rows.filter((r) => !moving[r.uuid]);
            if (!targets.length) {
                return;
            }
            const fs = new OSP.FieldSet([
                {id: 'position', type: 'toggle', label: t.moveTitle, options: [
                    {value: 'before', label: t.moveBefore}, {value: 'after', label: t.moveAfter}
                ], default: 'before'},
                {id: 'target', type: 'select', label: t.moveTarget, options: targets.map((r) => ({
                    value: r.uuid,
                    label: this.opts.label(r)
                })), default: targets[0].uuid}
            ], {});
            fs.setRecord({});
            const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'}, fs.fields.map((f) => fs.renderRow(f)));
            fs.updateVisibility();
            const submit = () => {
                const target = this.byUuid[fs.get('target')];
                if (!target) {
                    return;
                }
                layer.close();
                let before = target;
                if (fs.get('position') === 'after') {
                    const idx = this.rows.indexOf(target);
                    before = this.rows.slice(idx + 1).find((r) => !moving[r.uuid]) || null;
                }
                this.moveRows(rows, before);
            };
            const moveBtn = el('button', {type: 'button', class: 'btn btn-primary', on: {click: submit}}, [icon('fa-arrows-v'), el('span', {text: t.move})]);
            const cancelBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}},
                el('span', {text: OSP.i18n.cancel || 'Cancel'}));
            const layer = OSP.Slideout.open({
                title: t.moveTitle,
                subtitle: rows.length === 1 ? this.opts.label(rows[0]) : OSP.fmt(t.moveSelected, rows.length),
                size: 'narrow',
                body: el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (e) => {
                    e.preventDefault();
                    submit();
                }}}, rowsNode),
                footer: [moveBtn, cancelBtn]
            });
        }

        /** after a successful change: reload and offer "Apply" */
        changed() {
            this.markPending();
            return this.reload();
        }

        /* context menu ------------------------------------------------------------------ */

        _menuLabel(iconCls, text) {
            return el('span', {class: 'ospl-menu-item'}, [icon(iconCls), el('span', {text: text})]);
        }

        _contextMenu(e, rowComponent) {
            const data = rowComponent.getData();
            const pinned = !!data._pinned;
            if (!pinned && !rowComponent.isSelected()) {
                this.table.deselectRow();
                rowComponent.select();
            }
            if (this.opts.menuStyle === 'grouped') {
                const items = this._menuSpec(data, this._pointerTarget(e, data));
                return items.length ? this._tabulatorMenu(items) : false;
            }
            return this._classicMenu(e, data);
        }

        /** column and value under the pointer: the chip, else the cell */
        _pointerTarget(e, data) {
            const cellNode = e && e.target && e.target.closest ? e.target.closest('.tabulator-cell') : null;
            const field = cellNode ? cellNode.getAttribute('tabulator-field') : null;
            const col = this._column(field);
            const chipNode = e && e.target && e.target.closest ? e.target.closest('.ospl-chip') : null;
            let values = [];
            if (chipNode) {
                values = [chipNode.dataset.label || chipNode.dataset.value || chipNode.textContent];
            } else if (col) {
                values = this.colValues(col, data);
            }
            return {col: col, values: values.map((v) => String(v || '').trim()).filter((v) => v !== '')};
        }

        _clipboard() {
            const uuid = sessionStorage.getItem(this.store + 'clipboard');
            return uuid && this.byUuid[uuid] ? this.byUuid[uuid] : null;
        }

        /**
         * Row menu as a neutral spec: [{icon, label, onClick, disabled, items: [...]}, {separator: true}]
         * (rendered as Tabulator context menu or as the "More" popup of the inline action bar).
         */
        _menuSpec(data, target) {
            const a = this.actions;
            const pinned = !!data._pinned;
            const rows = pinned ? [] : this.selected();
            const single = rows.length === 1 ? rows[0] : null;
            const spec = [];
            const sep = () => {
                if (spec.length && !spec[spec.length - 1].separator) {
                    spec.push({separator: true});
                }
            };
            const shown = (v) => (v.length > 40 ? v.substring(0, 39) + '\u2026' : v);
            if (target && target.col && target.values.length) {
                const col = target.col;
                const values = target.values.slice(0, 12);
                const byValue = (v) => (this.opts.filterBuilder ? () => this.addFilter(col.id, [v], true) : () => this.setQuery(v));
                if (values.length === 1) {
                    spec.push({icon: 'fa-filter', label: OSP.fmt(t.filterByColumn, col.title) + ': ' + shown(values[0]), onClick: byValue(values[0])});
                } else {
                    spec.push({icon: 'fa-filter', label: OSP.fmt(t.filterByColumn, col.title), items: values.map((v) => ({label: shown(v), onClick: byValue(v)}))});
                }
                sep();
            }
            if (pinned && typeof this.opts.pinnedEdit === 'function') {
                spec.push({icon: 'fa-pencil', label: t.edit, onClick: () => this.opts.pinnedEdit(data)});
            }
            if (!pinned) {
                if (a.edit && single) {
                    spec.push({icon: 'fa-pencil', label: t.edit, onClick: () => a.edit(single)});
                }
                if (a.insert && single) {
                    spec.push({icon: 'fa-plus-square-o', label: t.insert, items: [
                        {icon: 'fa-level-up', label: t.insertAbove, onClick: () => a.insert(single, 'above')},
                        {icon: 'fa-level-down', label: t.insertBelow, onClick: () => a.insert(single, 'below')}
                    ]});
                }
                if (a.toggle && rows.length) {
                    spec.push({icon: 'fa-toggle-on', label: t.setStatus, items: [
                        {icon: 'fa-check-circle-o', label: t.enable, disabled: !rows.some((r) => this.opts.isDisabled(r)), onClick: () => this.toggle(rows, true)},
                        {icon: 'fa-ban', label: t.disable, disabled: !rows.some((r) => !this.opts.isDisabled(r)), onClick: () => this.toggle(rows, false)}
                    ]});
                }
                if (a.remove && rows.length) {
                    spec.push({icon: 'fa-trash-o', label: t.delete, disabled: !this._removable(rows), onClick: () => this.confirmDelete(rows)});
                }
                sep();
                if (a.paste && single) {
                    const copied = this._clipboard();
                    spec.push({icon: 'fa-files-o', label: t.copy, onClick: () => sessionStorage.setItem(this.store + 'clipboard', single.uuid)});
                    spec.push({icon: 'fa-clipboard', label: t.paste, disabled: !copied, items: [
                        {icon: 'fa-level-up', label: t.pasteAbove, onClick: () => this.paste(copied, single, 'above')},
                        {icon: 'fa-level-down', label: t.pasteBelow, onClick: () => this.paste(copied, single, 'below')}
                    ]});
                }
                if (a.clone && single) {
                    spec.push({icon: 'fa-clone', label: t.clone, onClick: () => a.clone(single)});
                }
                if (a.move && rows.length) {
                    spec.push({icon: 'fa-arrows-v', label: t.moveTo, onClick: () => this.openMoveDialog(rows)});
                }
                sep();
            }
            if (this.opts.logsUrl) {
                const url = this.opts.logsUrl(pinned ? data : (single || data));
                if (url) {
                    spec.push({icon: 'fa-search', label: t.showLogs, onClick: () => { window.location.href = url; }});
                }
            }
            if (typeof this.opts.menuExtra === 'function') {
                const extra = this.opts.menuExtra(data, rows) || [];
                if (extra.length) {
                    sep();
                    extra.forEach((item) => spec.push(item));
                }
            }
            while (spec.length && spec[spec.length - 1].separator) {
                spec.pop();
            }
            return spec;
        }

        _tabulatorMenu(spec) {
            return spec.map((item) => {
                if (item.separator) {
                    return {separator: true};
                }
                const entry = {label: this._menuLabel(item.icon || 'fa-fw', item.label), disabled: !!item.disabled};
                if (item.items) {
                    entry.menu = this._tabulatorMenu(item.items);
                } else {
                    entry.action = () => item.onClick();
                }
                return entry;
            });
        }

        /** the same menu for the "More" popup: submenus become indented sections */
        _flatMenu(data, target) {
            const result = [];
            this._menuSpec(data, target).forEach((item) => {
                if (item.items) {
                    result.push({header: item.label});
                    item.items.forEach((sub) => result.push(Object.assign({indent: true}, sub, {disabled: sub.disabled || item.disabled})));
                } else {
                    result.push(item);
                }
            });
            return result;
        }

        /** paste a copy of `source` above or below `row` */
        paste(source, row, where) {
            if (!source || !this.actions.paste) {
                return;
            }
            let before = row;
            if (where === 'below') {
                const idx = this.rows.indexOf(this.byUuid[row.uuid]);
                before = this.rows[idx + 1] || null;
            }
            Promise.resolve(this.actions.paste(source.uuid, before ? before.uuid : null)).then(() => this.changed());
        }

        _classicMenu(e, data) {
            const a = this.actions;
            const pinned = !!data._pinned;
            const rows = pinned ? [] : this.selected();
            const single = rows.length === 1 ? rows[0] : null;
            const items = [];
            const add = (cond, iconCls, text, fn) => {
                if (cond) {
                    items.push({label: this._menuLabel(iconCls, text), action: fn});
                }
            };
            if (!pinned) {
                add(a.edit && single, 'fa-pencil', t.edit, () => a.edit(single));
                add(a.insert && single, 'fa-level-up', t.insertAbove, () => a.insert(single, 'above'));
                add(a.insert && single, 'fa-level-down', t.insertBelow, () => a.insert(single, 'below'));
                add(a.clone && single, 'fa-clone', t.clone, () => a.clone(single));
                if (a.toggle && rows.length) {
                    const anyDisabled = rows.some((r) => this.opts.isDisabled(r));
                    const anyEnabled = rows.some((r) => !this.opts.isDisabled(r));
                    add(anyDisabled, 'fa-check-circle-o', t.enable, () => this.toggle(rows, true));
                    add(anyEnabled, 'fa-ban', t.disable, () => this.toggle(rows, false));
                }
                add(a.move && rows.length, 'fa-arrows-v', t.moveTo, () => this.openMoveDialog(rows));
                add(a.remove && this._removable(rows), 'fa-trash-o', t.delete, () => this.confirmDelete(rows));
            }
            /* "Filter by": the chip under the pointer, else the text of the cell */
            let value = '';
            const chipNode = e.target && e.target.closest ? e.target.closest('.ospl-chip') : null;
            if (chipNode) {
                value = chipNode.dataset.label || chipNode.dataset.value || chipNode.textContent;
            } else {
                const cellNode = e.target && e.target.closest ? e.target.closest('.tabulator-cell') : null;
                const field = cellNode ? cellNode.getAttribute('tabulator-field') : null;
                const col = this.opts.columns.find((c) => c.id === field);
                if (col) {
                    value = this.cellText(col, data);
                }
            }
            value = String(value || '').trim();
            if (items.length && (value || this.opts.logsUrl)) {
                items.push({separator: true});
            }
            if (value) {
                const shown = value.length > 40 ? value.substring(0, 39) + '…' : value;
                add(true, 'fa-filter', OSP.fmt(t.filterBy, shown), () => this.setQuery(value));
            }
            if (this.opts.logsUrl) {
                const url = this.opts.logsUrl(pinned ? data : (single || data));
                add(!!url, 'fa-search', t.showLogs, () => { window.location.href = url; });
            }
            return items.length ? items : false;
        }

        /* keyboard ---------------------------------------------------------------------- */

        _bindKeys() {
            document.addEventListener('keydown', (e) => {
                if (!this.table || e.defaultPrevented || isTyping(e.target) || (e.target && e.target.closest && e.target.closest('a, button')) ||
                    this.root.offsetParent === null ||
                    (OSP.layers && OSP.layers.depth() > 0) || foreignModalOpen() || e.altKey) {
                    return;
                }
                const rows = this.selected();
                if (e.key === 'Enter' && rows.length === 1 && this.actions.edit && !e.ctrlKey && !e.metaKey) {
                    e.preventDefault();
                    this.actions.edit(rows[0]);
                } else if ((e.key === 'Delete' || (e.key === 'Backspace' && e.metaKey)) && rows.length && this.actions.remove) {
                    e.preventDefault();
                    this.confirmDelete(rows);
                } else if (e.key === 'Escape' && rows.length && !openPopup) {
                    this.table.deselectRow();
                } else if (e.key === 'f' && (e.ctrlKey || e.metaKey) && this.query === '' && document.activeElement === document.body) {
                    /* plain browser find stays available once a filter is active */
                    e.preventDefault();
                    this.searchInput.focus();
                }
            });
        }

        /* pending changes --------------------------------------------------------------- */

        _initPending() {
            const p = this.opts.pending;
            if (!p) {
                return;
            }
            this.pendingKeys = p.keys || [];
            this.pendingKey = this.pendingKeys[0];
            $(document).on('settings-changed', () => this.markPending());
            this._paintPending();
        }

        isPending() {
            return (this.pendingKeys || []).some((key) => sessionStorage.getItem(key) === '1');
        }

        markPending() {
            if (this.pendingKey) {
                sessionStorage.setItem(this.pendingKey, '1');
                this._paintPending();
            }
        }

        _paintPending() {
            this.banner.hidden = !this.isPending();
        }

        apply() {
            const p = this.opts.pending;
            if (!p || !p.applyUrl || this.applying) {
                return;
            }
            this.applying = true;
            this.applyBtn.disabled = true;
            this.applyBtn.querySelector('i').className = 'fa fa-fw fa-spinner fa-pulse';
            this.applyBtn.querySelector('span').textContent = t.applying;
            post(p.applyUrl, {}).then((res) => {
                this.applying = false;
                this.applyBtn.disabled = false;
                this.applyBtn.querySelector('i').className = 'fa fa-fw fa-check';
                this.applyBtn.querySelector('span').textContent = t.apply;
                const status = String((res.data && res.data.status) || '');
                if (!res.ok || /error|fail/i.test(status)) {
                    BootstrapDialog.alert({type: BootstrapDialog.TYPE_DANGER, title: t.apply, message: $(el('div', {}, [
                        el('p', {text: t.applyFailed}), status ? el('pre', {text: status}) : null
                    ]))});
                    return;
                }
                (p.clearKeys || this.pendingKeys).forEach((key) => sessionStorage.removeItem(key));
                this._paintPending();
                if (typeof p.onApplied === 'function') {
                    p.onApplied(this);
                }
            });
        }

        /* export ------------------------------------------------------------------------ */

        exportCsv() {
            if (!this.table) {
                return;
            }
            const cols = this.opts.columns.filter((c) => this.isColumnVisible(c));
            const quote = (value) => {
                let s = String(value ?? '');
                /* keep spreadsheet applications from evaluating cell content */
                if (/^[=+\-@\t\r]/.test(s)) {
                    s = "'" + s;
                }
                return /[",\n\r;]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
            };
            const lines = [cols.map((c) => quote(c.title)).join(',')];
            const active = this.table.getData('active');
            active.forEach((row) => lines.push(cols.map((c) => quote(this.cellText(c, row))).join(',')));
            this._download(new Blob(['﻿' + lines.join('\r\n') + '\r\n'], {type: 'text/csv;charset=utf-8'}), this.opts.id + '.csv');
        }

        /** the rows shown (filters applied), raw fields without the list's own keys */
        exportJson() {
            if (!this.table) {
                return;
            }
            const rows = this.table.getData('active').filter((row) => !row._pinned).map((row) => {
                const result = {};
                Object.keys(row).forEach((key) => {
                    if (key[0] !== '_') {
                        result[key] = row[key];
                    }
                });
                return result;
            });
            this._download(new Blob([JSON.stringify(rows, null, 2) + '\n'], {type: 'application/json'}), this.opts.id + '.json');
        }

        _download(blob, name) {
            const link = el('a', {href: URL.createObjectURL(blob), download: name, style: {display: 'none'}});
            document.body.appendChild(link);
            link.click();
            window.setTimeout(() => {
                URL.revokeObjectURL(link.href);
                link.remove();
            }, 1000);
        }
    }

    /* ------------------------------------------------------------------------------------ */
    /* legacy modal editor (base_dialog partial) without UIBootgrid                         */
    /* ------------------------------------------------------------------------------------ */

    /**
     * @param {object} opts {dialog: element id, get, set, add (endpoint prefixes), onMapped(mode), onSaved()}
     * @return {{open(mode: 'add'|'edit'|'copy', uuid)}}
     */
    function dialogEditor(opts) {
        const dialogId = opts.dialog;
        const formId = 'frm_' + dialogId;
        const $dialog = () => $('#' + dialogId);
        const headIcon = {add: 'fa-plus', edit: 'fa-pencil', copy: 'fa-clone'};
        return {
            open: function (mode, uuid) {
                const getUrl = opts.get + (mode === 'add' ? '' : encodeURIComponent(uuid)) + (mode === 'copy' ? '?fetchmode=copy' : '');
                const saveUrl = mode === 'edit' ? opts.set + encodeURIComponent(uuid) : opts.add;
                const map = {};
                map[formId] = getUrl;
                mapDataToFormUI(map).done(function () {
                    formatTokenizersUI();
                    $('#' + dialogId + ' .selectpicker').selectpicker('refresh');
                    clearFormValidation(formId);
                    $('#' + dialogId + ' i.model-header-icon').attr('class', 'model-header-icon fa ' + headIcon[mode]);
                    if (typeof opts.onMapped === 'function') {
                        opts.onMapped(mode);
                    }
                    $dialog().css('top', '').css('left', '').modal({backdrop: 'static', keyboard: false});
                    const $save = $('#btn_' + dialogId + '_save').off('click');
                    const $progress = $save.find('i');
                    $progress.removeClass('fa fa-spinner fa-pulse');
                    $save.on('click', function () {
                        if ($progress.hasClass('fa-spinner')) {
                            return;
                        }
                        $progress.addClass('fa fa-spinner fa-pulse');
                        saveFormToEndpoint(saveUrl, formId, function () {
                            $progress.removeClass('fa fa-spinner fa-pulse');
                            $dialog().modal('hide');
                            if (typeof opts.onSaved === 'function') {
                                opts.onSaved(mode);
                            }
                        }, true, function () {
                            $progress.removeClass('fa fa-spinner fa-pulse');
                        });
                    });
                });
            }
        };
    }

    /* ------------------------------------------------------------------------------------ */
    /* where used: "Ref." column, side panel, editor aside block, delete guard               */
    /* (server side index: OPNsense\Policy\References, /api/policy_objects/references/)      */
    /* ------------------------------------------------------------------------------------ */

    const REFS_API = '/api/policy_objects/references/';
    const refsText = Object.assign({
        refsTitle: 'Where used',
        refsUsage: 'Usage of %s',
        refsSubtitle: '%s',
        refsNone: 'Not used by any other object.',
        refsCount: 'Used by %s object(s), click for details',
        refsHeading: 'References (%s)',
        refsUnavailable: 'References could not be determined.',
        refsInUse: 'Used by %s object(s), it can not be deleted. Click for details.',
        refsInUseTitle: '%s is in use',
        refsInUseText: 'Remove these references first:',
        ref: 'Ref.',
        refsSettings: 'Settings',
        refsType: 'Type',
        refsName: 'Name',
        refsField: 'Field',
        refsDisabled: 'disabled',
        refsStock: 'To Sort',
        refsStockTitle: 'Legacy configuration, shown in the To Sort menu',
        refsImplicit: 'implicit, does not block a delete',
        close: 'Close'
    }, {});
    Object.keys(refsText).forEach((key) => {
        if (!Object.prototype.hasOwnProperty.call(t, key)) {
            t[key] = refsText[key];
        }
    });

    const Refs = {
        /** @return {Promise<object>} {kind: {key: count}}, {} when unavailable */
        counts: function (kinds) {
            const list = [].concat(kinds).join(',');
            return get(REFS_API + 'counts/' + encodeURIComponent(list), {}, true)
                .then((res) => (res.ok && res.data && res.data.counts ? res.data.counts : {}));
        },

        /** @return {Promise<object|null>} {name, key, count, references: [entries]} or null */
        list: function (kind, id) {
            return get(REFS_API + 'list/' + encodeURIComponent(kind) + '/' + encodeURIComponent(id), {}, true)
                .then((res) => (res.ok && res.data && res.data.status === 'ok' ? res.data : null));
        },

        /** notes of an entry: disabled, stock (To Sort), implicit */
        notes: function (entry) {
            return el('span', {class: 'ospl-refs-notes'}, [
                entry.disabled ? el('span', {class: 'ospl-refs-badge', text: t.refsDisabled}) : null,
                entry.stock ? el('span', {class: 'ospl-refs-badge ospl-refs-badge--stock', title: t.refsStockTitle, text: t.refsStock}) : null,
                entry.implicit ? el('span', {class: 'ospl-refs-badge', text: t.refsImplicit}) : null
            ]);
        },

        /** link to the editor of the referencing object (same tab, Back returns) */
        link: function (entry) {
            const name = entry.name || t.refsSettings;
            if (!entry.url) {
                return el('span', {text: name});
            }
            return el('a', {href: entry.url, class: 'ospl-refs-link', text: name, on: {click: function (e) {
                /* same page, other section (e.g. "#dhcp" of the open editor): a plain hash change would not load it */
                const target = new URL(entry.url, window.location.href);
                if (target.pathname === window.location.pathname && target.search === window.location.search && !e.ctrlKey && !e.metaKey) {
                    e.preventDefault();
                    window.location.hash = target.hash;
                    window.location.reload();
                }
            }}});
        },

        /** table of entries */
        table: function (entries) {
            if (!entries.length) {
                return el('p', {class: 'ospl-muted', text: t.refsNone});
            }
            /* grouped by type with a count, like the usage view of the reference firewall */
            const groups = [];
            entries.forEach((e) => {
                let g = groups.find((x) => x.type === e.type);
                if (!g) {
                    g = {type: e.type, rows: []};
                    groups.push(g);
                }
                g.rows.push(e);
            });
            return el('table', {class: 'table table-condensed ospl-refs-table'}, [
                el('thead', {}, el('tr', {}, [el('th', {text: t.refsName}), el('th', {text: t.refsField})])),
                el('tbody', {}, [].concat.apply([], groups.map((g) => [
                    el('tr', {class: 'ospl-refs-group'}, el('td', {colspan: '2'}, [
                        el('span', {text: g.type}), el('span', {class: 'ospl-refs-count', text: String(g.rows.length)})
                    ]))
                ].concat(g.rows.map((e) => el('tr', {class: e.disabled ? 'ospl-refs-off' : ''}, [
                    el('td', {}, [Refs.link(e), Refs.notes(e)]),
                    el('td', {class: 'ospl-refs-field', text: e.field || ''})
                ]))))))
            ]);
        },

        /** side panel "Where used" of an object */
        open: function (kind, id, title, intro) {
            if (!OSP.Slideout) {
                return Promise.resolve(null);
            }
            const body = el('div', {class: 'ospl-refs'}, el('p', {class: 'ospl-muted', text: '…'}));
            const closeBtn = el('button', {type: 'button', class: 'btn btn-default', text: t.close, on: {click: () => layer.close()}});
            const layer = OSP.Slideout.open({
                title: OSP.fmt(t.refsUsage, title || id), subtitle: '', size: 'wide', docked: false,
                body: body, footer: [closeBtn]
            });
            return Refs.list(kind, id).then(function (res) {
                clear(body);
                if (res === null) {
                    body.appendChild(el('p', {class: 'ospl-muted', text: t.refsUnavailable}));
                    return null;
                }
                layer.setTitle(OSP.fmt(t.refsUsage, title || res.name || id) + ' (' + res.references.length + ')');
                append(body, [intro ? el('p', {text: intro}) : null, Refs.table(res.references)]);
                return res;
            });
        },

        /** "Ref." cell: count, click opens the panel */
        cell: function (kind, id, count, title) {
            const n = count || 0;
            return el('button', {
                type: 'button', class: ['ospl-ref', n ? '' : 'ospl-ref--zero'], title: OSP.fmt(t.refsCount, n), text: String(n),
                on: {
                    click: (e) => { e.stopPropagation(); Refs.open(kind, id, title); },
                    dblclick: (e) => e.stopPropagation()
                }
            });
        },

        /** editor aside block "References (n)" with links */
        block: function (kind, id, heading) {
            const titleNode = el('h4', {class: 'osp-aside-title', text: OSP.fmt(heading || t.refsHeading, '…')});
            const list = el('ul', {class: 'ospl-refs-aside'}, el('li', {class: 'ospl-muted', text: '…'}));
            Refs.list(kind, id).then(function (res) {
                clear(list);
                if (res === null) {
                    list.appendChild(el('li', {class: 'ospl-muted', text: t.refsUnavailable}));
                    return;
                }
                titleNode.textContent = OSP.fmt(heading || t.refsHeading, res.references.length);
                if (!res.references.length) {
                    list.appendChild(el('li', {class: 'ospl-muted', text: t.refsNone}));
                }
                res.references.forEach((e) => list.appendChild(el('li', {class: e.disabled ? 'ospl-refs-off' : ''}, [
                    el('span', {class: 'ospl-refs-type', text: e.type}),
                    Refs.link(e),
                    e.field ? el('span', {class: 'ospl-refs-field', text: e.field}) : null,
                    Refs.notes(e)
                ])));
            });
            return el('div', {class: 'osp-aside-block ospl-refs-block'}, [titleNode, list]);
        },

        /**
         * Per list page: counts loaded with the rows, the "Ref." column and the delete guard.
         *   const refs = OSP.Refs.tracker('address', (r) => r.uuid, (r) => r.name);
         *   new OSP.List(.., {load: () => refs.load(rowsPromise), columns: [.., refs.column()],
         *       removeBlocked: refs.removeBlocked, onRemoveBlocked: refs.onRemoveBlocked})
         * With countOf(row) the counts come with the rows (load() is not needed).
         */
        tracker: function (kind, keyOf, titleOf, countOf) {
            let map = {};
            /* countOf(row): count delivered with the rows (search endpoints of the profile pages), no extra request */
            const count = (row) => (row && !row._pinned ? (countOf ? (countOf(row) || 0) : (map[keyOf(row)] || 0)) : 0);
            const tr = {
                kind: kind,
                count: count,
                load: function (rowsPromise) {
                    return Promise.all([rowsPromise, Refs.counts(kind)]).then(function (res) {
                        map = (res[1] && res[1][kind]) || {};
                        return res[0];
                    });
                },
                refresh: function () {
                    return Refs.counts(kind).then((c) => { map = (c && c[kind]) || {}; return map; });
                },
                column: function (extra) {
                    return Object.assign({
                        id: 'ref', title: t.ref || 'Ref.', minWidth: 64, grow: 0.3, priority: 2,
                        render: (row) => (row._pinned ? '' : Refs.cell(kind, keyOf(row), count(row), titleOf ? titleOf(row) : keyOf(row))),
                        text: (row) => String(count(row))
                    }, extra || {});
                },
                removeBlocked: function (rows) {
                    const used = rows.filter((r) => count(r) > 0);
                    if (!used.length) {
                        return null;
                    }
                    return used.length === 1 ? OSP.fmt(t.refsInUse, count(used[0]))
                        : used.map((r) => (titleOf ? titleOf(r) : keyOf(r)) + ': ' + count(r)).join('\n');
                },
                onRemoveBlocked: function (rows) {
                    const row = rows.find((r) => count(r) > 0);
                    if (row) {
                        const title = titleOf ? titleOf(row) : keyOf(row);
                        Refs.open(kind, keyOf(row), title, OSP.fmt(t.refsInUseTitle, title) + '. ' + t.refsInUseText);
                    }
                }
            };
            return tr;
        }
    };
    OSP.Refs = Refs;

    OSP.popup = popup;
    OSP.closePopup = closePopup;
    OSP.moreChip = moreChip;
    List.chip = chip;
    List.chipList = chipList;
    List.addressChip = addressChip;
    List.addressChips = addressChips;
    List.addressText = addressText;
    List.interfaceChips = interfaceChips;
    List.interfaceText = interfaceText;
    List.serviceChips = serviceChips;
    List.serviceText = serviceText;
    List.actionBadge = actionBadge;
    List.boolIcon = boolIcon;
    List.counters = counters;
    List.countersText = countersText;
    List.pairs = pairs;
    List.splitList = splitList;
    List.plainText = plainText;
    List.fmtBytes = fmtBytes;
    List.fmtNumber = fmtNumber;
    List.api = {post: post, get: get, search: search, sequential: sequential};
    List.dialogEditor = dialogEditor;
    List.listUrl = listUrl;
    List.refInterface = refInterface;
    List.refAddress = refAddress;
    List.refService = refService;
    OSP.List = List;
})(window, jQuery);
