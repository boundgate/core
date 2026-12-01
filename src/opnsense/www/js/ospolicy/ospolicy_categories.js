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
 * Reference-firewall style category filter table, shared by the security profile editors
 * (Web Filter, DNS Filter). Styles: ospolicy_categories.css. Load after ospolicy_form.js.
 *
 *   const table = OSPolicy.Categories.create({
 *       id:        DOM id of the table (fs.inputId(field) inside a form widget)
 *       catalog:   {groups: [{id, label}], categories: [{id, label, group, description? (row tooltip)}]}
 *       actions:   ['allow', 'monitor', 'block'], toolbar buttons in this order (web filter: also 'warning',
 *                  'authenticate', like the reference firewall: Allow, Monitor, Block, Warning, Authenticate)
 *       fallback:  action of categories in none of the value lists (default 'allow')
 *       labels:    {name, action, selected ('%s selected'), allow, monitor, block, search?, noMatches?}
 *       columns:   optional extra columns between name and action: [{title, className, render: (cat) => node}]
 *       search:    show a search box (filters name, description and the text of the extra columns)
 *       summary:   per group, the number of categories of each action other than the fallback
 *       footer:    optional (value) => text below the table (e.g. totals)
 *       className: extra class of the root node (column layout of the consumer)
 *       groupMenu: per group header a menu that sets one action for all categories of the group
 *       onChange:  (value) => void, after a user change
 *   });
 *   table.node, table.focusNode, table.get(), table.set(value), table.setDisabled(bool), table.setLabels({...})
 *
 * value: {<action>: [ids], ...} for every action except the fallback. Users tick categories (or a whole
 * group with its header box) and press an action button, like the reference firewall.
 * All data enters the DOM as text nodes (OSPolicy.util.el).
 */

(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    if (!OSP || !OSP.util) {
        throw new Error('ospolicy_categories.js requires ospolicy_form.js');
    }
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;

    const ACTIONS = {
        allow: {icon: 'fa-check', cls: 'ospc-act--allow'},
        monitor: {icon: 'fa-eye', cls: 'ospc-act--monitor'},
        block: {icon: 'fa-ban', cls: 'ospc-act--block'},
        warning: {icon: 'fa-exclamation-triangle', cls: 'ospc-act--warning'},
        authenticate: {icon: 'fa-user', cls: 'ospc-act--auth'},
        redirect: {icon: 'fa-share', cls: 'ospc-act--block'}
    };
    let openMenu = null;

    function closeMenu() {
        if (openMenu) {
            openMenu.remove();
            openMenu = null;
            document.removeEventListener('mousedown', onOutside, true);
            document.removeEventListener('keydown', onMenuKey, true);
        }
    }

    function onOutside(e) {
        if (openMenu && !openMenu.contains(e.target)) {
            closeMenu();
        }
    }

    function onMenuKey(e) {
        if (e.key === 'Escape') {
            e.stopPropagation();
            const owner = openMenu && openMenu._owner;
            closeMenu();
            if (owner) {
                owner.focus();
            }
        }
    }

    function create(opts) {
        const catalog = opts.catalog || {groups: [], categories: []};
        const actions = opts.actions || ['allow', 'monitor', 'block'];
        const fallback = opts.fallback || 'allow';
        const lists = actions.filter((a) => a !== fallback);
        const columns = opts.columns || [];
        const labels = Object.assign({}, opts.labels || {});
        /* per action display: icon / class may be overridden through setLabels({<action>: {icon, label}}) */
        const look = {};
        actions.forEach((a) => { look[a] = Object.assign({}, ACTIONS[a] || ACTIONS.block); });
        let value = {};
        let selected = {};
        let disabled = false;
        const collapsed = {};

        const body = el('div', {class: 'ospc-cat-body'});
        const count = el('span', {class: 'ospc-cat-count'});
        const footer = opts.footer ? el('div', {class: 'ospc-cat-foot'}) : null;
        const search = opts.search ? el('input', {
            type: 'search', class: 'form-control input-sm ospc-cat-search', autocomplete: 'off', spellcheck: 'false',
            placeholder: labels.search || '', 'aria-label': labels.search || '', on: {input: () => paint()}
        }) : null;
        const buttons = actions.map((action) => el('button', {
            type: 'button',
            class: 'btn btn-default btn-sm ospc-cat-btn ' + look[action].cls,
            on: {click: () => setSelected(action)}
        }, [icon(look[action].icon), el('span', {text: labels[action]})]));
        const node = el('div', {class: ['ospc-cat', columns.length ? 'ospc-cat--cols' : '', opts.className], id: opts.id}, [
            el('div', {class: 'ospc-cat-toolbar'}, buttons.concat([search, count])),
            el('div', {class: 'ospc-cat-head'}, [el('div', {class: 'ospc-cat-name', text: labels.name})]
                .concat(columns.map((c) => el('div', {class: ['ospc-cat-col', c.className], text: c.title})))
                .concat([el('div', {class: 'ospc-cat-action', text: labels.action})])),
            body,
            footer
        ]);

        const actionOf = (id) => lists.find((a) => (value[a] || []).indexOf(id) !== -1) || fallback;
        const selectedIds = () => Object.keys(selected).filter((id) => selected[id]);

        function normalize(v) {
            const out = {};
            lists.forEach((a) => { out[a] = ((v && v[a]) || []).slice(); });
            return out;
        }

        function setSelected(action, only) {
            const ids = only || selectedIds();
            if (!ids.length || disabled) {
                return;
            }
            lists.forEach((a) => { value[a] = value[a].filter((id) => ids.indexOf(id) === -1); });
            if (action !== fallback) {
                value[action] = value[action].concat(ids);
            }
            paint();
            if (typeof opts.onChange === 'function') {
                opts.onChange(normalize(value));
            }
        }

        function toggleSelect(ids, on) {
            ids.forEach((id) => { selected[id] = on; });
            paint();
        }

        function visible() {
            const q = search ? search.value.trim().toLowerCase() : '';
            if (!q) {
                return catalog.categories;
            }
            return catalog.categories.filter(function (cat) {
                const extra = columns.map((c) => (c.text ? c.text(cat) : '')).join(' ');
                return (cat.label + ' ' + (cat.description || '') + ' ' + extra).toLowerCase().indexOf(q) !== -1;
            });
        }

        /* group header menu: one action for every category of the group */
        function groupMenu(button, ids) {
            const wasOpen = openMenu && openMenu._owner === button;
            closeMenu();
            if (wasOpen || disabled) {
                return;
            }
            const menu = el('div', {class: 'ospc-gmenu', role: 'menu'}, [
                el('div', {class: 'ospc-gmenu-title', text: labels.groupMenu || ''})
            ].concat(actions.map((action) => el('button', {
                type: 'button', class: ['ospc-gmenu-item', look[action].cls], role: 'menuitem',
                on: {click: (e) => {
                    e.stopPropagation();
                    closeMenu();
                    setSelected(action, ids);
                    button.focus();
                }}
            }, [icon(look[action].icon), el('span', {text: labels[action]})]))));
            menu._owner = button;
            const rect = button.getBoundingClientRect();
            const host = node.getBoundingClientRect();
            menu.style.top = (rect.bottom - host.top + 2) + 'px';
            menu.style.right = Math.max(0, host.right - rect.right) + 'px';
            node.appendChild(menu);
            openMenu = menu;
            document.addEventListener('mousedown', onOutside, true);
            document.addEventListener('keydown', onMenuKey, true);
            const first = menu.querySelector('button');
            if (first) {
                first.focus();
            }
        }

        function actionCell(action) {
            return el('span', {class: ['ospc-cat-action', look[action].cls]}, [icon(look[action].icon), el('span', {text: labels[action]})]);
        }

        function paint() {
            util.clear(body);
            const cats = visible();
            const searching = !!(search && search.value.trim());
            catalog.groups.forEach(function (group) {
                const rows = cats.filter((c) => c.group === group.id);
                if (!rows.length) {
                    return;
                }
                const open = searching || !collapsed[group.id];
                const allSel = rows.every((c) => selected[c.id]);
                const summary = opts.summary ? lists.map(function (a) {
                    const n = rows.filter((c) => actionOf(c.id) === a).length;
                    return n ? el('span', {class: ['ospc-cat-sum', look[a].cls], title: labels[a]}, [icon(look[a].icon), el('span', {text: String(n)})]) : null;
                }) : [];
                body.appendChild(el('div', {class: 'ospc-cat-group', on: {click: (e) => {
                    if (e.target.tagName === 'INPUT' || searching) {
                        return;
                    }
                    collapsed[group.id] = !collapsed[group.id];
                    paint();
                }}}, [
                    el('input', {type: 'checkbox', checked: allSel, disabled: disabled, 'aria-label': group.label,
                        on: {change: (e) => toggleSelect(rows.map((c) => c.id), e.target.checked)}}),
                    icon(open ? 'fa-minus-square-o' : 'fa-plus-square-o'),
                    el('span', {class: 'ospc-cat-group-label', text: group.label}),
                    el('span', {class: 'ospc-badge', text: String(rows.length)})
                ].concat(summary).concat(opts.groupMenu ? [el('button', {
                    type: 'button', class: 'ospc-gmenu-btn', disabled: disabled, title: labels.groupMenu || '',
                    'aria-label': (labels.groupMenu || '') + ': ' + group.label, 'aria-haspopup': 'menu',
                    on: {click: (e) => {
                        e.stopPropagation();
                        groupMenu(e.currentTarget, rows.map((c) => c.id));
                    }}
                }, [el('span', {text: labels.groupMenuShort || labels.action || ''}), icon('fa-caret-down')])] : [])));
                if (!open) {
                    return;
                }
                rows.forEach(function (cat) {
                    body.appendChild(el('label', {class: ['ospc-cat-row', selected[cat.id] ? 'is-selected' : ''], title: cat.description || null}, [
                        el('span', {class: 'ospc-cat-name'}, [
                            el('input', {type: 'checkbox', checked: !!selected[cat.id], disabled: disabled,
                                on: {change: (e) => toggleSelect([cat.id], e.target.checked)}}),
                            el('span', {text: cat.label})
                        ])
                    ].concat(columns.map((c) => el('span', {class: ['ospc-cat-col', c.className]}, c.render(cat))))
                        .concat([actionCell(actionOf(cat.id))])));
                });
            });
            if (!body.firstChild) {
                body.appendChild(el('div', {class: 'ospc-cat-empty', text: labels.noMatches || ''}));
            }
            const n = selectedIds().length;
            count.textContent = n ? OSP.fmt(labels.selected, n) : '';
            buttons.forEach((b) => { b.disabled = disabled || n === 0; });
            if (footer) {
                footer.textContent = opts.footer(normalize(value)) || '';
                footer.hidden = !footer.textContent;
            }
        }

        node.style.position = 'relative';
        value = normalize({});
        paint();
        return {
            node: node,
            focusNode: buttons[0],
            get: () => normalize(value),
            set: (v) => {
                value = normalize(v);
                paint();
            },
            setDisabled: (b) => {
                disabled = !!b;
                paint();
            },
            /* e.g. {block: {label: 'Redirect', icon: 'fa-share'}}: relabel an action (buttons, rows, summary) */
            setLabels: function (changes) {
                Object.keys(changes || {}).forEach(function (action) {
                    const change = changes[action];
                    const idx = actions.indexOf(action);
                    if (idx === -1) {
                        return;
                    }
                    labels[action] = change.label || labels[action];
                    look[action].icon = change.icon || look[action].icon;
                    const btn = buttons[idx];
                    util.clear(btn);
                    btn.appendChild(icon(look[action].icon));
                    btn.appendChild(el('span', {text: labels[action]}));
                });
                paint();
            }
        };
    }

    OSP.Categories = {create: create, ACTIONS: ACTIONS};
})(window);
