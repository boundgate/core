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

/**
 * Policies and central SNAT rules use SD-WAN members only through their zone. References made before an interface
 * became a member are listed in a warning with
 * "Use the zone instead" (policies, central SNAT) or "Remove the member from the zone".
 *   OSPolicy.SdwanConflicts.attach(target, {onChanged, i18n})
 * Needs ospolicy_form.js (OSPolicy.util). Shows nothing without conflicts or without the SD-WAN module.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy = window.OSPolicy || {};
    const API = '/api/policy_sdwan/members/';
    const text = {
        title: 'SD-WAN: member interfaces used directly in policies or central SNAT rules',
        help: 'Policies and central SNAT rules use an SD-WAN member only through its zone (incoming and outgoing). These references were made before; they keep working as before until resolved.',
        uses: '%kind %name uses %intf as %field interface, a member of zone %zone.',
        useZone: 'Use the zone instead',
        edit: 'Edit',
        removeMember: 'Remove %intf from the zone',
        confirmZone: 'Replace %intf by the zone %zone in %kind %name? The change is applied right away.',
        confirmRemove: 'Remove %intf from SD-WAN zone %zone? Its traffic is no longer steered by SD-WAN.',
        failed: 'Not changed',
        fields: {srcintf: 'incoming', dstintf: 'outgoing', interface: 'interface'}
    };

    function fill(template, row) {
        return template.replace('%kind', row.kind).replace('%name', row.name || '').replace('%intf', row.interface_label)
            .replace('%zone', row.zone || '').replace('%field', text.fields[row.field] || row.field);
    }

    function confirmDialog(message, ok) {
        BootstrapDialog.confirm({
            title: OSP.i18n && OSP.i18n.confirm || 'SD-WAN', message: message, type: BootstrapDialog.TYPE_WARNING,
            callback: (yes) => { if (yes) { ok(); } }
        });
    }

    function showError(message) {
        BootstrapDialog.alert({title: text.failed, message: message || text.failed, type: BootstrapDialog.TYPE_DANGER});
    }

    OSP.SdwanConflicts = {
        i18n: text,
        attach: function (target, opts) {
            const node = typeof target === 'string' ? document.querySelector(target) : target;
            const o = opts || {};
            Object.assign(text, o.i18n || {});
            if (!node || !OSP.util) {
                return;
            }
            const el = OSP.util.el;
            const icon = OSP.util.icon;
            const changed = () => (typeof o.onChanged === 'function' ? o.onChanged() : window.location.reload());
            $.ajax({url: API + 'conflicts', dataType: 'json', global: false}).done(function (answer) {
                const data = OSP.util.decodeResponse(answer || {});
                const rows = (data && Array.isArray(data.conflicts)) ? data.conflicts : [];
                OSP.util.clear(node);
                if (!rows.length) {
                    node.hidden = true;
                    return;
                }
                node.hidden = false;
                const members = {};
                const items = rows.map(function (row) {
                    if (row.member) {
                        members[row.interface] = row;
                    }
                    return el('li', {class: 'sdw-conflict'}, [
                        el('span', {text: fill(text.uses, row) + ' '}),
                        row.convertible ? el('button', {type: 'button', class: 'btn btn-xs btn-default', on: {click: () => confirmDialog(
                            fill(text.confirmZone, row),
                            () => $.post(API + 'convert_reference', {model: row.model, uuid: row.uuid, field: row.field, interface: row.interface})
                                .done((res) => (res && res.result === 'converted' ? changed() : showError(res && res.message)))
                        )}}, [icon('fa-random'), el('span', {text: ' ' + text.useZone})]) : null,
                        ' ',
                        el('a', {class: 'btn btn-xs btn-default', href: row.url}, [icon('fa-pencil'), el('span', {text: ' ' + text.edit})])
                    ]);
                });
                const removals = Object.keys(members).map((intf) => el('button', {
                    type: 'button', class: 'btn btn-xs btn-default', on: {click: () => confirmDialog(
                        fill(text.confirmRemove, members[intf]),
                        () => $.post('/api/policy_sdwan/members/del_member/' + encodeURIComponent(members[intf].member), {})
                            .done((res) => (res && res.result === 'deleted' ? changed() : showError(res && (res.message || res.result))))
                    )}
                }, [icon('fa-trash-o'), el('span', {text: ' ' + fill(text.removeMember, members[intf])})]));
                node.appendChild(el('div', {class: 'alert alert-warning sdw-conflicts', role: 'status'}, [
                    el('strong', {}, [icon('fa-exclamation-triangle'), ' ', text.title]),
                    el('p', {text: text.help}),
                    el('ul', {}, items),
                    el('div', {class: 'sdw-conflicts-actions'}, removals)
                ]));
            });
        }
    };
})(window, jQuery);
