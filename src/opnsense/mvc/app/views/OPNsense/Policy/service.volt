{#
 # Copyright (c) 2026 Boundgate contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #}

{#
 # Services and service groups: one URL for the lists and the full page editors
 # (#new, #edit=<uuid>, #clone=<uuid>, #new-group, #edit-group=<uuid>, #clone-group=<uuid>, #groups).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_objects.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_pagetabs.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_pagetabs.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_objects.js') }}"></script>

<script>
    $(document).ready(function() {
        const endpoint = '/api/policy/service/';
        const pageUrl = '/ui/policy/service';
        const pendingKey = 'ospolicy.pending.service';  /* earlier versions: "unapplied changes" flag */
        const flashKey = 'ospolicy.flash.service';
        const formService = {{ formDialogService|json_encode }};
        const formGroup = {{ formDialogServiceGroup|json_encode }};
        const portProtocols = ['TCP', 'UDP', 'TCP/UDP'];
        const O = OSPolicy.Objects;
        const L = OSPolicy.List;
        const util = OSPolicy.util;
        const el = util.el;
        const decode = (obj) => { Object.keys(obj).forEach((k) => { obj[k] = util.decodeEntities(String(obj[k])); }); return obj; };

        /* editor layout of the Firewall Policy editor: strings of the (i) help, Info tab, docked picker and info panel */
        OSPolicy.setI18n({
            moreInfo: "{{ lang._('More information') }}",
            settingsTab: "{{ lang._('Settings') }}",
            infoTab: "{{ lang._('Info') }}",
            search: "{{ lang._('Search') }}",
            noMatches: "{{ lang._('No matching entries') }}",
            category: "{{ lang._('Category') }}",
            other: "{{ lang._('Other') }}",
            additionalInfo: "{{ lang._('Additional Information') }}",
            apiPreview: "{{ lang._('API Preview') }}",
            apiPreviewHelp: "{{ lang._('Request sent when this form is saved.') }}",
            copy: "{{ lang._('Copy') }}",
            copied: "{{ lang._('Copied') }}",
            related: "{{ lang._('Related pages') }}"
        });

        OSPolicy.setI18n({
            groupCount: "%s",
            refTitle: "{{ lang._('References of “%s”') }}",
            refNone: "{{ lang._('Not used by any policy, rule or group.') }}",
            refCount: "{{ lang._('Used by %s object(s), click for details') }}",
            refPolicy: "{{ lang._('Firewall Policy') }}",
            refSnat: "{{ lang._('Central SNAT') }}",
            refServiceGroup: "{{ lang._('Service group') }}",
            refLocalIn: "{{ lang._('Local-In Policy') }}",
            refUnavailable: "{{ lang._('References could not be determined.') }}",
            unsaved: "{{ lang._('Unsaved changes') }}",
            discardTitle: "{{ lang._('Discard changes?') }}",
            discardMessage: "{{ lang._('You have unsaved changes. Leave this page and discard them?') }}",
            discard: "{{ lang._('Discard') }}",
            keepEditing: "{{ lang._('Keep editing') }}",
            notFound: "{{ lang._('The requested service does not exist (anymore).') }}",
            showAdvanced: "{{ lang._('Show advanced options') }}",
            hideAdvanced: "{{ lang._('Hide advanced options') }}",
            shortcuts: "{{ lang._('Enter saves, Esc cancels') }}",
            remove: "{{ lang._('Remove') }}",
            selectEntries: "{{ lang._('Select Entries') }}",
            create: "{{ lang._('Create') }}",
            noEntries: "{{ lang._('No entries') }}",
            selected: "{{ lang._('%s selected') }}",
            done: "{{ lang._('Done') }}",
            newService: "{{ lang._('New Service') }}"
        });

        const tr = decode({
            name: "{{ lang._('Name') }}",
            details: "{{ lang._('Details') }}",
            category: "{{ lang._('Category') }}",
            protocol: "{{ lang._('Protocol') }}",
            members: "{{ lang._('Members') }}",
            comments: "{{ lang._('Comments') }}",
            ref: "{{ lang._('Ref.') }}",
            byCategory: "{{ lang._('By Category') }}",
            byName: "{{ lang._('By Name') }}",
            uncategorized: "{{ lang._('Uncategorized') }}",
            any: "{{ lang._('ANY') }}",
            emptyServices: "{{ lang._('No services yet.') }}",
            emptyGroups: "{{ lang._('No service groups yet. Groups combine services, e.g. for web browsing.') }}",
            createService: "{{ lang._('Create New Service') }}",
            createGroup: "{{ lang._('Create New Group') }}",
            titleNew: "{{ lang._('New Service') }}",
            titleEdit: "{{ lang._('Edit Service') }}",
            titleClone: "{{ lang._('Clone Service') }}",
            titleNewGroup: "{{ lang._('New Service Group') }}",
            titleEditGroup: "{{ lang._('Edit Service Group') }}",
            titleCloneGroup: "{{ lang._('Clone Service Group') }}",
            sectionService: "{{ lang._('Service') }}",
            sectionProtocol: "{{ lang._('Protocol Options') }}",
            sectionGroup: "{{ lang._('Service Group') }}",
            dstPorts: "{{ lang._('Destination Port') }}",
            srcPorts: "{{ lang._('Source Port') }}",
            addPort: "{{ lang._('Add port') }}",
            badPort: "{{ lang._('Enter a port (1-65535) or a range, e.g. 8000-8080.') }}",
            services: "{{ lang._('Services') }}",
            policies: "{{ lang._('Firewall Policy') }}",
            centralSnat: "{{ lang._('Central SNAT') }}",
            threatFeeds: "{{ lang._('Threat Feeds') }}",
            ipPoolsPage: "{{ lang._('IP Pools') }}",
            servicesPage: "{{ lang._('Services') }}",
            addressesPage: "{{ lang._('Addresses') }}",
            documentation: "{{ lang._('Documentation') }}",
            whereUsed: "{{ lang._('References') }}",
            builtin: "{{ lang._('Predefined') }}",
            builtinLocked: "{{ lang._('Predefined service: name, protocol and ports can not be changed and it can not be deleted. Category and comments can be edited.') }}",
            deleteRefused: "{{ lang._('Not deleted') }}",
            readonlyTitle: "{{ lang._('Built-in service') }}",
            readonlyText: "{{ lang._('This service is maintained by the firewall: its port follows the management service (System: Settings: Administration), so policies using it keep matching after a port change. It can not be edited or deleted; clone it for a static copy.') }}",
            cloneStatic: "{{ lang._('Clone as static service') }}",
            close: "{{ lang._('Close') }}"
        });

        /* "#groups" / "#services" while the lists are shown: switch the tab */
        const route = O.watchRoute((hash) => {
            $('#maintabs a[href="#' + (hash === 'groups' ? 'groups' : 'services') + '"]').tab('show');
        });
        O.page('#service_page');

        /* Reference-firewall style details: TCP/80 TCP/443, UDP/53, ICMP/Echo Request, IP/50, ANY */
        function details(row) {
            const proto = String(row.protocol || '');
            if (row.readonly === true || row.readonly === '1') {
                /* built-in dynamic service: the port it resolves to now, and where it comes from */
                const dynProto = proto === 'UDP' ? 'UDP' : 'TCP';
                return [dynProto + '/' + (row.dynamic_port || '-'), String(row.dynamic_note || '')];
            }
            const ports = (value) => String(value || '').split(',').map((s) => s.trim()).filter(Boolean);
            if (portProtocols.indexOf(proto) !== -1) {
                const protos = proto === 'TCP/UDP' ? ['TCP', 'UDP'] : [proto];
                const dst = ports(row.dst_ports);
                const src = ports(row.src_ports);
                const srcText = src.length ? ':' + src.join(',') : '';
                const list = [];
                protos.forEach((p) => (dst.length ? dst : ['1-65535']).forEach((port) => list.push(p + '/' + port + srcText)));
                return list;
            }
            if (proto === 'IP') {
                return [row.ipproto !== '' && row.ipproto !== undefined ? 'IP/' + row.ipproto : tr.any];
            }
            if (proto === 'ICMP' || proto === 'ICMPv6') {
                return [row.icmptype ? proto + '/' + L.plainText(row['%icmptype'] || row.icmptype) : proto + '/' + tr.any];
            }
            return [proto];
        }

        if (route.mode === 'list') {
            document.getElementById('service_editor').hidden = true;
            buildLists();
        } else {
            document.getElementById('service_lists').hidden = true;
            buildEditor(route);
        }

        /* ---------------------------------------------------------------------------- */
        /* lists                                                                         */
        /* ---------------------------------------------------------------------------- */

        function buildLists() {
            const lists = {};
            const refsT = OSPolicy.Refs.tracker('service', (r) => r.uuid, (r) => String(r.name));
            const byName = (rows) => (rows || []).sort((x, y) => String(x.name).localeCompare(String(y.name), undefined, {sensitivity: 'base'}));
            const withRefs = (promise) => refsT.load(promise);
            const refColumn = refsT.column({title: tr.ref});
            /* changes are applied on save (AutoApplyTrait): toast, or a banner with "Retry" when that failed */
            sessionStorage.removeItem(pendingKey);
            const autoApply = OSPolicy.AutoApply.attach('#service_lists', {
                retryUrl: endpoint + 'apply',
                statusUrl: '/api/policy/policy/apply_status',
                flashKey: flashKey
            });
            const isReadonly = (row) => row && (row.readonly === true || row.readonly === '1');
            const isBuiltin = (row) => row && (row.builtin === true || row.builtin === '1' || isReadonly(row));
            /* the API refuses predefined and referenced objects: one summary of what was not deleted */
            const reportRefused = (results) => {
                const msgs = (results || []).filter((r) => r && r.ok && r.data && r.data.result === 'failed')
                    .map((r) => String(r.data.message || (r.data.validations && r.data.validations['service.name']) || ''))
                    .filter(Boolean);
                if (msgs.length) {
                    BootstrapDialog.alert({title: tr.deleteRefused, type: BootstrapDialog.TYPE_WARNING,
                        message: $(el('ul', {}, msgs.map((m) => el('li', {text: m}))))});
                }
                return results;
            };
            function readonlyInfo(row) {
                BootstrapDialog.show({
                    title: tr.readonlyTitle + ': ' + String(row.name),
                    message: $(el('div', {}, [el('p', {text: tr.readonlyText}), el('p', {}, el('strong', {text: details(row).join(' · ')}))])),
                    type: BootstrapDialog.TYPE_INFO,
                    buttons: [
                        {label: tr.cloneStatic, action: (d) => { d.close(); O.go('clone', '', row.uuid); }},
                        {label: tr.close, cssClass: 'btn-primary', action: (d) => d.close()}
                    ]
                });
            }
            const crud = (kind) => ({
                create: () => O.go('new', kind),
                edit: (row) => (isReadonly(row) ? readonlyInfo(row) : O.go('edit', kind, row.uuid)),
                clone: (row) => O.go('clone', kind, row.uuid),
                remove: (rows) => autoApply.batch(rows.filter((row) => !isBuiltin(row)),
                    (row, d) => L.api.post(OSPolicy.AutoApply.defer(endpoint + 'del_' + (kind || 'service') + '/' + encodeURIComponent(row.uuid), d)))
                    .then(reportRefused)
            });

            const builders = {
                service: () => new O.List('#service_list', {
                    id: 'service',
                    load: () => withRefs(L.api.search(endpoint + 'search_service').then((rows) => byName(rows).sort((x, y) =>
                        String(x.category || '￿').localeCompare(String(y.category || '￿'))))),
                    columns: [
                        {
                            id: 'name', title: tr.name, minWidth: 140, grow: 1.5, fixed: true,
                            render: (r) => {
                                const cell = O.nameCell(String(r.name), isBuiltin(r) ? 'fa-lock' : 'fa-plug', [r.name, details(r).join(' ')].join('\n'));
                                if (isBuiltin(r)) {
                                    cell.appendChild(el('span', {class: 'label label-default', style: {marginLeft: '6px'}, text: tr.builtin}));
                                }
                                return cell;
                            },
                            text: (r) => String(r.name)
                        },
                        {id: 'details', title: tr.details, minWidth: 150, grow: 2, priority: 1, render: (r) => O.lines(details(r), 4), text: (r) => details(r).join(' ')},
                        {id: 'category', title: tr.category, minWidth: 110, grow: 1, priority: 3, text: (r) => String(r.category || '')},
                        {id: 'protocol', title: tr.protocol, minWidth: 90, grow: 1, priority: 4, text: (r) => String(r.protocol || '')},
                        {id: 'description', title: tr.comments, minWidth: 160, grow: 2, priority: 3, text: (r) => L.plainText(r.description || '')},
                        refColumn
                    ],
                    views: [
                        {id: 'category', label: tr.byCategory, groupBy: (r) => r.category || '', groupLabel: (key) => key || tr.uncategorized},
                        {id: 'name', label: tr.byName}
                    ],
                    defaultView: 'category',
                    isDisabled: () => false,
                    canRemove: (r) => !isBuiltin(r),
                    removeBlocked: refsT.removeBlocked,
                    onRemoveBlocked: refsT.onRemoveBlocked,
                    actions: crud(''),
                    empty: {text: tr.emptyServices, createLabel: tr.createService}
                }),
                group: () => new O.List('#group_list', {
                    id: 'service_group',
                    load: () => withRefs(L.api.search(endpoint + 'search_group').then(byName)),
                    columns: [
                        {
                            id: 'name', title: tr.name, minWidth: 140, grow: 1, fixed: true,
                            render: (r) => O.nameCell(String(r.name), 'fa-folder-o'), text: (r) => String(r.name)
                        },
                        {
                            id: 'members', title: tr.members, minWidth: 200, grow: 3, priority: 1,
                            render: (r) => O.lines(L.pairs(r, 'members').map((m) => m.label), 6),
                            text: (r) => L.pairs(r, 'members').map((m) => m.label).join(', ')
                        },
                        {id: 'description', title: tr.comments, minWidth: 160, grow: 2, priority: 3, text: (r) => L.plainText(r.description || '')},
                        refColumn
                    ],
                    isDisabled: () => false,
                    removeBlocked: refsT.removeBlocked,
                    onRemoveBlocked: refsT.onRemoveBlocked,
                    actions: crud('group'),
                    empty: {text: tr.emptyGroups, createLabel: tr.createGroup}
                })
            };

            /* Tabulator measures its container: build a list when its tab is shown first */
            function show(kind) {
                if (!lists[kind]) {
                    lists[kind] = builders[kind]();
                    lists[kind].reload();
                } else {
                    lists[kind].redraw();
                }
            }

            $('#maintabs a').on('shown.bs.tab', function(e) {
                history.replaceState(null, '', e.target.hash === '#groups' ? '#groups' : pageUrl);
                show(e.target.hash === '#groups' ? 'group' : 'service');
            });
            if (window.location.hash === '#groups') {
                $('#maintabs a[href="#groups"]').tab('show');
            } else {
                show('service');
            }
        }

        /* ---------------------------------------------------------------------------- */
        /* full page editors                                                             */
        /* ---------------------------------------------------------------------------- */

        function buildEditor(rt) {
            O.formUi();
            const group = rt.kind === 'group';
            const portItem = (v) => (OSPolicy.util.isPortRange(v) ? '' : tr.badPort);
            const sections = group ? [
                {
                    id: 'group', title: '', fields: [
                        {id: 'name', type: 'text', required: true, maxlength: 32, label: tr.name},
                        {
                            id: 'members', type: 'picker', required: true, label: tr.members,
                            picker: {sources: [OSPolicy.Picker.presets.services({label: tr.services, type: 'service'})]}
                        },
                        {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                    ]
                }
            ] : [
                {
                    id: 'service', title: '', fields: [
                        {id: 'name', type: 'text', required: true, maxlength: 32, label: tr.name},
                        {id: 'category', type: 'text', label: tr.category, maxlength: 64},
                        {id: 'description', type: 'text', label: tr.comments, maxlength: 255}
                    ]
                },
                {
                    id: 'protocol', title: tr.sectionProtocol, fields: [
                        {id: 'protocol', type: 'toggle', label: tr.protocol},
                        /* port lists one per row (shared multitext field), stored comma separated */
                        {id: 'dst_ports', type: 'multitext', label: tr.dstPorts, addLabel: tr.addPort, validateItem: portItem,
                            visibleWhen: {field: 'protocol', is: portProtocols}, clearWhenHidden: true},
                        {id: 'src_ports', type: 'multitext', label: tr.srcPorts, addLabel: tr.addPort, validateItem: portItem,
                            advanced: true, visibleWhen: {field: 'protocol', is: portProtocols}, clearWhenHidden: true},
                        {id: 'icmptype', type: 'select', visibleWhen: {field: 'protocol', is: ['ICMP', 'ICMPv6']}, clearWhenHidden: true},
                        {id: 'ipproto', type: 'text', visibleWhen: {field: 'protocol', is: 'IP'}, clearWhenHidden: true}
                    ]
                }
            ];

            function renderAside(frm, node) {
                const uuid = frm.uuid;
                const kind = group ? 'group' : 'service';
                return O.infoAside(frm, node, {
                    apiUrl: (f) => (f.isNew ? endpoint + 'add_' + kind : endpoint + 'set_' + kind + '/' + f.uuid),
                    blocks: [frm.isNew ? null : OSPolicy.Refs.block('service', uuid)],
                    links: [
                        {href: '/ui/policy/policy', icon: 'fa-shield', text: tr.policies},
                        {href: '/ui/policy/central_snat', icon: 'fa-exchange', text: tr.centralSnat},
                        {href: '/ui/policy/address', icon: 'fa-list-alt', text: tr.addressesPage}
                    ]
                });
            }

            const form = new OSPolicy.Form('#service_editor', {
                modelKey: group ? 'group' : 'service',
                getUrl: endpoint + (group ? 'get_group/' : 'get_service/'),
                addUrl: endpoint + (group ? 'add_group' : 'add_service'),
                setUrl: endpoint + (group ? 'set_group/' : 'set_service/'),
                uuid: rt.mode === 'edit' ? rt.uuid : '',
                clone: rt.mode === 'clone' ? rt.uuid : '',
                formXml: group ? formGroup : formService,
                sections: sections,
                returnUrl: pageUrl + (group ? '#groups' : ''),
                onSaved: (data, f) => {
                    OSPolicy.AutoApply.flash(flashKey, data);
                    f.leave();
                },
                title: (f) => (group
                    ? (f.clone ? tr.titleCloneGroup : (f.isNew ? tr.titleNewGroup : tr.titleEditGroup))
                    : (f.clone ? tr.titleClone : (f.isNew ? tr.titleNew : tr.titleEdit))),
                subtitle: (f) => (!f.isNew && f.record ? String(f.record.name || '') : ''),
                aside: renderAside,
                onLoaded: function(f) {
                    O.compactHelp(f);
                    if (group) {
                        return;
                    }
                    const locked = f.record && Array.isArray(f.record.builtin_locked) && !f.clone ? f.record.builtin_locked : null;
                    if (locked) {
                        /* predefined: definition fixed (the API refuses changes), dynamic ones entirely */
                        const all = f.record.readonly === true;
                        Object.keys(f.fieldset.widgets).forEach((id) => {
                            const w = f.fieldset.widgets[id];
                            if ((all || locked.indexOf(id) !== -1) && w && typeof w.setDisabled === 'function') {
                                w.setDisabled(true);
                            }
                        });
                        const host = f.fieldset.root || document.getElementById('service_editor');
                        host.insertBefore(el('div', {class: 'alert alert-info', role: 'note'}, [
                            el('i', {class: 'fa fa-lock'}), ' ',
                            el('span', {text: all ? tr.readonlyText + (f.record.dynamic_note ? ' (' + f.record.dynamic_note + ')' : '') : tr.builtinLocked})
                        ]), host.firstChild);
                    }
                    /* suggest the existing categories */
                    const input = f.fieldset.widgets.category && f.fieldset.widgets.category.focusNode;
                    if (!input) {
                        return;
                    }
                    const datalist = el('datalist', {id: 'ospo_service_categories'});
                    input.setAttribute('list', datalist.id);
                    input.parentNode.appendChild(datalist);
                    L.api.search(endpoint + 'search_service', true).then(function(rows) {
                        const seen = {};
                        (rows || []).forEach(function(row) {
                            const cat = String(row.category || '');
                            if (cat && !seen[cat]) {
                                seen[cat] = true;
                                datalist.appendChild(el('option', {value: cat}));
                            }
                        });
                    });
                }
            });
            form.load();
        }
    });
</script>

<div class="content-box ospl-page" id="service_page">
    <div id="service_lists">
        <ul class="ospl-pagetabs" id="maintabs">
            <li class="active"><a data-toggle="tab" href="#services">{{ lang._('Service') }}</a></li>
            <li><a data-toggle="tab" href="#groups">{{ lang._('Service Group') }}</a></li>
        </ul>
        <div class="tab-content">
            <div id="services" class="tab-pane fade in active">
                <div id="service_list"></div>
            </div>
            <div id="groups" class="tab-pane fade">
                <div id="group_list"></div>
            </div>
        </div>
    </div>
    <div id="service_editor"></div>
</div>
