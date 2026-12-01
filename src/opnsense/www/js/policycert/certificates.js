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
 * System > Certificates: the whole trust store on one page (the stock System > Trust section is merged into it),
 * grouped like the reference firewall: Local CA Certificate, Local Certificate (incl. signing requests), Remote
 * CA Certificate, Remote Certificate (no private key), Certificate Revocation List; plus Let's Encrypt
 * certificates (ACME, engine os-acme-client):
 *   Create/Import   Certificate (reference style wizard: Let's Encrypt, generate, import), Generate CSR, Sign CSR,
 *                   CA Certificate (root, intermediate, import), Remote Certificate, CRL (trust.js)
 *   Edit            ACME certificates in the wizard; trust store entries: rename, signed certificate of a CSR,
 *                   CRL editor
 *   Details         reference style details panel (trust.js), Renew now / Reissue, Revoke, Use for admin GUI
 *   Download        PEM, chain, private key, PKCS#12
 *   Settings        trust settings (stock) and ACME settings (interface, e-mail, CA, renewal window)
 * Delete is refused while an entry is referenced (Ref. column, shared "where used" index).
 * Translations: OSPolicy.PolicyCert.i18n (set by the view before this file is loaded).
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const clear = util.clear;
    const append = util.append;
    const L = OSP.List;
    const API = '/api/policy_cert/certificates/';
    const PC = OSP.PolicyCert = OSP.PolicyCert || {};
    const t = PC.i18n || {};
    const tr = (key) => (t[key] !== undefined ? t[key] : key);
    const fmt = (key, ...vals) => vals.reduce((s, v) => s.replace('%s', String(v)), tr(key));

    let state = {rows: [], settings: {}, running: null, gui_refid: ''};
    let providers = null;
    let list = null;
    let pollTimer = null;
    /* keep polling for a while after a request was started (configd starts it in the background) */
    let pollUntil = 0;
    const watchers = [];

    function toast(text, type) {
        if (OSP.AutoApply && OSP.AutoApply.toast) {
            OSP.AutoApply.toast(text, type);
        }
    }

    function pad(n) {
        return String(n).padStart(2, '0');
    }

    /* reference style: 2026/11/29 03:14:46 */
    function fmtDate(ts, time) {
        if (!ts) {
            return '';
        }
        const d = new Date(ts * 1000);
        const day = d.getFullYear() + '/' + pad(d.getMonth() + 1) + '/' + pad(d.getDate());
        return time === false ? day : day + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()) + ':' + pad(d.getSeconds());
    }

    const SOURCES = {
        acme: ['fa-lock', 'srcAcme', 'opc-chip--acme'],
        acme_staging: ['fa-flask', 'srcAcmeStaging', 'opc-chip--staging'],
        self_signed: ['fa-pencil-square-o', 'srcSelfSigned', ''],
        internal: ['fa-sitemap', 'srcInternal', ''],
        internal_ca: ['fa-university', 'srcInternalCa', ''],
        imported: ['fa-download', 'srcImported', ''],
        csr: ['fa-paper-plane-o', 'srcCsr', ''],
        external: ['fa-puzzle-piece', 'srcExternal', '']
    };

    function sourceChip(row) {
        const s = SOURCES[row.source] || SOURCES.imported;
        return el('span', {class: ['opc-chip', s[2]]}, [icon(s[0]), el('span', {text: tr(s[1])})]);
    }

    const STATES = {
        valid: ['fa-check-circle', 'ok', 'stValid'],
        expiring: ['fa-exclamation-triangle', 'warn', 'stExpiring'],
        expired: ['fa-times-circle', 'bad', 'stExpired'],
        invalid: ['fa-times-circle', 'bad', 'stInvalid'],
        pending: ['fa-hourglass-half', 'info', 'stPending'],
        running: ['fa-refresh fa-spin', 'run', 'stRunning'],
        failed: ['fa-times-circle', 'bad', 'stFailed'],
        disabled: ['fa-minus-circle', 'off', 'stDisabled'],
        csr: ['fa-hourglass-half', 'info', 'stCsr']
    };

    function stateText(row) {
        if (row.state === 'expiring' && row.days_left !== null) {
            return fmt('stExpiringIn', Math.max(0, row.days_left));
        }
        return tr((STATES[row.state] || STATES.invalid)[2]);
    }

    function stateChip(row) {
        const st = STATES[row.state] || STATES.invalid;
        const res = row.acme && row.acme.result;
        const title = row.state === 'failed' && res ? res.message : (row.expires ? fmt('expiresOn', fmtDate(row.expires)) : '');
        return el('span', {class: ['opc-status', 'opc-status--' + st[1]], title: title || undefined}, [
            icon(st[0]), el('span', {text: stateText(row)})
        ]);
    }

    const USE_ICONS = {gui: 'fa-desktop', dns: 'fa-tags', inspection: 'fa-search', vpn: 'fa-lock', ipsec: 'fa-exchange', portal: 'fa-sign-in'};

    function usedBy(row) {
        const items = (row.used_by || []).map((u) => el('span', {class: 'opc-chip opc-chip--use'}, [icon(USE_ICONS[u[0]] || 'fa-link'), el('span', {text: u[1]})]));
        if (row.acme && row.acme.use_gui && !(row.used_by || []).some((u) => u[0] === 'gui')) {
            items.push(el('span', {class: 'opc-chip opc-chip--pending', title: tr('guiPendingHelp')}, [icon('fa-desktop'), el('span', {text: tr('guiPending')})]));
        }
        return items.length ? el('span', {class: 'opc-chips'}, items) : el('span', {class: 'opc-muted', text: '—'});
    }

    /* reference style: the subject DN ("C = US, ST = ..., CN = ...") */
    function subjectText(row) {
        if (row.subject) {
            return row.subject.split(', ').map((p) => p.replace('=', ' = ')).join(', ');
        }
        return row.cn || '';
    }

    function renewalText(row) {
        const a = row.acme;
        if (!a) {
            return '';
        }
        if (!a.enabled) {
            return tr('stDisabled');
        }
        if (!a.auto_renew) {
            return tr('renewOff');
        }
        return a.next_renewal ? fmt('renewOn', fmtDate(a.next_renewal, false)) : tr('renewAuto');
    }

    const GROUPS = {
        local_ca: 'groupLocalCa', local_cert: 'groupCert', remote_ca: 'groupRemoteCa', remote_cert: 'groupRemoteCert', crl: 'groupCrl'
    };

    function groupLabel(group) {
        return GROUPS[group] ? tr(GROUPS[group]) : group;
    }

    /* label of a row's type (details subtitle) */
    function kindLabel(row) {
        if (typeof row === 'string') {
            return groupLabel(row === 'cert' ? 'local_cert' : row);
        }
        return row.kind === 'csr' ? tr('kindCsr') : groupLabel(row.group || row.kind);
    }

    function rowIcon(row) {
        switch (row.kind) {
            case 'local_ca':
                return 'fa-university';
            case 'remote_ca':
                return 'fa-shield';
            case 'csr':
                return 'fa-paper-plane-o';
            case 'crl':
                return 'fa-ban';
            default:
                return row.acme ? 'fa-lock' : (row.group === 'remote_cert' ? 'fa-id-card-o' : 'fa-certificate');
        }
    }

    const Trust = () => PC.Trust;

    /* ------------------------------------------------------------------------------------- data */

    const KIND_ORDER = {local_ca: 0, local_cert: 1, remote_ca: 2, remote_cert: 3, crl: 4};

    function load() {
        return L.api.get(API + 'list', {}, true).then((res) => {
            if (!res.ok) {
                return state.rows;
            }
            state = res.data;
            /* the list keys rows by `uuid`; the stock record uuid stays in `model_uuid` for the trust API */
            state.rows = (state.rows || []).map((r) => Object.assign(r, {model_uuid: r.uuid, uuid: r.id, group: r.group || 'local_cert'}));
            state.rows.sort((a, b) => (KIND_ORDER[a.group] - KIND_ORDER[b.group]) || String(a.name).localeCompare(String(b.name)));
            schedulePoll();
            renderNotice();
            watchers.forEach((fn) => fn(state));
            return state.rows;
        });
    }

    function anyRunning() {
        return !!state.running || state.rows.some((r) => r.state === 'running');
    }

    function schedulePoll() {
        window.clearTimeout(pollTimer);
        if (anyRunning() || Date.now() < pollUntil) {
            pollTimer = window.setTimeout(() => list.reload(), 2500);
        }
    }

    function byId(id) {
        return state.rows.find((r) => r.id === id) || null;
    }

    function acmeRowByUuid(uuid) {
        return state.rows.find((r) => r.acme && r.acme.uuid === uuid) || null;
    }

    /* notice above the list: ACME client missing / no e-mail yet */
    function renderNotice() {
        const box = document.getElementById('opc_notice');
        if (!box) {
            return;
        }
        clear(box);
        const s = state.settings || {};
        if (s.installed === false) {
            box.appendChild(el('div', {class: 'alert alert-warning opc-alert'}, [icon('fa-exclamation-triangle'), ' ', tr('notInstalled')]));
        } else {
            /* the ACME settings live in System > Settings (section ACME / Let's Encrypt) */
            box.appendChild(el('div', {class: 'opc-acme-link'}, [icon('fa-cog'), ' ', el('span', {text: tr('acmeSettingsAt') + ' '}),
                el('a', {href: ACME_SETTINGS_URL, text: tr('acmeSettingsPage')})]));
        }
    }

    /*
     * renewal line above the list: last / next run of the scheduled renewal check (the "acme" item of the update
     * scheduler, not listed under Security Updates) and a button to check now. Hidden without the updates module
     * or its privilege.
     */
    function renderRenewal() {
        const notice = document.getElementById('opc_notice');
        if (!notice || !state.rows.some((r) => r.acme)) {
            return;
        }
        $.ajax({url: '/api/policy_updates/items/details/acme', dataType: 'json', cache: false}).done((raw) => {
            const res = util.decodeResponse ? util.decodeResponse(raw) : raw;
            if (!res || res.status !== 'ok') {
                return;
            }
            const row = res.row || {};
            let box = document.getElementById('opc_renewal');
            if (!box) {
                box = el('div', {id: 'opc_renewal', class: 'opc-renewal'});
                notice.parentNode.insertBefore(box, notice.nextSibling);
            }
            const parts = [row.last_check ? fmt('renewLast', fmtDate(row.last_check)) : tr('renewNever')];
            if (row.next) {
                parts.push(fmt('renewNext', fmtDate(row.next)));
            }
            const busy = !!row.activity;
            const btn = el('button', {type: 'button', class: 'btn btn-default btn-xs', disabled: busy, on: {click: () => {
                btn.disabled = true;
                $.ajax({url: '/api/policy_updates/items/run', type: 'POST', dataType: 'json', contentType: 'application/json',
                    data: JSON.stringify({ids: 'acme'})}).always(() => {
                    toast(tr('renewQueued'));
                    window.setTimeout(() => list.reload().then(renderRenewal), 8000);
                });
            }}}, [icon(busy ? 'fa-refresh fa-spin' : 'fa-refresh'), ' ', tr('renewDueNow')]);
            clear(box);
            box.appendChild(el('span', {class: 'opc-renewal-text'}, [icon('fa-clock-o'), ' ', el('strong', {text: tr('renewStatus') + ': '}),
                el('span', {text: parts.join(', ')}), row.error ? el('span', {class: 'text-danger', text: ' (' + row.error + ')'}) : null]));
            box.appendChild(btn);
        });
    }

    /* --------------------------------------------------------------------------------- dialogs */

    function errorBox() {
        return el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
    }

    function showError(box, title, messages) {
        clear(box);
        box.appendChild(el('strong', {text: title}));
        (messages || []).forEach((m) => box.appendChild(el('div', {text: m})));
        box.hidden = false;
    }

    function ifaceLabels(keys) {
        const opts = (state.settings && state.settings.interface_options) || [];
        return (keys || []).map((k) => (opts.find((o) => o.value === k) || {label: k}).label);
    }

    function caLabel(ca) {
        return ca === 'letsencrypt_test' ? tr('caStaging') : tr('caProduction');
    }

    function loadProviders() {
        if (providers) {
            return Promise.resolve(providers);
        }
        return L.api.get(API + 'providers').then((res) => {
            providers = res.ok ? res.data.providers || [] : [];
            return providers;
        });
    }

    /* ---------- ACME settings: System > Settings, section ACME / Let's Encrypt ---------- */

    const ACME_SETTINGS_URL = '/ui/policy/system_settings#acme';

    function openSettings() {
        window.location.href = ACME_SETTINGS_URL;
    }

    /* ---------- Create Certificate: steps ---------- */

    const STEPS = ['stepMethod', 'stepDetails', 'stepCreate', 'stepReview'];

    function stepper(current) {
        return el('ol', {class: 'opc-steps', 'aria-label': tr('progress')}, STEPS.map((key, i) => el('li', {
            class: ['opc-step', i < current ? 'is-done' : '', i === current ? 'is-current' : ''],
            'aria-current': i === current ? 'step' : undefined
        }, [el('span', {class: 'opc-step-dot'}, i < current ? icon('fa-check') : el('span', {text: String(i + 1)})),
            el('span', {class: 'opc-step-label', text: tr(key)})])));
    }

    function methodSection(iconCls, title, text, button) {
        return el('section', {class: 'opc-method'}, [
            el('h4', {class: 'opc-method-title'}, [icon(iconCls), el('span', {text: title})]),
            el('div', {class: 'opc-method-body'}, [el('p', {text: text}), button])
        ]);
    }

    /**
     * the Create / Edit slide-out
     * @param {object|null} record ACME certificate values (edit), null for a new certificate
     */
    function openWizard(record) {
        const editing = !!record;
        const body = el('div', {class: 'opc-wizard'});
        const foot = el('div', {class: 'opc-wizard-foot'});
        const layer = OSP.Slideout.open({
            title: record && record._run ? tr('renewTitle') : (editing ? tr('editTitle') : tr('createTitle')),
            subtitle: editing ? (record.domains || [])[0] : '',
            size: 'wide',
            body: body,
            footer: [foot],
            onClose: () => { watchers.splice(watchers.indexOf(watch), 1); },
            onKey: (e) => {
                if (e.key === 'Enter' && e.target && e.target.tagName === 'INPUT' && e.target.type !== 'checkbox' &&
                    layer.panel.contains(e.target) && current === 1) {
                    submit();
                    return true;
                }
                return false;
            }
        });
        layer.panel.classList.add('opc-wizard-panel');
        let current = 0;
        let fs = null;
        let uuid = editing ? record.uuid : null;
        /* start time of the result shown before the request, a newer one is the outcome of this request */
        let baseline = 0;
        const resultStarted = () => {
            const row = uuid ? acmeRowByUuid(uuid) : null;
            return row && row.acme && row.acme.result ? Number(row.acme.result.started || 0) : 0;
        };
        const watch = (st) => {
            if (current === 2) {
                paintProgress(st);
            }
        };
        watchers.push(watch);

        function frame(index, content, buttons) {
            current = index;
            clear(body);
            append(body, [stepper(index), el('div', {class: 'opc-wizard-page'}, content)]);
            clear(foot);
            append(foot, buttons);
        }

        function btn(cls, text, onClick, iconCls) {
            return el('button', {type: 'button', class: 'btn ' + cls, on: {click: onClick}}, [iconCls ? icon(iconCls) : null, el('span', {text: text})]);
        }

        /* step 1 */
        function chooseMethod() {
            const s = state.settings || {};
            frame(0, [
                s.installed === false ? el('div', {class: 'alert alert-warning'}, tr('notInstalled')) : null,
                methodSection('fa-magic', tr('autoProvision'), tr('autoProvisionText'),
                    btn('btn-primary', tr('useLetsEncrypt'), () => details(), null)),
                methodSection('fa-certificate', tr('generateNew'), tr('generateNewText'),
                    btn('btn-default', tr('generateCert'), () => { layer.close(); Trust().createCert(); }, null)),
                methodSection('fa-upload', tr('importCert'), tr('importCertText'),
                    btn('btn-default', tr('importCertBtn'), () => { layer.close(); Trust().importCert(false); }, null)),
                methodSection('fa-university', tr('caCerts'), tr('caCertsText'),
                    btn('btn-default', tr('caCertsBtn'), () => { layer.close(); Trust().createCa(); }, null))
            ], [btn('btn-default', tr('cancel'), () => layer.close())]);
            if (s.installed === false) {
                body.querySelector('.opc-method .btn-primary').disabled = true;
            }
        }

        /* step 2 */
        const alertNode = errorBox();
        function details() {
            loadProviders().then((list) => buildDetails(list));
        }

        function providerFields(p) {
            return (p && p.fields) || [];
        }

        function buildDetails(plist) {
            const s = state.settings || {};
            const values = fs ? fs.values : null;
            const creds = (record && record.credentials) || {};
            const secretSet = (record && record.secret_set) || {};
            const base = [
                {id: 'info', type: 'static', local: true, label: '', noLabel: true,
                    render: () => el('div', {class: 'alert alert-info opc-inline-alert opc-intro'}, [icon('fa-info-circle'), ' ',
                        fmt('introText', caLabel(s.ca)), ' ',
                        el('a', {href: 'https://letsencrypt.org/', target: '_blank', rel: 'noopener noreferrer', text: 'letsencrypt.org'})])},
                {id: 'staging', type: 'static', local: true, label: '', noLabel: true, visibleWhen: () => s.ca === 'letsencrypt_test',
                    render: () => el('div', {class: 'alert alert-warning opc-inline-alert'}, [icon('fa-flask'), ' ', tr('stagingActive'), ' ',
                        el('a', {href: ACME_SETTINGS_URL, text: tr('acmeSettings')})])},
                {id: 'name', type: 'text', label: tr('certName'), hint: tr('certNameHint'), maxlength: 120},
                {id: 'domains', type: 'textarea', label: tr('domains'), required: true, rows: 3, hint: tr('domainsHint'), help: tr('domainsHelp')},
                {id: 'email', type: 'text', inputType: 'email', label: tr('email'), hint: tr('emailHint'), help: tr('emailHelp')},
                {id: 'challenge', type: 'toggle', label: tr('challenge'), help: tr('challengeHelp'), options: [
                    {value: 'http01', label: 'HTTP-01', icon: 'fa-globe'},
                    {value: 'dns01', label: 'DNS-01', icon: 'fa-tags'}
                ]},
                {id: 'httpnote', type: 'static', local: true, label: '', noLabel: true, visibleWhen: {field: 'challenge', is: 'http01'},
                    render: () => {
                        const ifs = ifaceLabels(s.interfaces);
                        return el('div', {class: ['alert', ifs.length ? 'alert-info' : 'alert-warning', 'opc-inline-alert']}, [
                            icon(ifs.length ? 'fa-info-circle' : 'fa-exclamation-triangle'), ' ',
                            ifs.length ? fmt('httpNote', ifs.join(', ')) : tr('httpNoIface'), ' ',
                            el('a', {href: '#', text: tr('acmeSettings'), on: {click: (e) => { e.preventDefault(); openSettings(); }}})
                        ]);
                    }},
                {id: 'provider', type: 'select', label: tr('dnsProvider'), required: true, visibleWhen: {field: 'challenge', is: 'dns01'},
                    options: [{value: '', label: tr('selectProvider')}].concat(plist.map((p) => ({value: p.id, label: p.label}))),
                    onChange: () => rebuildCreds()},
                {id: 'creds', type: 'static', local: true, label: tr('dnsCredentials'), visibleWhen: {field: 'challenge', is: 'dns01'},
                    className: 'opc-row-creds', render: () => credsNode},
                {id: 'dns_sleep', type: 'number', label: tr('dnsSleep'), help: tr('dnsSleepHelp'), hint: '0',
                    visibleWhen: {field: 'challenge', is: 'dns01'}},
                {id: 'key_type', type: 'select', label: tr('keyType'), help: tr('keyTypeHelp'), options: [
                    {value: 'key_ec256', label: 'ECDSA P-256 (' + tr('recommended') + ')'},
                    {value: 'key_ec384', label: 'ECDSA P-384'},
                    {value: 'key_2048', label: 'RSA 2048'},
                    {value: 'key_3072', label: 'RSA 3072'},
                    {value: 'key_4096', label: 'RSA 4096'}
                ]},
                {id: 'auto_renew', type: 'switch', label: tr('autoRenew'), help: fmt('autoRenewHelp', s.renew_days || 30), onLabel: tr('on'), offLabel: tr('off')},
                {id: 'use_gui', type: 'switch', label: tr('useGui'), help: tr('useGuiHelp'), onLabel: tr('on'), offLabel: tr('off')},
                {id: 'tos', type: 'static', local: true, label: '', noLabel: true, visibleWhen: () => !editing,
                    render: () => el('div', {class: 'alert alert-warning opc-inline-alert'}, [icon('fa-exclamation-triangle'), ' ',
                        tr('tosText'), ' ', el('a', {href: 'https://letsencrypt.org/repository/', target: '_blank', rel: 'noopener noreferrer', text: tr('tosLink')}), '.'])}
            ];
            const credsNode = el('div', {class: 'opc-creds'});
            const credFs = {fs: null};
            function rebuildCreds() {
                clear(credsNode);
                const p = plist.find((x) => x.id === fs.get('provider'));
                const fields = providerFields(p).map((f) => {
                    if (f.type === 'header') {
                        return {id: '_h' + Math.random().toString(36).slice(2), type: 'static', local: true, label: '', noLabel: true,
                            render: () => el('div', {class: 'opc-cred-head', text: f.label})};
                    }
                    if (f.type === 'info') {
                        return {id: '_i' + Math.random().toString(36).slice(2), type: 'static', local: true, label: '', noLabel: true,
                            render: () => el('div', {class: 'opc-muted', text: f.help || f.label})};
                    }
                    const spec = {id: f.id, label: f.label, help: f.help || undefined};
                    if (f.type === 'password') {
                        Object.assign(spec, {type: 'text', inputType: 'password',
                            hint: secretSet[f.id] && record && record.provider === (p && p.id) ? tr('secretKept') : ''});
                    } else if (f.type === 'select') {
                        Object.assign(spec, {type: 'select', options: f.options || []});
                    } else if (f.type === 'switch') {
                        Object.assign(spec, {type: 'switch', onLabel: tr('on'), offLabel: tr('off')});
                    } else if (f.type === 'textarea') {
                        Object.assign(spec, {type: 'textarea', rows: 3});
                    } else {
                        spec.type = 'text';
                    }
                    return spec;
                });
                if (!p) {
                    credsNode.appendChild(el('div', {class: 'opc-muted', text: tr('selectProviderFirst')}));
                    credFs.fs = null;
                    return;
                }
                if (!fields.length) {
                    credsNode.appendChild(el('div', {class: 'opc-muted', text: tr('noCredentials')}));
                }
                credFs.fs = new OSP.FieldSet(fields);
                credFs.fs.setRecord(record && record.provider === p.id ? creds : {});
                const box = el('div', {class: 'osp-rows osp-rows--compact opc-creds-rows'});
                credFs.fs.fields.forEach((f) => box.appendChild(credFs.fs.renderRow(f)));
                credsNode.appendChild(box);
            }
            fs = new OSP.FieldSet(base, {onChange: (id) => {
                if (id === 'challenge') {
                    fs.refreshOptions('provider');
                }
            }});
            const rec = values ? Object.assign({}, values) : (record ? {
                name: record.name, domains: (record.domains || []).join('\n'), challenge: record.challenge, provider: record.provider,
                dns_sleep: record.dns_sleep, key_type: record.key_type, auto_renew: record.auto_renew, use_gui: record.use_gui
            } : {challenge: 'http01', key_type: (state.settings && state.settings.key_type) || 'key_ec256', auto_renew: '1', use_gui: '0', dns_sleep: '0'});
            rec.email = rec.email !== undefined ? rec.email : (s.email || '');
            fs.setRecord(rec);
            const rows = el('div', {class: 'osp-rows'});
            fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
            rebuildCreds();
            fs.updateVisibility();
            if (record && record.unsafe) {
                alertNode.hidden = false;
                clear(alertNode);
                alertNode.appendChild(el('div', {text: tr('unsafeValidation')}));
            }
            if (record && record.gui_in_use) {
                fs.widgets.use_gui.setDisabled(true);
                fs.rows.use_gui.title = tr('guiInUse');
            }
            const form = el('form', {class: 'osp-form', novalidate: true, on: {submit: (e) => { e.preventDefault(); submit(); }}}, rows);
            frame(1, [alertNode, form], editing
                ? [btn('btn-primary', tr('save'), submit, 'fa-check'), btn('btn-default', tr('cancel'), () => layer.close())]
                : [btn('btn-primary', tr('create'), submit, 'fa-check'), btn('btn-default', tr('back'), () => { fs = null; chooseMethod(); }),
                    btn('btn-default', tr('cancel'), () => layer.close())]);
            fs.focusFirst();
            submit.creds = credFs;
        }

        function submit() {
            if (current !== 1 || !fs) {
                return;
            }
            fs.clearErrors();
            alertNode.hidden = true;
            const missing = fs.requiredErrors();
            if (Object.keys(missing).length) {
                fs.showErrors(missing);
                return;
            }
            const v = fs.serialize();
            const payload = {
                name: v.name, domains: v.domains, email: v.email, challenge: v.challenge, provider: v.challenge === 'dns01' ? v.provider : '',
                dns_sleep: v.dns_sleep || '0', key_type: v.key_type, auto_renew: v.auto_renew, use_gui: v.use_gui,
                credentials: submit.creds && submit.creds.fs ? submit.creds.fs.serialize() : {}
            };
            /* editing: request again when what the CA validates or signs changed, or it was never issued */
            let request = !editing;
            if (editing) {
                const norm = (x) => String(x || '').toLowerCase().split(/[\s,;]+/).filter(Boolean).join(',');
                request = norm(payload.domains) !== norm((record.domains || []).join(',')) || payload.challenge !== record.challenge ||
                    payload.key_type !== record.key_type || (payload.challenge === 'dns01' && payload.provider !== record.provider) ||
                    !record.cert_refid;
            }
            const buttons = foot.querySelectorAll('button');
            buttons.forEach((b) => { b.disabled = true; });
            L.api.post(editing ? API + 'set/' + encodeURIComponent(uuid) : API + 'add', {certificate: payload, request: request ? '1' : '0'}).then((res) => {
                buttons.forEach((b) => { b.disabled = false; });
                if (res.ok && res.data.result === 'saved') {
                    uuid = res.data.uuid;
                    if (res.data.requested) {
                        baseline = resultStarted();
                        pollUntil = Date.now() + 30000;
                        state.running = {uuid: uuid, step: 'redirect'};
                        progress();
                        list.reload();
                    } else {
                        layer.close();
                        toast(tr('saved'));
                        list.reload();
                    }
                    return;
                }
                const val = (res.data && res.data.validations) || {};
                const un = fs.showErrors(val);
                if (un.length || !Object.keys(val).length) {
                    showError(alertNode, tr('saveFailed'), un.map((u) => u[0] + ': ' + u[1]));
                }
            });
        }

        /* step 3 */
        const progressNode = el('div', {class: 'opc-progress'});
        function progress() {
            frame(2, [progressNode], [btn('btn-default', tr('runInBackground'), () => layer.close())]);
            paintProgress(state);
        }

        function paintProgress(st) {
            const row = uuid ? acmeRowByUuid(uuid) : null;
            const run = st.running && st.running.uuid === uuid ? st.running : null;
            const http = row ? row.acme.challenge !== 'dns01' : (fs && fs.get('challenge') === 'http01');
            const step = run ? run.step : null;
            const res = row && row.acme ? row.acme.result : null;
            const finished = !run && !!res && Number(res.started || 0) > baseline;
            if (run) {
                pollUntil = Date.now() + 10000;
            }
            clear(progressNode);
            const items = [
                [tr('progressAccount'), run || finished ? 'done' : 'wait'],
                http ? [fmt('progressRedirect', ifaceLabels(st.settings.interfaces).join(', ') || 'WAN'), step === 'redirect' ? 'run' : (step === 'validate' || finished ? 'done' : 'wait')] : null,
                [http ? tr('progressValidateHttp') : tr('progressValidateDns'), step === 'validate' ? 'run' : (finished ? (res.ok ? 'done' : 'fail') : 'wait')],
                http ? [tr('progressClose'), finished ? 'done' : 'wait'] : null,
                [tr('progressImport'), finished ? (res.ok ? 'done' : 'skip') : 'wait']
            ].filter(Boolean);
            progressNode.appendChild(el('h4', {class: 'opc-progress-title', text: tr('requesting')}));
            progressNode.appendChild(el('ul', {class: 'opc-progress-list'}, items.map((it) => el('li', {class: 'opc-progress-item is-' + it[1]}, [
                icon({done: 'fa-check-circle', run: 'fa-refresh fa-spin', fail: 'fa-times-circle', wait: 'fa-circle-o', skip: 'fa-minus-circle'}[it[1]]),
                el('span', {text: it[0]})
            ]))));
            progressNode.appendChild(el('p', {class: 'opc-muted', text: tr('progressHint')}));
            if (finished) {
                window.setTimeout(() => review(row), 600);
            }
        }

        /* step 4 */
        function review(row) {
            if (current !== 2) {
                return;
            }
            const res = row.acme.result || {};
            const ok = !!res.ok;
            frame(3, [
                el('div', {class: ['opc-review', ok ? 'is-ok' : 'is-failed']}, [
                    el('div', {class: 'opc-review-icon'}, icon(ok ? 'fa-check-circle' : 'fa-times-circle')),
                    el('div', {class: 'opc-review-text'}, [
                        el('h4', {text: ok ? tr('reviewOk') : tr('reviewFailed')}),
                        el('p', {class: 'opc-review-msg', text: res.message || ''}),
                        !ok ? el('p', {class: 'opc-muted', text: tr('reviewFailedHelp')}) : null
                    ])
                ]),
                kv([
                    [tr('certName'), row.name],
                    [tr('domains'), (row.acme.domains || []).join(', ')],
                    [tr('ca'), row.acme.ca_label],
                    [tr('challenge'), row.acme.challenge === 'dns01' ? 'DNS-01 ' + row.acme.provider_label : 'HTTP-01'],
                    ok && row.expires ? [tr('expires'), fmtDate(row.expires)] : null
                ]),
                logBlock(res.log)
            ], ok
                ? [btn('btn-primary', tr('close'), () => layer.close(), 'fa-check')]
                : [btn('btn-primary', tr('editAgain'), () => {
                    L.api.get(API + 'get/' + encodeURIComponent(uuid)).then((r) => {
                        if (r.ok && r.data.certificate) {
                            record = r.data.certificate;
                            fs = null;
                            buildDetails(providers || []);
                        }
                    });
                }, 'fa-pencil'), btn('btn-default', tr('retry'), () => { baseline = resultStarted(); renew(uuid, () => progress(), true); }, 'fa-refresh'),
                btn('btn-default', tr('close'), () => layer.close())]);
        }

        if (record && record._run) {
            /* Renew now: straight to the progress, then the review */
            baseline = resultStarted();
            renew(uuid, () => progress(), true);
        } else if (editing) {
            details();
        } else {
            chooseMethod();
        }
    }

    function openRun(row) {
        openWizard({uuid: row.acme.uuid, domains: row.acme.domains, challenge: row.acme.challenge, _run: true});
    }

    function kv(pairs) {
        return el('dl', {class: 'opc-kv'}, pairs.filter((p) => p && p[1] !== null && p[1] !== undefined && p[1] !== '').map((p) =>
            [el('dt', {text: p[0]}), el('dd', {}, p[1] instanceof Node ? p[1] : String(p[1]))]).flat());
    }

    function logBlock(lines) {
        if (!lines || !lines.length) {
            return null;
        }
        const pre = el('pre', {class: 'opc-log', text: lines.join('\n')});
        return el('details', {class: 'opc-log-wrap'}, [el('summary', {text: tr('showLog')}), pre]);
    }

    /* ---------- actions ---------- */

    function renew(uuid, then, quiet) {
        L.api.post(API + 'renew/' + encodeURIComponent(uuid)).then((res) => {
            if (res.ok && res.data.status === 'ok') {
                pollUntil = Date.now() + 30000;
                state.running = {uuid: uuid, step: 'redirect'};
                if (!quiet) {
                    toast(tr('requestStarted'));
                }
                if (then) {
                    then();
                }
                list.reload();
            } else {
                toast((res.data && res.data.message) || tr('requestFailed'), 'danger');
            }
        });
    }

    function useGui(row) {
        const go = () => L.api.post(API + 'use_gui/' + encodeURIComponent(row.acme.uuid)).then((res) => {
            const d = res.data || {};
            toast(d.message || tr('requestFailed'), d.status === 'ok' || d.status === 'pending' ? 'success' : 'danger');
            list.reload();
            if (d.status === 'ok') {
                /* the GUI restarts with the new certificate (or the old one if it failed): reload when it answers again */
                window.setTimeout(() => waitForGui(0), 6000);
            }
        });
        BootstrapDialog.confirm({
            title: tr('useGui'),
            message: row.source === 'acme_staging' ? tr('useGuiConfirmStaging') : tr('useGuiConfirm'),
            type: row.source === 'acme_staging' ? BootstrapDialog.TYPE_WARNING : BootstrapDialog.TYPE_PRIMARY,
            btnCancelLabel: tr('cancel'),
            btnOKLabel: tr('useGui'),
            callback: (yes) => { if (yes) { go(); } }
        });
    }

    function waitForGui(tries) {
        $.ajax({url: API + 'settings', type: 'GET', global: false, timeout: 4000}).done(() => window.location.reload()).fail(() => {
            if (tries < 20) {
                window.setTimeout(() => waitForGui(tries + 1), 3000);
            }
        });
    }

    function openEdit(row) {
        L.api.get(API + 'get/' + encodeURIComponent(row.acme.uuid)).then((res) => {
            if (res.ok && res.data.certificate) {
                openWizard(res.data.certificate);
            }
        });
    }

    /* ACME part of the details panel (trust.js renders the rest) */
    function acmeDetails(row) {
        const a = row.acme;
        if (!a) {
            return null;
        }
        const res = a.result;
        return el('div', {class: 'opc-acme-details'}, [
            res && !res.ok && res.message ? el('div', {class: 'alert alert-danger opc-inline-alert'}, [el('strong', {text: tr('lastRequestFailed') + ' '}), res.message]) : null,
            el('h4', {class: 'opc-section', text: tr('letsEncrypt')}),
            kv([
                [tr('domains'), (a.domains || []).join(', ')],
                [tr('ca'), a.ca_label],
                [tr('email'), a.email],
                [tr('challenge'), a.challenge === 'dns01' ? 'DNS-01 · ' + a.provider_label : 'HTTP-01 · ' + ifaceLabels(state.settings.interfaces).join(', ')],
                [tr('autoRenew'), renewalText(row)],
                [tr('lastRequest'), res ? fmtDate(res.time) + ' · ' + (res.ok ? tr('ok') : tr('stFailed')) + (res.trigger === 'scheduled' ? ' (' + tr('scheduled') + ')' : '') : tr('never')]
            ]),
            logBlock(res && res.log)
        ]);
    }

    /* ACME buttons of the details panel; layerOf() returns the panel (to close it) */
    function acmeFooter(row, layerOf) {
        const a = row.acme;
        const out = [];
        if (!a || OSP.isReadOnly()) {
            return out;
        }
        out.push(el('button', {type: 'button', class: 'btn btn-primary', disabled: !a.enabled || !!a.running, on: {click: () => { layerOf().close(); openRun(row); }}},
            [icon('fa-refresh'), el('span', {text: row.expires ? tr('renewNow') : tr('requestNow')})]));
        out.push(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => { layerOf().close(); openEdit(row); }}},
            [icon('fa-pencil'), el('span', {text: tr('edit')})]));
        if (row.kind === 'cert' && row.has_key && !(row.used_by || []).some((u) => u[0] === 'gui')) {
            out.push(el('button', {type: 'button', class: 'btn btn-default', disabled: row.state === 'expired',
                on: {click: () => { layerOf().close(); useGui(row); }}}, [icon('fa-desktop'), el('span', {text: tr('useGui')})]));
        }
        return out;
    }

    function openDetails(row) {
        return Trust().details(row);
    }

    /* Renew: ACME certificates are requested again, certificates of a local CA are reissued */
    function renewRow(row) {
        if (row.acme) {
            openRun(row);
        } else if (Trust().canReissue(row)) {
            Trust().reissue(row);
        } else {
            toast(tr('renewOnlyAcme'), 'warning');
        }
    }

    function removeRows(rows) {
        return L.api.sequential(rows, (row) => {
            const url = row.acme ? API + 'del/' + encodeURIComponent(row.acme.uuid) : API + 'remove/' + encodeURIComponent(row.refid);
            return L.api.post(url).then((res) => {
                if (!res.ok || res.data.result !== 'deleted') {
                    toast((res.data && (res.data.message || res.data.errorMessage)) || tr('deleteFailed'), 'danger');
                }
            });
        }).then(() => list.reload());
    }

    /* Create/Import menu (reference: Certificate, Generate CSR | CA Certificate, Remote Certificate, CRL) */
    function createMenu() {
        list._menuPopup(list.root.querySelector('.ospl-create'), [
            {icon: 'fa-certificate', label: tr('menuCertificate'), onClick: () => openWizard(null)},
            {icon: 'fa-paper-plane-o', label: tr('menuCsr'), onClick: () => Trust().createCsr()},
            {icon: 'fa-pencil-square-o', label: tr('menuSignCsr'), onClick: () => Trust().signCsr()},
            {separator: true},
            {icon: 'fa-university', label: tr('menuCa'), onClick: () => Trust().createCa()},
            {icon: 'fa-id-card-o', label: tr('menuRemote'), onClick: () => Trust().importCert(true)},
            {icon: 'fa-ban', label: tr('menuCrl'), onClick: () => Trust().editCrl(null)}
        ]);
    }

    function settingsMenu(anchor) {
        list._menuPopup(anchor, [
            {icon: 'fa-shield', label: tr('trustSettings'), onClick: () => Trust().openSettings()},
            {icon: 'fa-database', label: tr('sysStore'), onClick: () => Trust().systemStore()},
            {icon: 'fa-lock', label: tr('acmeSettings'), onClick: () => openSettings()}
        ]);
    }

    /* ------------------------------------------------------------------------------------- list */

    PC.init = function (selector) {
        /* where used (shared index, trust store refid): GUI, DNS service, inspection, VPN, LDAP, users, issued
           certificates, CRLs of a CA, virtual servers, ... */
        const certRefs = OSP.Refs.tracker('cert', (r) => r.refid || '', (r) => r.name);
        const ro = OSP.isReadOnly();
        Trust().init({
            rows: () => state.rows,
            reload: () => list.reload(),
            toast: toast,
            fmtDate: (ts) => fmtDate(ts),
            stateChip: stateChip,
            sourceChip: sourceChip,
            kindLabel: kindLabel,
            refsBlock: (row) => (row.refid ? OSP.Refs.block('cert', row.refid, tr('refsHeading')) : null),
            acmeDetails: acmeDetails,
            acmeFooter: acmeFooter
        });
        list = new L(selector, {
            id: 'policy_cert',
            responsive: true,
            statusBar: true,
            menuStyle: 'grouped',
            groupCountBadge: true,
            load: () => certRefs.load(load()),
            columns: [
                {id: 'name', title: tr('name'), minWidth: 200, grow: 1.6, fixed: true, shrink: true, fitMin: 17,
                    render: (r) => el('span', {class: 'opc-name', title: r.name}, [icon(rowIcon(r) + ' opc-name-icon'), el('span', {class: 'opc-name-text', text: r.name})]),
                    text: (r) => r.name},
                {id: 'subject', title: tr('subject'), minWidth: 170, grow: 1.5, priority: 2, shrink: true, fitMin: 12,
                    render: (r) => el('span', {class: 'opc-ellipsis', title: [r.subject].concat(r.sans && r.sans.length ? [tr('sans') + ': ' + r.sans.join(', ')] : []).join('\n') || undefined,
                        text: subjectText(r)}),
                    text: (r) => [subjectText(r)].concat(r.sans || []).join(' ')},
                {id: 'comments', title: tr('comments'), minWidth: 150, grow: 1.2, priority: 3, shrink: true, fitMin: 10,
                    render: (r) => el('span', {class: 'opc-ellipsis', title: r.comments || undefined, text: r.comments || ''}),
                    text: (r) => r.comments || ''},
                {id: 'issuer', title: tr('issuer'), minWidth: 110, grow: 0.8, priority: 3, shrink: true, fitMin: 8,
                    render: (r) => el('span', {class: 'opc-ellipsis', title: r.issuer_dn || undefined, text: r.issuer || ''}),
                    text: (r) => r.issuer},
                {id: 'expires', title: tr('expires'), minWidth: 150, grow: 0.7, priority: 1,
                    render: (r) => el('span', {class: 'opc-date', text: r.expires ? fmtDate(r.expires) : '—'}),
                    text: (r) => fmtDate(r.expires)},
                {id: 'status', title: tr('status'), minWidth: 110, grow: 0.7, priority: 0, render: stateChip, text: stateText},
                {id: 'source', title: tr('source'), minWidth: 115, grow: 0.6, priority: 4, render: sourceChip,
                    text: (r) => tr((SOURCES[r.source] || SOURCES.imported)[1])},
                {id: 'used_by', title: tr('usedBy'), minWidth: 130, grow: 1, priority: 5, visible: false, render: usedBy,
                    text: (r) => (r.used_by || []).map((u) => u[1]).join(', ')},
                {id: 'renewal', title: tr('renewal'), minWidth: 120, grow: 0.8, priority: 5, visible: false,
                    render: (r) => el('span', {class: r.acme ? '' : 'opc-muted', text: r.acme ? renewalText(r) : '—'}),
                    text: renewalText},
                certRefs.column({priority: 1, render: (r) => (r.refid && !r.external ? OSP.Refs.cell('cert', r.refid, certRefs.count(r), r.name) : '')})
            ],
            views: [
                {id: 'group', label: tr('byType'), groupBy: (r) => r.group, groupLabel: (key) => groupLabel(key)},
                {id: 'flat', label: tr('noGrouping')}
            ],
            defaultView: 'group',
            viewSwitch: 'dropdown',
            label: (r) => r.name,
            canRemove: (r) => !r.external && (!!r.refid || !!r.acme),
            removeBlocked: certRefs.removeBlocked,
            onRemoveBlocked: certRefs.onRemoveBlocked,
            isDisabled: (r) => !!(r.acme && !r.acme.enabled),
            actions: ro ? {edit: (row) => openDetails(row)} : {
                create: () => createMenu(),
                edit: (row) => (row.acme ? openEdit(row) : (row.external ? openDetails(row) : Trust().edit(row))),
                remove: removeRows
            },
            leftTools: [
                {icon: 'fa-eye', label: tr('viewDetails'), title: tr('viewDetails'), onClick: (l) => {
                    const sel = l.selected();
                    if (sel.length) {
                        openDetails(sel[0]);
                    }
                }},
                {icon: 'fa-download', label: tr('download'), title: tr('downloadHelp'), onClick: (l) => {
                    const sel = l.selected();
                    if (sel.length) {
                        Trust().download(sel[0]);
                    }
                }}
            ].concat(ro ? [] : [
                {icon: 'fa-refresh', label: tr('renewNow'), title: tr('renewNowHelp'), onClick: (l) => {
                    const sel = l.selected();
                    if (sel.length) {
                        renewRow(sel[0]);
                    }
                }}
            ]),
            menuExtra: (row) => {
                const items = [{icon: 'fa-eye', label: tr('viewDetails'), onClick: () => openDetails(row)}];
                if (row.refid && !row.external) {
                    items.push({icon: 'fa-download', label: tr('download'), onClick: () => Trust().download(row)});
                }
                if (ro) {
                    return items;
                }
                if (row.acme) {
                    items.push({icon: 'fa-refresh', label: row.expires ? tr('renewNow') : tr('requestNow'), onClick: () => openRun(row)});
                    if (row.has_key && !(row.used_by || []).some((u) => u[0] === 'gui')) {
                        items.push({icon: 'fa-desktop', label: tr('useGui'), onClick: () => useGui(row)});
                    }
                } else if (Trust().canReissue(row)) {
                    items.push({icon: 'fa-refresh', label: tr('reissue'), onClick: () => Trust().reissue(row)});
                }
                if (Trust().canRevoke(row)) {
                    items.push({icon: 'fa-ban', label: tr('revoke'), onClick: () => Trust().revoke(row)});
                }
                if (row.kind === 'local_ca' || row.kind === 'remote_ca') {
                    items.push({icon: 'fa-ban', label: tr('editCrl'), onClick: () => Trust().editCrl(row.refid)});
                }
                return items;
            },
            tools: [{icon: 'fa-cog', title: tr('settings'), onClick: (l, ev) => settingsMenu(ev && ev.currentTarget ? ev.currentTarget
                : list.root.querySelector('.ospl-toolbar-right .fa-cog').closest('button'))}],
            empty: {text: tr('empty'), createLabel: tr('createTitle')}
        });
        const createBtn = list.root && list.root.querySelector('.ospl-create');
        if (createBtn) {
            createBtn.setAttribute('aria-haspopup', 'true');
            const label = createBtn.querySelector('span');
            if (label) {
                label.textContent = tr('createImport');
            }
            createBtn.appendChild(el('span', {class: 'caret opc-caret'}));
        }
        const first = list.reload();
        first.then(renderRenewal);
        /* deep links: #acme-settings, #settings, #new, #details=<refid>, #crl (former Trust pages) */
        const hash = window.location.hash;
        if (hash === '#acme-settings') {
            openSettings();
        } else if (hash === '#settings') {
            Trust().openSettings();
        } else if (hash === '#new') {
            first.then(() => openWizard(null));
        } else if (hash.indexOf('#details=') === 0) {
            const ref = decodeURIComponent(hash.substring(9));
            first.then(() => {
                const row = state.rows.find((r) => r.refid === ref);
                if (row) {
                    list.highlight(row.uuid);
                    openDetails(row);
                }
            });
        }
        return list;
    };
}(window, jQuery));
