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
 * System > Certificates, trust store part (the former stock System > Trust pages): slide-outs to create and
 * import CAs, certificates, signing requests and remote certificates, sign a request, import the signed
 * certificate of a request, reissue, rename, revoke (CRL editor), download (PEM, chain, key, PKCS#12), the
 * details panel and the trust settings. Creating / importing / signing / CRL / key export / settings use the
 * stock API (/api/trust/...), so the records stay what every service referencing certificates expects.
 *
 * Loaded before certificates.js, which calls OSPolicy.PolicyCert.Trust.init(ctx) with its helpers:
 *   ctx = {rows(), reload(), toast(text, type), fmtDate(ts), stateChip(row), sourceChip(row), kindLabel(row),
 *          refsBlock(row), acmeDetails(row) => Node|null, acmeFooter(row, layer) => [Node]}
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
    const TRUST = '/api/trust/';
    const PC = OSP.PolicyCert = OSP.PolicyCert || {};
    const t = PC.i18n || {};
    const tr = (key) => (t[key] !== undefined ? t[key] : key);
    const fmt = (key, ...vals) => vals.reduce((s, v) => s.replace('%s', String(v)), tr(key));

    let ctx = null;

    const REASONS = [
        ['0', 'reasonUnspecified'], ['1', 'reasonKeyCompromise'], ['2', 'reasonCaCompromise'], ['3', 'reasonAffiliation'],
        ['4', 'reasonSuperseded'], ['5', 'reasonCessation'], ['6', 'reasonHold']
    ];

    /* ------------------------------------------------------------------------------------- helpers */

    function readOnly() {
        return typeof OSP.isReadOnly === 'function' && OSP.isReadOnly();
    }

    function errorBox() {
        return el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
    }

    function showError(box, title, messages) {
        clear(box);
        box.appendChild(el('strong', {text: title}));
        (messages || []).forEach((m) => box.appendChild(el('div', {text: m})));
        box.hidden = false;
        box.scrollIntoView({block: 'nearest'});
    }

    function heading(text) {
        return {id: 'h_' + text, type: 'static', local: true, label: '', noLabel: true,
            render: () => el('h4', {class: 'opc-form-head', text: tr(text)})};
    }

    function note(text, kind, iconCls) {
        return el('div', {class: 'alert alert-' + (kind || 'info') + ' opc-inline-alert'}, [icon(iconCls || 'fa-info-circle'), ' ', text]);
    }

    /* save a text as a file in the browser */
    function saveFile(name, payload, base64) {
        let blob;
        if (base64) {
            const bin = window.atob(payload);
            const bytes = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) {
                bytes[i] = bin.charCodeAt(i);
            }
            blob = new Blob([bytes], {type: 'application/octet-stream'});
        } else {
            blob = new Blob([payload], {type: 'application/x-pem-file'});
        }
        const a = el('a', {href: URL.createObjectURL(blob), download: name});
        document.body.appendChild(a);
        a.click();
        window.setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
    }

    function safeName(name) {
        return String(name || 'certificate').replace(/[^A-Za-z0-9._-]+/g, '_');
    }

    /* "Load file" button for a PEM text area */
    function fileLoader(fs, fieldId) {
        const input = el('input', {type: 'file', class: 'opc-file-input', accept: '.pem,.crt,.cer,.key,.csr,.crl,.txt',
            on: {change: () => {
                const f = input.files && input.files[0];
                if (!f) {
                    return;
                }
                const reader = new FileReader();
                reader.onload = () => {
                    const text = String(reader.result || '');
                    if (/-----BEGIN /.test(text)) {
                        fs.set(fieldId, text);
                    } else {
                        ctx.toast(tr('pemOnly'), 'warning');
                    }
                    input.value = '';
                };
                reader.readAsText(f);
            }}});
        return el('label', {class: 'btn btn-default btn-xs opc-file-btn'}, [icon('fa-upload'), ' ', el('span', {text: tr('loadFile')}), input]);
    }

    function pemField(id, label, opts) {
        return Object.assign({id: id, type: 'textarea', label: tr(label), rows: 6, className: 'opc-row-pem',
            hint: '-----BEGIN ...-----'}, opts || {});
    }

    function pemLoaderRow(id, fieldId, visibleWhen) {
        return {id: id, type: 'static', local: true, label: '', visibleWhen: visibleWhen,
            render: (fs) => fileLoader(fs, fieldId)};
    }

    /* flatten a getBase record (option maps to the selected value(s)) */
    function flatten(record) {
        const out = {};
        Object.keys(record || {}).forEach((k) => {
            const v = record[k];
            if (OSP.model.isOptionMap(v)) {
                out[k] = OSP.model.selected(v).join(',');
            } else if (v !== null && typeof v === 'object') {
                return;
            } else {
                out[k] = v === null || v === undefined ? '' : String(v);
            }
        });
        return out;
    }

    function localCaRefs() {
        return new Set(ctx.rows().filter((r) => r.kind === 'local_ca').map((r) => r.refid));
    }

    /* subject fields shared by CA, certificate and signing request forms */
    function dnFields(visibleWhen) {
        const v = visibleWhen;
        return [
            heading('secSubject'),
            {id: 'commonname', type: 'text', label: tr('commonName'), required: true, hint: tr('commonNameHint'), visibleWhen: v},
            {id: 'organization', type: 'text', label: tr('organization'), visibleWhen: v},
            {id: 'organizationalunit', type: 'text', label: tr('orgUnit'), visibleWhen: v},
            {id: 'city', type: 'text', label: tr('city'), visibleWhen: v},
            {id: 'state', type: 'text', label: tr('stateProv'), visibleWhen: v},
            {id: 'country', type: 'select', label: tr('country'), visibleWhen: v},
            {id: 'email', type: 'text', inputType: 'email', label: tr('emailAddr'), visibleWhen: v}
        ];
    }

    function lines(id, label, hint, visibleWhen, help) {
        return {id: id, type: 'multitext', label: tr(label), hint: hint, visibleWhen: visibleWhen, help: help ? tr(help) : undefined,
            fromModel: (raw) => String(raw || '').split(/\r?\n/).map((s) => s.trim()).filter((s) => s !== ''),
            toModel: (v) => (Array.isArray(v) ? v : []).join('\n')};
    }

    /**
     * Slide-out with a field set on a stock trust record.
     * @param {object} o {title, subtitle, model ('cert'|'ca'), uuid, preset {field: value}, fields, okLabel,
     *                    size, intro (Node), endpoint ('add'|'set/<uuid>'), extra(values) => values,
     *                    onSaved(response), onReady(fs)}
     */
    function stockForm(o) {
        const getUrl = TRUST + o.model + '/get' + (o.uuid ? '/' + encodeURIComponent(o.uuid) : '');
        return L.api.get(getUrl).then((res) => {
            const record = res.ok && res.data ? res.data[o.model] : null;
            if (!record) {
                ctx.toast(tr('loadFailed'), 'danger');
                return null;
            }
            const alertNode = errorBox();
            const fs = new OSP.FieldSet(o.fields, {idPrefix: 'opc_' + o.model});
            const rows = el('div', {class: 'osp-rows osp-rows--compact'});
            const ok = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: o.okLabel || tr('ok')})]);
            const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('cancel')}));
            const submit = () => {
                const missing = fs.requiredErrors();
                if (Object.keys(missing).length) {
                    fs.showErrors(missing);
                    return;
                }
                ok.disabled = true;
                fs.clearErrors();
                alertNode.hidden = true;
                let values = Object.assign({}, fs.serialize(), o.preset || {});
                if (o.extra) {
                    values = o.extra(values, fs);
                }
                const payload = {};
                payload[o.model] = values;
                L.api.post(TRUST + o.model + '/' + (o.endpoint || 'add'), payload).then((r) => {
                    ok.disabled = false;
                    const d = r.data || {};
                    if (r.ok && d.result === 'saved') {
                        layer.close();
                        ctx.toast(tr('saved'));
                        if (o.onSaved) {
                            o.onSaved(d, values);
                        }
                        ctx.reload();
                        return;
                    }
                    const un = fs.showErrors(d.validations || {}, o.model);
                    const msgs = un.map((u) => u[0] + ': ' + u[1]);
                    if (d.errorMessage) {
                        msgs.push(d.errorMessage);
                    }
                    showError(alertNode, tr('saveFailed'), msgs);
                });
            };
            ok.addEventListener('click', submit);
            const layer = OSP.Slideout.open({
                title: o.title, subtitle: o.subtitle || '', size: o.size || 'wide',
                body: [o.intro || null, alertNode, el('form', {class: 'osp-form osp-form--compact opc-trust-form', novalidate: true,
                    on: {submit: (e) => { e.preventDefault(); submit(); }}}, rows)],
                footer: [ok, cancel]
            });
            layer.panel.classList.add('opc-trust-panel');
            fs.setRecord(record);
            Object.keys(o.preset || {}).forEach((k) => { if (fs.field(k)) { fs.set(k, o.preset[k], true); } });
            Object.keys(o.initial || {}).forEach((k) => { if (fs.field(k)) { fs.set(k, o.initial[k], true); } });
            fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            if (o.onReady) {
                o.onReady(fs, layer);
            }
            return layer;
        });
    }

    /* copy the subject of the selected issuing CA into the form (like the stock page) */
    function caInfoFill(fs, model, caref) {
        if (!caref) {
            return;
        }
        L.api.get(TRUST + model + '/ca_info/' + encodeURIComponent(caref), {}, true).then((res) => {
            const d = res.ok ? res.data || {} : {};
            ['city', 'state', 'country', 'organization', 'email'].forEach((f) => {
                if (d[f] && fs.field(f)) {
                    fs.set(f, d[f]);
                }
            });
        });
    }

    function issuerOptions(withSelf) {
        const local = localCaRefs();
        return (fs, modelOpts) => modelOpts.filter((o) => (o.value === '' ? withSelf : local.has(o.value)))
            .map((o) => (o.value === '' ? Object.assign({}, o, {label: tr('selfSigned')}) : o));
    }

    /* ------------------------------------------------------------------------------------- create */

    /** Create Certificate (signed by a local CA or self-signed) */
    function createCert() {
        const hasCa = localCaRefs().size > 0;
        const keyLocal = {field: 'private_key_location', is: 'local'};
        return stockForm({
            model: 'cert', title: tr('newCertTitle'), subtitle: tr('newCertSub'), okLabel: tr('create'),
            preset: {action: 'internal'},
            initial: {cert_type: 'server_cert', lifetime: '397', caref: hasCa ? Array.from(localCaRefs())[0] : ''},
            fields: [
                {id: 'descr', type: 'text', label: tr('certName'), required: true, maxlength: 255},
                {id: 'caref', type: 'select', label: tr('issuer'), options: issuerOptions(true), help: tr('issuerHelp'),
                    onChange: (v, fs) => caInfoFill(fs, 'cert', v)},
                {id: 'cert_type', type: 'select', label: tr('certType')},
                heading('secKey'),
                {id: 'key_type', type: 'select', label: tr('keyType')},
                {id: 'digest', type: 'select', label: tr('digest')},
                {id: 'lifetime', type: 'number', label: tr('lifetime'), required: true, help: tr('lifetimeHelp')},
                {id: 'private_key_location', type: 'select', label: tr('keyLocation'), help: tr('keyLocationHelp')},
                {id: 'keynote', type: 'static', local: true, label: '', noLabel: true, visibleWhen: keyLocal,
                    render: () => note(tr('keyLocalNote'), 'warning', 'fa-exclamation-triangle')}
            ].concat(dnFields(), [
                heading('secAltNames'),
                lines('altnames_dns', 'altDns', 'www.example.com', undefined, 'altDnsHelp'),
                lines('altnames_ip', 'altIp', '192.0.2.10'),
                lines('altnames_email', 'altEmail', 'user@example.com'),
                lines('altnames_uri', 'altUri', 'https://example.com/'),
                {id: 'ocsp_uri', type: 'text', label: tr('ocspUri'), hint: 'http://ocsp.example.com/'}
            ]),
            onSaved: (d, values) => {
                if (d.private_key) {
                    saveFile(safeName(values.descr) + '.key', d.private_key);
                }
            },
            onReady: (fs) => caInfoFill(fs, 'cert', fs.get('caref'))
        });
    }

    /** Generate CSR: key pair kept here, the request is signed by an outside CA */
    function createCsr() {
        return stockForm({
            model: 'cert', title: tr('newCsrTitle'), subtitle: tr('newCsrSub'), okLabel: tr('create'),
            preset: {action: 'external'},
            fields: [
                {id: 'descr', type: 'text', label: tr('certName'), required: true, maxlength: 255},
                heading('secKey'),
                {id: 'key_type', type: 'select', label: tr('keyType')},
                {id: 'digest', type: 'select', label: tr('digest')}
            ].concat(dnFields(), [
                heading('secAltNames'),
                lines('altnames_dns', 'altDns', 'www.example.com', undefined, 'altDnsHelp'),
                lines('altnames_ip', 'altIp', '192.0.2.10'),
                lines('altnames_email', 'altEmail', 'user@example.com'),
                lines('altnames_uri', 'altUri', 'https://example.com/')
            ]),
            intro: note(tr('csrIntro'))
        });
    }

    /** Import a certificate (with key: Local Certificate, without: Remote Certificate) */
    function importCert(remote) {
        return stockForm({
            model: 'cert', title: remote ? tr('remoteCertTitle') : tr('importCertTitle'),
            subtitle: remote ? tr('remoteCertSub') : tr('importCertSub'), okLabel: tr('importBtn'), size: 'wide',
            preset: {action: 'import'},
            fields: [
                {id: 'descr', type: 'text', label: tr('certName'), required: true, maxlength: 255},
                pemField('crt_payload', 'certData', {required: true}),
                pemLoaderRow('crt_file', 'crt_payload'),
                remote ? null : pemField('prv_payload', 'keyData', {help: tr('keyDataHelp')}),
                remote ? null : pemLoaderRow('prv_file', 'prv_payload')
            ].filter(Boolean),
            extra: (v) => (remote ? Object.assign(v, {prv_payload: ''}) : v)
        });
    }

    /** Sign a signing request with a local CA */
    function signCsr() {
        if (!localCaRefs().size) {
            ctx.toast(tr('needLocalCa'), 'warning');
            return Promise.resolve(null);
        }
        return stockForm({
            model: 'cert', title: tr('signCsrTitle'), subtitle: tr('signCsrSub'), okLabel: tr('sign'),
            preset: {action: 'sign_csr'},
            initial: {cert_type: 'server_cert', lifetime: '397'},
            fields: [
                {id: 'descr', type: 'text', label: tr('certName'), required: true, maxlength: 255},
                {id: 'caref', type: 'select', label: tr('issuer'), options: issuerOptions(false), required: true},
                pemField('csr_payload', 'csrData', {required: true}),
                pemLoaderRow('csr_file', 'csr_payload'),
                {id: 'cert_type', type: 'select', label: tr('certType')},
                {id: 'digest', type: 'select', label: tr('digest')},
                {id: 'lifetime', type: 'number', label: tr('lifetime'), required: true},
                heading('secAltNames'),
                lines('altnames_dns', 'altDns', 'www.example.com', undefined, 'altSignHelp'),
                lines('altnames_ip', 'altIp', '192.0.2.10')
            ]
        });
    }

    /** CA Certificate: create a root / intermediate CA or import one */
    function createCa() {
        const vInternal = {field: 'method', is: ['root', 'intermediate']};
        const vImport = {field: 'method', is: 'import'};
        return stockForm({
            model: 'ca', title: tr('newCaTitle'), subtitle: tr('newCaSub'), okLabel: tr('ok'),
            initial: {lifetime: '3650', key_type: 'prime256v1'},
            fields: [
                {id: 'method', type: 'toggle', local: true, label: tr('method'), default: 'root', options: [
                    {value: 'root', label: tr('caRoot'), icon: 'fa-university'},
                    {value: 'intermediate', label: tr('caIntermediate'), icon: 'fa-sitemap'},
                    {value: 'import', label: tr('caImport'), icon: 'fa-upload'}
                ]},
                {id: 'descr', type: 'text', label: tr('certName'), required: true, maxlength: 255},
                {id: 'caref', type: 'select', label: tr('issuingCa'), options: issuerOptions(false),
                    visibleWhen: {field: 'method', is: 'intermediate'}, onChange: (v, fs) => caInfoFill(fs, 'ca', v)},
                {id: 'key_type', type: 'select', label: tr('keyType'), visibleWhen: vInternal},
                {id: 'digest', type: 'select', label: tr('digest'), visibleWhen: vInternal},
                {id: 'lifetime', type: 'number', label: tr('lifetime'), visibleWhen: vInternal},
                pemField('crt_payload', 'certData', {visibleWhen: vImport}),
                pemLoaderRow('crt_file', 'crt_payload', vImport),
                pemField('prv_payload', 'keyData', {visibleWhen: vImport, help: tr('caKeyHelp')}),
                pemLoaderRow('prv_file', 'prv_payload', vImport),
                {id: 'serial', type: 'number', label: tr('nextSerial'), visibleWhen: vImport, help: tr('nextSerialHelp')}
            ].concat(dnFields(vInternal), [
                {id: 'ocsp_uri', type: 'text', label: tr('ocspUri'), hint: 'http://ocsp.example.com/', visibleWhen: vInternal}
            ]),
            extra: (v, fs) => {
                const m = fs.get('method');
                v.action = m === 'import' ? 'existing' : 'internal';
                if (m !== 'intermediate') {
                    v.caref = '';
                }
                if (m === 'import') {
                    ['commonname', 'organization', 'organizationalunit', 'city', 'state', 'email', 'ocsp_uri'].forEach((k) => { v[k] = ''; });
                } else {
                    v.crt_payload = '';
                    v.prv_payload = '';
                }
                return v;
            }
        });
    }

    /* ------------------------------------------------------------------------------------- edit */

    /** Edit of a trust store row: rename; signing requests also take the signed certificate */
    function edit(row) {
        if (row.kind === 'crl') {
            return editCrl(row.caref);
        }
        const alertNode = errorBox();
        const fields = [
            {id: 'name', type: 'text', label: tr('certName'), required: true, maxlength: 255},
            {id: 'info', type: 'static', local: true, label: tr('subject'), render: () => el('span', {class: 'opc-wrap', text: row.subject || row.cn || '—'})}
        ];
        if (row.kind === 'csr') {
            fields.push(heading('secSigned'));
            fields.push({id: 'signednote', type: 'static', local: true, label: '', noLabel: true, render: () => note(tr('csrSignedHelp'))});
            fields.push(pemField('crt_payload', 'signedCert', {local: true}));
            fields.push(pemLoaderRow('crt_file', 'crt_payload'));
        }
        const fs = new OSP.FieldSet(fields, {idPrefix: 'opc_edit'});
        const rows = el('div', {class: 'osp-rows osp-rows--compact'});
        const ok = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: tr('ok')})]);
        const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('cancel')}));
        const submit = () => {
            ok.disabled = true;
            alertNode.hidden = true;
            fs.clearErrors();
            const name = String(fs.get('name') || '').trim();
            const pem = row.kind === 'csr' ? String(fs.get('crt_payload') || '').trim() : '';
            let p = Promise.resolve({ok: true, data: {result: 'saved'}});
            if (name !== row.name) {
                p = L.api.post(API + 'set_name/' + encodeURIComponent(row.refid), {name: name});
            }
            p.then((r) => {
                if (!r.ok || r.data.result !== 'saved') {
                    return r;
                }
                if (pem === '') {
                    return r;
                }
                return L.api.post(TRUST + 'cert/set/' + encodeURIComponent(row.model_uuid), {cert: {action: 'import_csr', crt_payload: pem}});
            }).then((r) => {
                ok.disabled = false;
                const d = r.data || {};
                if (r.ok && d.result === 'saved') {
                    layer.close();
                    ctx.toast(tr('saved'));
                    ctx.reload();
                    return;
                }
                const un = fs.showErrors(Object.assign({}, d.validations || {}), 'cert');
                const msgs = un.map((u) => u[0] + ': ' + u[1]);
                if (d.errorMessage) {
                    msgs.push(d.errorMessage);
                }
                showError(alertNode, tr('saveFailed'), msgs);
            });
        };
        ok.addEventListener('click', submit);
        const layer = OSP.Slideout.open({
            title: tr('edit') + ': ' + row.name, subtitle: ctx.kindLabel(row), size: row.kind === 'csr' ? 'wide' : 'narrow',
            body: [alertNode, el('form', {class: 'osp-form osp-form--compact opc-trust-form', novalidate: true,
                on: {submit: (e) => { e.preventDefault(); submit(); }}}, rows)],
            footer: [ok, cancel]
        });
        fs.setRecord({name: row.name});
        fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
        fs.updateVisibility();
        return Promise.resolve(layer);
    }

    /** Reissue (renew) a certificate of a local CA with the same key */
    function canReissue(row) {
        return row.kind === 'cert' && !row.acme && !row.external && row.has_key && !!row.model_uuid && localCaRefs().has(row.caref);
    }

    function reissue(row) {
        return L.api.get(TRUST + 'cert/get/' + encodeURIComponent(row.model_uuid)).then((res) => {
            const rec = res.ok && res.data && res.data.cert ? flatten(res.data.cert) : null;
            if (!rec) {
                ctx.toast(tr('loadFailed'), 'danger');
                return;
            }
            const alertNode = errorBox();
            const fs = new OSP.FieldSet([
                {id: 'lifetime', type: 'number', label: tr('lifetime'), required: true, help: tr('lifetimeHelp')},
                {id: 'reissuenote', type: 'static', local: true, label: '', noLabel: true,
                    render: () => note(tr('reissueNote'), 'warning', 'fa-exclamation-triangle')}
            ], {idPrefix: 'opc_reissue'});
            const rows = el('div', {class: 'osp-rows osp-rows--compact'});
            const ok = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-refresh'), el('span', {text: tr('reissue')})]);
            const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('cancel')}));
            ok.addEventListener('click', () => {
                ok.disabled = true;
                const payload = Object.assign({}, rec, {action: 'reissue', lifetime: String(fs.get('lifetime') || '397')});
                ['crt', 'csr', 'prv', 'in_use', 'is_user', 'name', 'valid_from', 'valid_to', 'rfc3280_purpose', 'refid', 'crt_payload',
                    'csr_payload'].forEach((k) => delete payload[k]);
                L.api.post(TRUST + 'cert/set/' + encodeURIComponent(row.model_uuid), {cert: payload}).then((r) => {
                    ok.disabled = false;
                    const d = r.data || {};
                    if (r.ok && d.result === 'saved') {
                        layer.close();
                        ctx.toast(tr('reissued'));
                        ctx.reload();
                        return;
                    }
                    const msgs = Object.keys(d.validations || {}).map((k) => k + ': ' + d.validations[k]);
                    if (d.errorMessage) {
                        msgs.push(d.errorMessage);
                    }
                    showError(alertNode, tr('saveFailed'), msgs);
                });
            });
            const layer = OSP.Slideout.open({title: tr('reissueTitle'), subtitle: row.name, size: 'narrow',
                body: [alertNode, el('div', {class: 'osp-form osp-form--compact'}, rows)], footer: [ok, cancel]});
            fs.setRecord({lifetime: rec.lifetime && rec.lifetime !== '0' ? rec.lifetime : '397'});
            fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
        });
    }

    /* ------------------------------------------------------------------------------------- CRL */

    /** CRL of a CA: create / import / edit, with one reason select per certificate of the CA */
    function editCrl(caref, revokeRefid) {
        const cas = ctx.rows().filter((r) => r.kind === 'local_ca' || r.kind === 'remote_ca');
        if (!cas.length) {
            ctx.toast(tr('needCa'), 'warning');
            return Promise.resolve(null);
        }
        if (!caref) {
            /* choose the CA first */
            const pick = new OSP.FieldSet([
                {id: 'caref', type: 'select', label: tr('crlCa'), options: cas.map((c) => ({value: c.refid, label: c.name})),
                    help: tr('crlCaHelp')}
            ], {idPrefix: 'opc_crlca'});
            const rows = el('div', {class: 'osp-rows osp-rows--compact'});
            const next = el('button', {type: 'button', class: 'btn btn-primary'}, [el('span', {text: tr('next')}), ' ', icon('fa-arrow-right')]);
            const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('cancel')}));
            const layer = OSP.Slideout.open({title: tr('crlTitle'), subtitle: tr('crlSub'), size: 'narrow',
                body: [el('div', {class: 'osp-form osp-form--compact'}, rows)], footer: [next, cancel]});
            pick.setRecord({caref: (cas.find((c) => c.kind === 'local_ca') || cas[0]).refid});
            pick.fields.forEach((f) => rows.appendChild(pick.renderRow(f)));
            next.addEventListener('click', () => { const c = pick.get('caref'); layer.close(); editCrl(c); });
            return Promise.resolve(layer);
        }
        const ca = cas.find((c) => c.refid === caref);
        return L.api.get(TRUST + 'crl/get/' + encodeURIComponent(caref)).then((res) => {
            const crl = res.ok && res.data ? res.data.crl : null;
            if (!crl) {
                ctx.toast(tr('loadFailed'), 'danger');
                return null;
            }
            const caHasKey = !!(ca && ca.kind === 'local_ca');
            const exists = ctx.rows().some((r) => r.kind === 'crl' && r.caref === caref);
            /* current reason per certificate refid ('' = not revoked) */
            const certs = {};
            REASONS.forEach(([code]) => {
                const map = crl['revoked_reason_' + code] || {};
                Object.keys(map).forEach((ref) => {
                    certs[ref] = certs[ref] || {name: map[ref].value, reason: ''};
                    if (map[ref].selected === '1' || map[ref].selected === 1) {
                        certs[ref].reason = code;
                    }
                });
            });
            if (revokeRefid && certs[revokeRefid] && certs[revokeRefid].reason === '') {
                certs[revokeRefid].reason = '0';
            }
            const reasonOptions = [{value: '', label: tr('notRevoked')}].concat(REASONS.map(([c, k]) => ({value: c, label: tr(k)})));
            const table = el('table', {class: 'table table-condensed opc-crl-table'}, [
                el('thead', {}, el('tr', {}, [el('th', {text: tr('certificate')}), el('th', {text: tr('revocation')})])),
                el('tbody', {}, Object.keys(certs).length ? Object.keys(certs).sort((a, b) => certs[a].name.localeCompare(certs[b].name)).map((ref) => {
                    const sel = el('select', {class: 'form-control input-sm osp-input', 'data-ref': ref, 'aria-label': certs[ref].name},
                        reasonOptions.map((o) => el('option', {value: o.value, text: o.label})));
                    sel.value = certs[ref].reason;
                    sel.addEventListener('change', () => { certs[ref].reason = sel.value; tr0.classList.toggle('is-revoked', sel.value !== ''); });
                    const tr0 = el('tr', {class: certs[ref].reason !== '' ? 'is-revoked' : ''}, [el('td', {text: certs[ref].name}), el('td', {}, sel)]);
                    if (ref === revokeRefid) {
                        tr0.classList.add('is-target');
                    }
                    return tr0;
                }) : el('tr', {}, el('td', {colspan: '2', class: 'opc-muted', text: tr('noIssued')})))
            ]);
            const methodSel = OSP.model.selected(crl.crlmethod || {})[0] || 'internal';
            const fs = new OSP.FieldSet([
                {id: 'crlmethod', type: 'toggle', label: tr('method'), options: [
                    {value: 'internal', label: tr('crlInternal'), icon: 'fa-pencil', disabled: !caHasKey,
                        title: caHasKey ? undefined : tr('crlNoKey')},
                    {value: 'existing', label: tr('crlImport'), icon: 'fa-upload'}
                ]},
                {id: 'descr', type: 'text', label: tr('certName'), required: true, maxlength: 255},
                {id: 'lifetime', type: 'number', label: tr('lifetime'), visibleWhen: {field: 'crlmethod', is: 'internal'}, help: tr('crlLifetimeHelp')},
                pemField('text', 'crlData', {visibleWhen: {field: 'crlmethod', is: 'existing'}}),
                pemLoaderRow('crl_file', 'text', {field: 'crlmethod', is: 'existing'}),
                heading('secRevoked'),
                {id: 'certs', type: 'static', local: true, label: '', noLabel: true, visibleWhen: {field: 'crlmethod', is: 'internal'}, render: () => table}
            ], {idPrefix: 'opc_crl'});
            const alertNode = errorBox();
            const rows = el('div', {class: 'osp-rows osp-rows--compact'});
            const ok = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: tr('ok')})]);
            const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('cancel')}));
            ok.addEventListener('click', () => {
                ok.disabled = true;
                alertNode.hidden = true;
                fs.clearErrors();
                const v = fs.serialize();
                const payload = {crlmethod: v.crlmethod, descr: v.descr, lifetime: v.lifetime || '9999', serial: crl.serial || '0',
                    text: v.crlmethod === 'existing' ? v.text : ''};
                REASONS.forEach(([code]) => {
                    payload['revoked_reason_' + code] = Object.keys(certs).filter((ref) => certs[ref].reason === code).join(',');
                });
                L.api.post(TRUST + 'crl/set/' + encodeURIComponent(caref), {crl: payload}).then((r) => {
                    ok.disabled = false;
                    const d = r.data || {};
                    if (r.ok && d.status === 'saved') {
                        layer.close();
                        ctx.toast(tr('saved'));
                        ctx.reload();
                        return;
                    }
                    const un = fs.showErrors(d.validations || {}, 'crl');
                    showError(alertNode, tr('saveFailed'), un.map((u) => u[1]).concat(d.errorMessage ? [d.errorMessage] : []));
                });
            });
            const layer = OSP.Slideout.open({
                title: exists ? tr('crlEditTitle') : tr('crlTitle'), subtitle: ca ? ca.name : '', size: 'wide',
                body: [alertNode, el('form', {class: 'osp-form osp-form--compact opc-trust-form', novalidate: true,
                    on: {submit: (e) => e.preventDefault()}}, rows)],
                footer: [ok, cancel]
            });
            fs.setRecord({
                crlmethod: caHasKey ? methodSel : 'existing',
                descr: crl.descr || fmt('crlDefaultName', ca ? ca.name : ''),
                lifetime: crl.lifetime && crl.lifetime !== '9999' ? crl.lifetime : '3650',
                text: crl.text || ''
            });
            fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            return layer;
        });
    }

    function canRevoke(row) {
        return row.kind === 'cert' && !row.external && !!row.refid && !!row.caref &&
            ctx.rows().some((r) => r.refid === row.caref && (r.kind === 'local_ca' || r.kind === 'remote_ca'));
    }

    function revoke(row) {
        return editCrl(row.caref, row.refid);
    }

    /* ------------------------------------------------------------------------------------- download */

    function downloadOptions(row) {
        const opts = [];
        if (row.kind === 'crl') {
            return [{value: 'crl', label: tr('dlCrl')}];
        }
        if (row.kind === 'csr') {
            opts.push({value: 'csr', label: tr('dlCsr')});
        } else {
            opts.push({value: 'crt', label: tr('dlCrt')});
            if (row.caref) {
                opts.push({value: 'chain', label: tr('dlChain')});
            }
        }
        if (row.has_key && row.model_uuid && !readOnly()) {
            opts.push({value: 'prv', label: tr('dlKey')});
            if (row.kind === 'cert') {
                opts.push({value: 'pkcs12', label: tr('dlP12')});
            }
        }
        return opts;
    }

    function fetchDownload(row, type, password) {
        if (['crt', 'chain', 'csr', 'crl'].indexOf(type) !== -1) {
            return L.api.get(API + 'download/' + encodeURIComponent(row.refid) + '/' + type).then((r) => {
                if (r.ok && r.data.status === 'ok') {
                    saveFile(r.data.filename, r.data.payload);
                    return true;
                }
                ctx.toast((r.data && r.data.message) || tr('downloadFailed'), 'danger');
                return false;
            });
        }
        const model = row.kind === 'local_ca' || row.kind === 'remote_ca' ? 'ca' : 'cert';
        return L.api.post(TRUST + model + '/generate_file/' + encodeURIComponent(row.model_uuid) + '/' + type,
            type === 'pkcs12' && password ? {password: password} : {}).then((r) => {
            const d = r.data || {};
            if (r.ok && d.status === 'ok') {
                if (d.payload_b64) {
                    saveFile(safeName(row.name) + '.p12', d.payload_b64, true);
                } else {
                    saveFile(safeName(row.name) + (type === 'prv' ? '.key' : '.pem'), d.payload || '');
                }
                return true;
            }
            ctx.toast(d.error || tr('downloadFailed'), 'danger');
            return false;
        });
    }

    /** Download: one public format downloads at once (reference), otherwise a small format choice */
    function download(row) {
        if (!row.refid || row.external) {
            ctx.toast(tr('downloadFailed'), 'warning');
            return;
        }
        const opts = downloadOptions(row);
        if (opts.length === 1) {
            fetchDownload(row, opts[0].value);
            return;
        }
        const fs = new OSP.FieldSet([
            {id: 'type', type: 'select', label: tr('fileType'), options: opts},
            {id: 'password', type: 'text', inputType: 'password', label: tr('p12Pass'), help: tr('p12PassHelp'),
                visibleWhen: {field: 'type', is: 'pkcs12'}},
            {id: 'keywarn', type: 'static', local: true, label: '', noLabel: true, visibleWhen: {field: 'type', is: ['prv', 'pkcs12']},
                render: () => note(tr('keyWarn'), 'warning', 'fa-exclamation-triangle')}
        ], {idPrefix: 'opc_dl'});
        const rows = el('div', {class: 'osp-rows osp-rows--compact'});
        const ok = el('button', {type: 'button', class: 'btn btn-primary', 'data-osp-read': '1'}, [icon('fa-download'), el('span', {text: tr('download')})]);
        const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('cancel')}));
        ok.addEventListener('click', () => {
            ok.disabled = true;
            fetchDownload(row, fs.get('type'), fs.get('password')).then((done) => {
                ok.disabled = false;
                if (done) {
                    layer.close();
                }
            });
        });
        const layer = OSP.Slideout.open({title: tr('download'), subtitle: row.name, size: 'narrow',
            body: [el('div', {class: 'osp-form osp-form--compact'}, rows)], footer: [ok, cancel]});
        fs.setRecord({type: opts[0].value, password: ''});
        fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
        fs.updateVisibility();
        rows.querySelectorAll('select, input').forEach((n) => n.setAttribute('data-osp-read', '1'));
    }

    /* ------------------------------------------------------------------------------------- details */

    const DN_LABELS = {CN: 'dnCn', O: 'dnO', OU: 'dnOu', L: 'dnL', ST: 'dnSt', C: 'dnC', emailAddress: 'dnEmail'};

    function dnList(parts) {
        const out = [];
        Object.keys(parts || {}).forEach((k) => {
            [].concat(parts[k]).forEach((v) => out.push([DN_LABELS[k] ? tr(DN_LABELS[k]) + ' (' + k + ')' : k, v]));
        });
        return out;
    }

    function kv(pairs) {
        return el('dl', {class: 'opc-kv'}, pairs.filter((p) => p && p[1] !== null && p[1] !== undefined && p[1] !== '').map((p) =>
            [el('dt', {text: p[0]}), el('dd', {}, p[1] instanceof Node ? p[1] : String(p[1]))]).flat());
    }

    function section(title, content) {
        return el('div', {class: 'opc-details-section'}, [el('h4', {class: 'opc-section', text: title}), content]);
    }

    /** "Certificate Details" panel (reference: docked panel with Subject / Issuer / Validity / Fingerprints) */
    function details(row) {
        const body = el('div', {class: 'opc-details'}, el('p', {class: 'opc-muted', text: '…'}));
        const footer = [];
        if (row.refid && !row.external) {
            footer.push(el('button', {type: 'button', class: 'btn btn-default', 'data-osp-read': '1', on: {click: () => download(row)}},
                [icon('fa-download'), el('span', {text: tr('download')})]));
        }
        footer.push.apply(footer, ctx.acmeFooter(row, () => layer));
        if (!readOnly() && row.refid && !row.acme && !row.external) {
            footer.push(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => { layer.close(); edit(row); }}},
                [icon('fa-pencil'), el('span', {text: tr('edit')})]));
        }
        if (!readOnly() && canReissue(row)) {
            footer.push(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => { layer.close(); reissue(row); }}},
                [icon('fa-refresh'), el('span', {text: tr('reissue')})]));
        }
        if (!readOnly() && canRevoke(row)) {
            footer.push(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => { layer.close(); revoke(row); }}},
                [icon('fa-ban'), el('span', {text: tr('revoke')})]));
        }
        footer.push(el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('close')})));
        const layer = OSP.Slideout.open({title: row.kind === 'crl' ? tr('crlDetails') : tr('certDetails'), subtitle: row.name,
            size: 'wide', body: body, footer: footer});
        layer.panel.classList.add('opc-details-panel');
        const head = el('div', {class: 'opc-details-head'}, [ctx.stateChip(row), ctx.sourceChip(row),
            el('span', {class: 'opc-chip', text: ctx.kindLabel(row)})]);
        if (!row.refid || row.external) {
            clear(body);
            append(body, [head, kv([[tr('name'), row.name], [tr('subject'), row.subject || row.cn], [tr('issuer'), row.issuer_dn || row.issuer],
                [tr('expires'), ctx.fmtDate(row.expires)]]), ctx.acmeDetails(row)]);
            return layer;
        }
        L.api.get(API + 'details/' + encodeURIComponent(row.refid), {}, true).then((res) => {
            clear(body);
            const d = res.ok && res.data.status === 'ok' ? res.data.details : null;
            if (!d) {
                body.appendChild(el('p', {class: 'opc-muted', text: tr('loadFailed')}));
                return;
            }
            const dump = d.dump ? el('details', {class: 'opc-log-wrap'}, [el('summary', {text: tr('rawDump')}),
                el('pre', {class: 'opc-log', text: d.dump})]) : null;
            if (d.kind === 'crl') {
                const reasons = {};
                REASONS.forEach(([c, k]) => { reasons[c] = tr(k); });
                append(body, [head,
                    kv([[tr('name'), d.name], [tr('issuer'), row.ca_name], [tr('issuerDn'), d.issuer_dn], [tr('serial'), d.serial],
                        [tr('method'), d.method === 'existing' ? tr('crlImport') : tr('crlInternal')]]),
                    section(tr('validity'), kv([[tr('lastUpdate'), ctx.fmtDate(d.from)], [tr('nextUpdate'), ctx.fmtDate(d.expires)]])),
                    section(fmt('revokedCount', d.revoked_count), d.revoked.length ? el('table', {class: 'table table-condensed opc-crl-table'}, [
                        el('thead', {}, el('tr', {}, [el('th', {text: tr('certificate')}), el('th', {text: tr('revocation')}), el('th', {text: tr('revokedAt')})])),
                        el('tbody', {}, d.revoked.map((c) => el('tr', {}, [el('td', {text: c.name}), el('td', {text: reasons[c.reason] || c.reason}),
                            el('td', {text: ctx.fmtDate(c.time)})])))
                    ]) : el('p', {class: 'opc-muted', text: tr('noneRevoked')})),
                    ctx.refsBlock(row), dump]);
                return;
            }
            if (d.csr) {
                append(body, [head, kv([[tr('name'), d.name], [tr('subject'), row.subject], [tr('keyType'), row.key]]),
                    note(tr('csrSignedHelp')), ctx.refsBlock(row), dump]);
                return;
            }
            append(body, [head,
                kv([[tr('name'), d.name], [tr('version'), d.version], [tr('serial'), d.serial], [tr('keyType'), d.key],
                    [tr('privateKey'), d.has_key ? tr('present') : tr('absent')], [tr('purpose'), d.purpose]]),
                section(tr('subject'), kv(dnList(d.subject_parts))),
                d.sans && d.sans.length ? section(tr('sans'), kv([[tr('sans'), d.sans.join(', ')]])) : null,
                section(tr('issuer'), kv(dnList(d.issuer_parts))),
                section(tr('validity'), kv([[tr('validFrom'), ctx.fmtDate(d.from)],
                    [tr('validTo'), ctx.fmtDate(d.expires) + (row.days_left !== null && row.days_left !== undefined ? ' (' + fmt('daysLeft', row.days_left) + ')' : '')]])),
                section(tr('fingerprints'), kv([['SHA-256', el('code', {class: 'opc-fp', text: d.fingerprint})],
                    ['SHA-1', el('code', {class: 'opc-fp', text: d.sha1})]])),
                ctx.refsBlock(row),
                ctx.acmeDetails(row),
                dump]);
        });
        return layer;
    }

    /* ------------------------------------------------------------------------------------- settings */

    function openSettings() {
        return L.api.get(TRUST + 'settings/get').then((res) => {
            const rec = res.ok && res.data ? res.data.trust : null;
            if (!rec) {
                ctx.toast(tr('loadFailed'), 'danger');
                return;
            }
            const vc = {field: 'enable_config_constraints', is: '1'};
            const fs = new OSP.FieldSet([
                heading('secTrustStore'),
                {id: 'store_intermediate_certs', type: 'switch', label: tr('storeIntermediate'), help: tr('storeIntermediateHelp')},
                {id: 'install_crls', type: 'switch', label: tr('installCrls'), help: tr('installCrlsHelp')},
                {id: 'fetch_crls', type: 'switch', label: tr('fetchCrls'), help: tr('fetchCrlsHelp')},
                heading('secConstraints'),
                {id: 'enable_legacy_sect', type: 'switch', label: tr('legacySect'), help: tr('legacySectHelp')},
                {id: 'enable_config_constraints', type: 'switch', label: tr('constraints'), help: tr('constraintsHelp')},
                {id: 'MinProtocol', type: 'select', label: tr('minProtocol'), visibleWhen: vc},
                {id: 'MinProtocol_DTLS', type: 'select', label: tr('minProtocolDtls'), visibleWhen: vc},
                {id: 'CipherString', type: 'listbox', size: 6, label: tr('cipherString'), help: tr('cipherStringHelp'), visibleWhen: vc},
                {id: 'Ciphersuites', type: 'listbox', size: 5, label: tr('cipherSuites'), visibleWhen: vc},
                {id: 'SignatureAlgorithms', type: 'listbox', size: 6, label: tr('sigAlgs'), visibleWhen: vc},
                {id: 'groups', type: 'listbox', size: 5, label: tr('dhGroups'), visibleWhen: vc}
            ], {idPrefix: 'opc_trust'});
            const alertNode = errorBox();
            const rows = el('div', {class: 'osp-rows osp-rows--compact'});
            const ok = el('button', {type: 'button', class: 'btn btn-primary'}, [icon('fa-check'), el('span', {text: tr('ok')})]);
            /* read only (System: Admin Profiles): no OK, Cancel becomes Close */
            const ro = !!(OSP.isReadOnly && OSP.isReadOnly());
            const cancel = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr(ro ? 'close' : 'cancel')}));
            ok.addEventListener('click', () => {
                ok.disabled = true;
                alertNode.hidden = true;
                L.api.post(TRUST + 'settings/set', {trust: fs.serialize()}).then((r) => {
                    const d = r.data || {};
                    if (!r.ok || d.result !== 'saved') {
                        ok.disabled = false;
                        const un = fs.showErrors(d.validations || {}, 'trust');
                        showError(alertNode, tr('saveFailed'), un.map((u) => u[0] + ': ' + u[1]));
                        return;
                    }
                    L.api.post(TRUST + 'settings/reconfigure').then(() => {
                        ok.disabled = false;
                        layer.close();
                        ctx.toast(tr('saved'));
                    });
                });
            });
            const layer = OSP.Slideout.open({title: tr('trustSettings'), subtitle: tr('trustSettingsSub'), size: 'wide',
                body: [alertNode, el('form', {class: 'osp-form osp-form--compact opc-trust-form', novalidate: true,
                    on: {submit: (e) => e.preventDefault()}}, rows)], footer: ro ? [cancel] : [ok, cancel]});
            fs.setRecord(rec);
            fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
        });
    }

    /* ------------------------------------------------------------------------------------- system store */

    /** read only, searchable view of the operating system trust bundle (not listed on the page) */
    function systemStore() {
        const search = el('input', {type: 'search', class: 'form-control input-sm', placeholder: tr('search'), 'aria-label': tr('search'),
            'data-osp-read': '1'});
        const count = el('span', {class: 'opc-muted'});
        const tbody = el('tbody', {}, el('tr', {}, el('td', {colspan: '4', class: 'opc-muted', text: '…'})));
        let rows = [];
        const paint = () => {
            const q = search.value.trim().toLowerCase();
            const shown = rows.filter((r) => !q || (r.name + ' ' + r.organization + ' ' + r.local).toLowerCase().indexOf(q) !== -1);
            clear(tbody);
            shown.forEach((r) => tbody.appendChild(el('tr', {}, [
                el('td', {text: r.name}), el('td', {text: r.organization}), el('td', {class: 'opc-date', text: ctx.fmtDate(r.expires)}),
                el('td', {}, r.local ? el('span', {class: 'opc-chip', title: r.local, text: tr('sysStoreAdded')}) : el('span', {class: 'opc-muted', text: tr('sysStoreOs')}))
            ])));
            count.textContent = fmt('sysStoreCount', shown.length, rows.length);
        };
        search.addEventListener('input', paint);
        const close = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}}, el('span', {text: tr('close')}));
        const layer = OSP.Slideout.open({title: tr('sysStore'), subtitle: tr('sysStoreSub'), size: 'wide', body: [
            note(tr('sysStoreNote')),
            el('div', {class: 'opc-sys-tools'}, [search, count]),
            el('table', {class: 'table table-condensed opc-crl-table opc-sys-table'}, [
                el('thead', {}, el('tr', {}, [el('th', {text: tr('name')}), el('th', {text: tr('organization')}), el('th', {text: tr('expires')}),
                    el('th', {text: tr('source')})])),
                tbody
            ])
        ], footer: [close]});
        L.api.get(API + 'system_store').then((res) => {
            rows = res.ok && res.data.rows ? res.data.rows : [];
            paint();
        });
        return layer;
    }

    PC.Trust = {
        systemStore: systemStore,
        init: function (context) {
            ctx = context;
        },
        createCert: createCert,
        createCsr: createCsr,
        importCert: importCert,
        signCsr: signCsr,
        createCa: createCa,
        editCrl: editCrl,
        edit: edit,
        reissue: reissue,
        canReissue: canReissue,
        revoke: revoke,
        canRevoke: canRevoke,
        download: download,
        details: details,
        openSettings: openSettings
    };
}(window, jQuery));
