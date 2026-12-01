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
 * Security Profiles > Diagnostics (views/OPNsense/PolicySecurity/diagnostics.volt): look up a domain, URL or
 * address, one card per engine with its verdict and the reason chain (api/policy_security/lookup/run).
 *
 *   OSPolicy.SecurityDiag.init(selector, strings)
 *
 * Prefill from the location hash: #target=..&source=..&policy=..&mode=all (Log & Report "Look up" links), the
 * lookup then runs at once. Every value from the server is inserted as text (OSP.util.el), never as markup.
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const util = OSP.util;
    const el = util.el;
    const icon = util.icon;
    const api = OSP.List.api;
    const API = '/api/policy_security/lookup/';
    const STORE = 'ospolicy.secdiag';

    let tr = {};
    const STATUS_ICON = {ok: 'fa-check-circle', info: 'fa-info-circle', warn: 'fa-exclamation-triangle', deny: 'fa-ban', skip: 'fa-minus-circle'};
    const VERDICT_ICON = {
        allow: 'fa-check-circle', monitor: 'fa-eye', block: 'fa-ban', warning: 'fa-exclamation-triangle', authenticate: 'fa-user',
        override: 'fa-ban', na: 'fa-minus-circle', info: 'fa-info-circle'
    };
    const CARD_ICON = {
        policy: 'fa-list-ol', dnsfilter: 'fa-globe', webfilter: 'fa-filter', appcontrol: 'fa-th-large', ips: 'fa-shield',
        ssl: 'fa-unlock-alt', antivirus: 'fa-bug', isdb: 'fa-cloud', threat: 'fa-ban', route: 'fa-random'
    };

    function fmt(text) {
        const args = Array.prototype.slice.call(arguments, 1);
        let i = 0;
        return String(text).replace(/%s/g, () => String(args[i++] ?? ''));
    }

    /* L.api answers are decoded already (OSPolicy.util.decodeResponse), inserted as text */
    function plain(value) {
        return String(value ?? '');
    }

    function badge(verdict) {
        return el('span', {class: ['psd-badge', 'psd-v-' + verdict]}, [icon(VERDICT_ICON[verdict] || 'fa-circle'),
            el('span', {text: tr['v_' + verdict] || verdict})]);
    }

    function readHash() {
        const params = new URLSearchParams(window.location.hash.replace(/^#/, ''));
        const result = {};
        ['target', 'source', 'srcintf', 'policy', 'mode', 'port', 'sha256'].forEach((k) => {
            if (params.has(k)) {
                result[k] = params.get(k);
            }
        });
        return result;
    }

    function recall() {
        try {
            const v = JSON.parse(sessionStorage.getItem(STORE) || 'null');
            return v && typeof v === 'object' ? v : {};
        } catch (e) {
            return {};
        }
    }

    function remember(v) {
        try {
            sessionStorage.setItem(STORE, JSON.stringify(v));
        } catch (e) { /* storage disabled */ }
    }

    /* ------------------------------------------------------------------------------------ */
    /* result                                                                               */
    /* ------------------------------------------------------------------------------------ */

    function chainList(chain, textLines) {
        const list = el('ol', {class: 'psd-chain'});
        (chain || []).forEach(function (step) {
            const title = plain(step.text);
            textLines.push('   - ' + title);
            const lines = (step.lines || []).map(plain);
            lines.forEach((l) => textLines.push('       ' + l));
            const checks = step.checks || [];
            list.appendChild(el('li', {class: ['psd-step', 'is-' + step.status]}, [
                el('span', {class: 'psd-step-icon', 'aria-hidden': 'true'}, icon(STATUS_ICON[step.status] || 'fa-circle')),
                el('div', {class: 'psd-step-body'}, [
                    el('div', {class: 'psd-step-title'}, [
                        el('span', {text: title}),
                        step.link ? el('a', {class: 'psd-link', href: step.link, title: tr.open}, icon('fa-external-link')) : null
                    ]),
                    lines.length ? el('ul', {class: 'psd-step-lines'}, lines.map((l) => el('li', {text: l}))) : null,
                    checks.length ? el('details', {class: 'psd-checks'}, [
                        el('summary', {text: fmt(tr.checked, checks.length)}),
                        el('ol', {}, checks.map((c) => el('li', {class: 'is-' + c.result}, [
                            icon(c.result === 'match' ? 'fa-check-circle' : (c.result === 'skipped' ? 'fa-minus-circle' : 'fa-circle-o')),
                            el('span', {class: 'psd-check-name', text: plain(c.name)}),
                            el('span', {class: 'psd-check-reason', text: c.result === 'match' ? tr.matches : plain(c.reason) || tr.noMatch})
                        ])))
                    ]) : null
                ])
            ]));
        });
        return list;
    }

    function rowsTable(rows, textLines) {
        const tbody = el('tbody');
        rows.forEach(function (row) {
            const verdicts = row.verdicts || [];
            textLines.push('   ' + plain(row.profile) + ': ' + verdicts.map((v) => (v.label ? v.label + ' ' : '') +
                (tr['v_' + v.verdict] || v.verdict) + (v.because ? ' (' + plain(v.because) + ')' : '')).join(', '));
            tbody.appendChild(el('tr', {}, [
                el('td', {class: 'psd-col-profile'}, row.link ? el('a', {href: row.link, text: plain(row.profile)}) : el('span', {text: plain(row.profile)})),
                el('td', {class: 'psd-col-verdict'}, verdicts.map((v) => el('div', {class: 'psd-multi'}, [
                    v.label ? el('span', {class: 'psd-multi-label', text: v.label}) : null, badge(v.verdict)]))),
                el('td', {class: 'psd-col-reason'}, verdicts.map((v) => el('div', {class: 'psd-multi', text: plain(v.because) || '–'})).concat(
                    (row.detail || []).length ? [el('ul', {class: 'psd-step-lines'}, row.detail.map((d) => el('li', {text: plain(d)})))] : []))
            ]));
        });
        return el('table', {class: 'table table-condensed psd-rows'}, [
            el('thead', {}, el('tr', {}, [tr.profile, tr.verdict, tr.reason].map((h) => el('th', {text: h})))),
            tbody
        ]);
    }

    function renderCard(card, deciding, textLines) {
        const verdict = card.verdict || 'na';
        textLines.push('');
        textLines.push('[' + (tr['v_' + verdict] || verdict) + '] ' + plain(card.title) + (card.profile ? ' - ' + plain(card.profile.name) : '') +
            (card.headline ? ': ' + plain(card.headline) : ''));
        const hasChain = (card.chain || []).length > 0;
        const head = el('div', {class: 'psd-card-head'}, [
            el('span', {class: 'psd-card-icon', 'aria-hidden': 'true'}, icon(CARD_ICON[card.id] || 'fa-shield')),
            el('h3', {class: 'psd-card-title', text: plain(card.title)}),
            badge(verdict)
        ]);
        const meta = card.profile ? el('div', {class: 'psd-card-profile'}, [
            el('span', {class: 'psd-muted', text: plain(card.profile.label || tr.profile) + ': '}),
            card.profile.link ? el('a', {href: card.profile.link, title: tr.open}, [el('span', {text: plain(card.profile.name)}), icon('fa-external-link')]) :
                el('span', {text: plain(card.profile.name)})
        ]) : null;
        const children = [head, meta, card.headline ? el('p', {class: 'psd-headline', text: plain(card.headline)}) : null];
        if (card.rating_link) {
            /* Web Category Overrides: change the rating of this domain / URL (or edit its override) */
            children.push(el('p', {class: 'psd-rating', style: {margin: '4px 0 8px'}}, el('a', {class: 'btn btn-default btn-xs', href: card.rating_link},
                [icon('fa-tags'), el('span', {text: ' ' + (card.rated_by === 'override' ? tr.editRating : tr.overrideRating)})])));
        }
        if ((card.rows || []).length) {
            if (hasChain) {
                children.push(chainList(card.chain, textLines));
            }
            children.push(rowsTable(card.rows, textLines));
        } else if (hasChain) {
            children.push(el('details', {class: 'psd-why', open: deciding || undefined}, [
                el('summary', {}, [el('span', {text: tr.details}), el('span', {class: 'psd-muted', text: ' (' + card.chain.length + ')'})]),
                chainList(card.chain, textLines)
            ]));
        }
        return el('section', {class: ['psd-card', 'psd-card--' + verdict, deciding ? 'is-deciding' : '', (card.rows || []).length ? 'psd-card--wide' : ''],
            id: 'psd_card_' + card.id}, children);
    }

    function renderResult(target, data) {
        util.clear(target);
        const textLines = [];
        const s = data.summary || {verdict: 'info', text: ''};
        const q = data.query || {};
        textLines.push('# ' + plain(s.text));
        const facts = [];
        if (q.kind === 'domain') {
            const addrs = data.addresses || [];
            facts.push(addrs.length ? fmt(tr.resolved, q.host, addrs.join(', ')) : fmt(tr.noAddress, q.host));
            (data.cnames || []).forEach((c) => facts.push(fmt(tr.alias, c)));
        }
        if (q.source && data.destination) {
            facts.push(fmt(tr.tracedWith, q.source + (q.source_name ? ' (' + q.source_name + ')' : ''), data.destination, q.port));
        }
        facts.forEach((f) => textLines.push('# ' + f));
        target.appendChild(el('div', {class: ['psd-summary', 'psd-v-' + s.verdict], role: 'status'}, [
            icon(VERDICT_ICON[s.verdict] || 'fa-info-circle'),
            el('div', {}, [
                el('strong', {text: plain(s.text)}),
                facts.length ? el('div', {class: 'psd-facts'}, facts.map((f) => el('span', {text: f}))) : null
            ])
        ]));
        const grid = el('div', {class: 'psd-grid'});
        (data.cards || []).forEach((card) => grid.appendChild(renderCard(card, s.engine === card.id, textLines)));
        target.appendChild(grid);
        const copy = el('button', {type: 'button', class: 'btn btn-default btn-xs', on: {click: function () {
            navigator.clipboard.writeText(textLines.join('\n')).then(() => {
                copy.lastChild.textContent = tr.copied;
                setTimeout(() => { copy.lastChild.textContent = tr.copyText; }, 1500);
            });
        }}}, [icon('fa-clipboard'), el('span', {text: tr.copyText})]);
        target.appendChild(el('div', {class: 'psd-tools'}, copy));
    }

    /* ------------------------------------------------------------------------------------ */
    /* form                                                                                 */
    /* ------------------------------------------------------------------------------------ */

    function init(selector, strings) {
        tr = Object.assign({}, strings);
        Object.keys(tr).forEach((k) => { tr[k] = plain(tr[k]); });
        const root = document.querySelector(selector);
        if (!root) {
            return;
        }
        const result = el('div', {class: 'psd-result', 'aria-live': 'polite'});
        api.get(API + 'options', {}, true).then(function (res) {
            const opts = res.ok ? res.data : {interfaces: [], policies: []};
            const last = Object.assign({source: ''}, recall(), readHash());
            const fs = new OSP.FieldSet([
                {id: 'target', label: tr.target, hint: tr.targetHint, required: true, default: last.target || ''},
                {id: 'source', label: tr.source, hint: tr.sourceHint, default: last.source || ''},
                {id: 'srcintf', type: 'select', label: tr.incoming, default: last.srcintf || '',
                    options: [{value: '', label: tr.automatic}].concat((opts.interfaces || []).map((i) => ({value: i.value, label: plain(i.label)})))},
                {id: 'policy', type: 'select', label: tr.policy, default: last.policy || '',
                    options: [{value: '', label: tr.policyAuto}].concat((opts.policies || []).map((p) => ({value: p.value,
                        label: plain(p.label) + (p.enabled ? '' : ' (' + tr.disabled + ')')})))},
                {id: 'mode', type: 'toggle', label: tr.profiles, default: last.mode === 'all' ? 'all' : 'policy',
                    options: [{value: 'policy', label: tr.profilesPolicy}, {value: 'all', label: tr.profilesAll}]},
                {id: 'port', label: tr.port, hint: tr.portHint, inputMode: 'numeric', default: last.port || ''},
                {id: 'sha256', label: tr.sha256, hint: tr.sha256Hint, default: last.sha256 || ''}
            ], {idPrefix: 'psd'});
            const rec = {};
            fs.fields.forEach((f) => { rec[f.id] = f.default; });
            fs.setRecord(rec);

            const rows = el('div', {class: 'osp-rows osp-rows--compact'});
            const alert = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
            const form = el('form', {class: 'osp-form osp-form--compact psd-form', novalidate: true}, [alert, rows]);
            fs.fields.forEach((f) => rows.appendChild(fs.renderRow(f)));
            fs.updateVisibility();
            const go = el('button', {type: 'submit', class: 'btn btn-primary'}, [icon('fa-search'), el('span', {text: tr.run})]);
            root.appendChild(el('section', {class: 'psd-card psd-formcard'}, [
                el('h2', {class: 'psd-form-title', text: tr.title}),
                el('p', {class: 'psd-muted psd-intro', text: tr.intro}),
                form,
                el('div', {class: 'psd-actions'}, go)
            ]));
            root.appendChild(result);

            function values() {
                const v = {};
                fs.fields.forEach((f) => { v[f.id] = String(fs.get(f.id) ?? '').trim(); });
                return v;
            }

            function run() {
                fs.clearErrors();
                alert.hidden = true;
                const missing = fs.requiredErrors ? fs.requiredErrors() : {};
                if (missing && Object.keys(missing).length) {
                    fs.showErrors(missing);
                    return;
                }
                const v = values();
                remember(v);
                const hash = new URLSearchParams();
                Object.keys(v).forEach((k) => { if (v[k] && !(k === 'mode' && v[k] === 'policy')) { hash.set(k, v[k]); } });
                history.replaceState(null, '', '#' + hash.toString());
                go.disabled = true;
                go.lastChild.textContent = tr.running;
                api.post(API + 'run', {lookup: v}).then(function (res) {
                    go.disabled = false;
                    go.lastChild.textContent = tr.run;
                    const data = res.data || {};
                    if (data.validations) {
                        const unmatched = fs.showErrors(data.validations, 'lookup') || [];
                        if (unmatched.length) {
                            alert.textContent = unmatched.map((u) => u[1]).join(' ');
                            alert.hidden = false;
                        }
                        return;
                    }
                    if (!res.ok || data.status !== 'ok') {
                        alert.textContent = data.message || tr.failed;
                        alert.hidden = false;
                        return;
                    }
                    renderResult(result, data);
                });
            }
            form.addEventListener('submit', (e) => { e.preventDefault(); run(); });
            go.addEventListener('click', (e) => { e.preventDefault(); run(); });
            if (readHash().target) {
                run();
            }
            /* a link to another lookup (same page, new hash): take its values and run it */
            window.addEventListener('hashchange', function () {
                const h = readHash();
                if (!h.target) {
                    return;
                }
                fs.fields.forEach((f) => fs.set(f.id, h[f.id] !== undefined ? h[f.id] : (f.id === 'mode' ? 'policy' : '')));
                run();
            });
        });
    }

    OSP.SecurityDiag = {init: init};
})(window, jQuery);
