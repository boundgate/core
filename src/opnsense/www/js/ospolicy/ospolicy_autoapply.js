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
 * Apply on save (no separate "Apply" step): the API applies every saved change and answers
 * {applied: true|false|'deferred', apply_error}. This shows a small "Saved" toast, or a red banner with the
 * error and "Retry" when the apply failed (the running configuration was left as it was).
 *
 *   const aa = OSPolicy.AutoApply.attach('#policy_list', {
 *       retryUrl: '/api/policy/policy/apply',         POST, answers {status: ok|failed, applied, apply_error}
 *       statusUrl: '/api/policy/policy/apply_status', GET on load: show a failure left from an earlier change
 *       flashKey: 'ospolicy.flash.policy',            edit pages store their save result under this key
 *       onApplied: () => list.reload()
 *   });
 *   aa.handle(res)          a L.api.post() result {ok, data} (or an array of them), returns res
 *   aa.wrap(promise)        same, for a promise of such results
 *   OSPolicy.AutoApply.flash(key, data)   on an edit page before leaving
 *   OSPolicy.AutoApply.toast(text, type)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy = window.OSPolicy || {};
    /* answers as stored text (ospolicy_form.js: OSPolicy.util.decodeResponse), unchanged without it */
    const decodeResponse = (data) => (OSP.util && OSP.util.decodeResponse ? OSP.util.decodeResponse(data) : data);

    const t = Object.assign({
        saved: 'Saved',
        savedApplied: 'Saved and applied',
        applied: 'Applied',
        notApplied: 'Saved, but not applied:',
        notAppliedHelp: 'The running configuration was not changed.',
        retry: 'Retry',
        retrying: 'Applying...',
        details: 'Details',
        dismiss: 'Dismiss'
    }, OSP.autoApplyI18n || {});

    const LOG_URL = '/ui/diagnostics/log/core/system';

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        Object.keys(attrs || {}).forEach((key) => {
            const value = attrs[key];
            if (key === 'text') {
                node.textContent = value;
            } else if (key === 'on') {
                Object.keys(value).forEach((ev) => node.addEventListener(ev, value[ev]));
            } else if (value !== undefined && value !== null && value !== false) {
                node.setAttribute(key, value === true ? '' : value);
            }
        });
        [].concat(children || []).forEach((child) => {
            if (child !== null && child !== undefined) {
                node.appendChild(typeof child === 'string' ? document.createTextNode(child) : child);
            }
        });
        return node;
    }

    let toastHost = null;
    function toast(text, type) {
        if (!toastHost || !document.body.contains(toastHost)) {
            toastHost = el('div', {class: 'ospaa-toasts', 'aria-live': 'polite', role: 'status'});
            document.body.appendChild(toastHost);
        }
        const node = el('div', {class: 'ospaa-toast ospaa-toast--' + (type || 'success')}, [
            el('i', {class: 'fa fa-fw ' + (type === 'danger' ? 'fa-exclamation-circle' : (type === 'warning' ? 'fa-exclamation-triangle' : 'fa-check-circle')), 'aria-hidden': 'true'}),
            el('span', {text: text})
        ]);
        toastHost.appendChild(node);
        window.requestAnimationFrame(() => node.classList.add('is-in'));
        window.setTimeout(() => {
            node.classList.remove('is-in');
            window.setTimeout(() => node.remove(), 300);
        }, 2600);
    }

    function flash(key, data) {
        if (key) {
            try {
                sessionStorage.setItem(key, JSON.stringify({
                    applied: data ? data.applied : undefined,
                    apply_error: data ? data.apply_error : undefined
                }));
            } catch (e) {
                /* storage unavailable: no toast on the list page */
            }
        }
    }

    class Attached {
        constructor(target, opts) {
            const anchor = typeof target === 'string' ? document.querySelector(target) : (target && target.jquery ? target[0] : target);
            this.opts = Object.assign({}, opts || {});
            this.retrying = false;
            this.retryBtn = el('button', {type: 'button', class: 'btn btn-default btn-xs ospaa-retry', on: {click: () => this.retry()}}, [
                el('i', {class: 'fa fa-fw fa-refresh', 'aria-hidden': 'true'}), el('span', {text: t.retry})
            ]);
            this.message = el('span', {class: 'ospaa-banner-error'});
            this.banner = el('div', {class: 'ospaa-banner', role: 'alert', hidden: true}, [
                el('i', {class: 'fa fa-fw fa-exclamation-triangle ospaa-banner-icon', 'aria-hidden': 'true'}),
                el('strong', {text: t.notApplied}),
                this.message,
                el('span', {class: 'ospaa-banner-help', text: ' ' + t.notAppliedHelp + ' '}),
                el('span', {class: 'ospaa-banner-actions'}, [
                    this.retryBtn,
                    el('a', {class: 'btn btn-default btn-xs', href: LOG_URL, target: '_blank', rel: 'noopener'}, [
                        el('i', {class: 'fa fa-fw fa-external-link', 'aria-hidden': 'true'}), el('span', {text: t.details})
                    ]),
                    el('button', {type: 'button', class: 'close', title: t.dismiss, 'aria-label': t.dismiss, on: {click: () => this.hide()}},
                        el('span', {'aria-hidden': 'true', text: '×'}))
                ])
            ]);
            if (anchor && anchor.parentNode) {
                anchor.parentNode.insertBefore(this.banner, anchor);
            } else {
                document.body.insertBefore(this.banner, document.body.firstChild);
            }
            this._consumeFlash();
            if (this.opts.statusUrl) {
                $.ajax({type: 'GET', url: this.opts.statusUrl, dataType: 'json', global: false}).done((data) => {
                    if (data && data.applied === false) {
                        this.show(decodeResponse(data.apply_error));
                    }
                });
            }
        }

        _consumeFlash() {
            const key = this.opts.flashKey;
            if (!key) {
                return;
            }
            let data = null;
            try {
                data = JSON.parse(sessionStorage.getItem(key) || 'null');
                sessionStorage.removeItem(key);
            } catch (e) {
                data = null;
            }
            if (data) {
                this.handleData(data);
            }
        }

        show(error) {
            this.message.textContent = String(error || '');
            this.banner.hidden = false;
        }

        hide() {
            this.banner.hidden = true;
        }

        /** a response body of a saving call */
        handleData(data) {
            if (!data || data.applied === 'deferred') {
                return;
            }
            if (data.applied === false) {
                this.show(data.apply_error);
                toast(t.notApplied.replace(/:$/, ''), 'danger');
                return;
            }
            this.hide();
            const warnings = Array.isArray(data.apply_warnings) ? data.apply_warnings.filter(Boolean) : [];
            if (warnings.length) {
                toast(t.savedApplied + ' · ' + warnings.join(' · '), 'warning');
                return;
            }
            toast(data.applied === true ? t.savedApplied : t.saved);
        }

        /** {ok, data} or an array of them (multi row operations): the last apply decides */
        handle(res) {
            const list = [].concat(res || []).filter((r) => r && r.ok && r.data);
            const applying = list.filter((r) => r.data.applied !== undefined && r.data.applied !== 'deferred');
            const failed = applying.filter((r) => r.data.applied === false);
            if (failed.length) {
                this.handleData(failed[failed.length - 1].data);
            } else if (applying.length) {
                this.handleData(applying[applying.length - 1].data);
            } else if (list.length && list.some((r) => r.data.applied === undefined)) {
                this.handleData({});
            }
            return res;
        }

        /**
         * Multi row change: fn(item, defer) => promise of {ok, data}, called one after another (config
         * writes take a lock). All but the last call pass defer = true (add "autoapply=0" with defer()),
         * so the API applies once. When the last call changed nothing (no apply), retryUrl applies.
         */
        batch(items, fn) {
            const results = [];
            return items.reduce((p, item, idx) => p.then(() => fn(item, idx < items.length - 1).then((r) => { results.push(r); })),
                Promise.resolve()).then(() => {
                const last = results[results.length - 1];
                const deferred = results.some((r) => r && r.ok && r.data && r.data.applied === 'deferred');
                if (deferred && !(last && last.ok && last.data && typeof last.data.applied === 'boolean') && this.opts.retryUrl) {
                    return new Promise((resolve) => ajaxCall(this.opts.retryUrl, {}, (data, status) => {
                        this.handle({ok: status === 'success', data: decodeResponse(data || {})});
                        resolve(results);
                    }));
                }
                this.handle(results);
                return results;
            });
        }

        /**
         * Pages on stock grids / forms (UIBootgrid, SimpleActionButton): show the apply result of every
         * POST to a URL matching `pattern` whose answer carries "applied" (see AutoApplyTrait).
         */
        watch(pattern) {
            $(document).ajaxComplete((e, xhr, settings) => {
                const data = xhr && xhr.responseJSON;
                if (settings && /post/i.test(settings.type || '') && pattern.test(settings.url || '') &&
                    data && typeof data === 'object' && data.applied !== undefined) {
                    this.handleData(data);
                }
            });
            return this;
        }

        wrap(promise) {
            return Promise.resolve(promise).then((res) => this.handle(res));
        }

        retry() {
            if (!this.opts.retryUrl || this.retrying) {
                return Promise.resolve(false);
            }
            this.retrying = true;
            this.retryBtn.disabled = true;
            this.retryBtn.querySelector('i').className = 'fa fa-fw fa-spinner fa-pulse';
            this.retryBtn.querySelector('span').textContent = t.retrying;
            return run(this.opts.retryUrl).then((result) => {
                this.retrying = false;
                this.retryBtn.disabled = false;
                this.retryBtn.querySelector('i').className = 'fa fa-fw fa-refresh';
                this.retryBtn.querySelector('span').textContent = t.retry;
                if (!result.applied) {
                    this.show(result.apply_error);
                    return false;
                }
                this.hide();
                toast(t.applied);
                if (typeof this.opts.onApplied === 'function') {
                    this.opts.onApplied();
                }
                return true;
            });
        }

        /**
         * Pages over a stock model whose API does not apply by itself (aliases, virtual IPs): after the
         * change(s) of `promise`, POST retryUrl (the stock reconfigure) once and show the result.
         */
        afterSave(promise) {
            return Promise.resolve(promise).then((res) => {
                const list = [].concat(res || []);
                if (list.length && !list.some((r) => r && r.ok)) {
                    return res;
                }
                return run(this.opts.retryUrl).then((result) => {
                    this.handleData(result);
                    return res;
                });
            });
        }
    }

    /**
     * POST an apply / reconfigure endpoint, normalized to {applied, apply_error}
     * (understands the auto apply answers and the stock {status: "ok"} replies)
     */
    function run(url) {
        return new Promise((resolve) => ajaxCall(url, {}, (data, status) => {
            const reply = decodeResponse(data || {});
            const text = String(reply.status || '').trim();
            const ok = status === 'success' && (typeof reply.applied === 'boolean' ? reply.applied :
                !/error|fail/i.test(text));
            resolve(ok ? {applied: true} : {
                applied: false,
                apply_error: reply.apply_error || reply.message || text || t.notAppliedHelp
            });
        }));
    }

    OSP.AutoApply = {
        attach: (target, opts) => new Attached(target, opts),
        toast: toast,
        flash: flash,
        run: run,
        /** url with autoapply=0 when defer is set (save only, see AutoApplyTrait) */
        defer: (url, defer) => (defer ? url + (url.indexOf('?') === -1 ? '?' : '&') + 'autoapply=0' : url),
        i18n: t
    };
})(window, jQuery);
