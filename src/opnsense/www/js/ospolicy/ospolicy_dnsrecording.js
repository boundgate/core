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
 * DNS query recording warning, shared by the DNS filter, Log & Report and Security Profiles pages.
 *
 * DNS filter events (blocked, monitored, "log all" queries) are only written while the Unbound statistics are
 * on, the stock dnsbl module skips its query log otherwise. Pages include the partial
 * OPNsense/PolicyDns/recording_assets (this script, its styles, translated strings) and call
 *
 *   OSPolicyDnsRecording.banner('#container', {inUseOnly: true});   prepend the banner while recording is off
 *   OSPolicyDnsRecording.hint(node);                               short inline hint (e.g. below a switch)
 *   OSPolicyDnsRecording.state().then(...)                         {stats_enabled, unbound_enabled, ...}
 *
 * Closing the banner hides it until the page is loaded again. No dependencies besides jQuery (CSRF header).
 */
(function (window, $) {
    'use strict';

    const API = '/api/policy_dns/status/';
    const SETTINGS = '/ui/unbound/general';
    const CSS = '/ui/css/ospolicy_dnsrecording.css';

    const strings = {
        title: 'DNS query statistics are off.',
        text: 'DNS filter blocks, monitored categories and “Log all queries” are not recorded: Log & Report will show no DNS filter events and Security events will miss DNS filter verdicts. Filtering itself still works.',
        turnOn: 'Turn on',
        turningOn: 'Turning on...',
        settings: 'DNS settings',
        close: 'Close',
        failed: 'The statistics could not be turned on.',
        noPermission: 'Ask an administrator with access to the Unbound DNS settings to turn them on.',
        hint: 'Not recorded while the DNS query statistics are off.'
    };

    let pending = null;
    let dismissed = false;
    const banners = [];

    function el(tag, attrs, children) {
        const node = document.createElement(tag);
        Object.keys(attrs || {}).forEach(function (key) {
            if (key === 'text') {
                node.textContent = attrs[key];
            } else if (key === 'on') {
                Object.keys(attrs.on).forEach((ev) => node.addEventListener(ev, attrs.on[ev]));
            } else if (attrs[key] !== undefined && attrs[key] !== null) {
                node.setAttribute(key, attrs[key]);
            }
        });
        [].concat(children || []).forEach((c) => c && node.appendChild(typeof c === 'string' ? document.createTextNode(c) : c));
        return node;
    }

    function icon(name) {
        return el('i', {class: 'fa fa-fw ' + name, 'aria-hidden': 'true'});
    }

    function decode(text) {
        const area = document.createElement('textarea');
        area.innerHTML = String(text);
        return area.value;
    }

    function addStyles() {
        if (!document.querySelector('link[data-ospdr]')) {
            document.head.appendChild(el('link', {rel: 'stylesheet', href: CSS, 'data-ospdr': '1'}));
        }
    }

    /* answers as stored text (ospolicy_form.js: OSPolicy.util.decodeResponse), unchanged without it */
    function decodeResponse(data) {
        const util = window.OSPolicy && window.OSPolicy.util;
        return util && util.decodeResponse ? util.decodeResponse(data) : data;
    }

    function request(type, action) {
        return new Promise(function (resolve) {
            $.ajax({url: API + action, type: type, dataType: 'json', global: false, data: type === 'POST' ? {} : undefined})
                .done((data) => resolve(data && typeof data === 'object' ? decodeResponse(data) : null))
                .fail(() => resolve(null));
        });
    }

    /* recording is "off" only when Unbound runs without statistics: without Unbound nothing is filtered at all */
    function isOff(state) {
        return !!state && state.unbound_enabled === true && state.stats_enabled === false;
    }

    function enable(button, message) {
        button.disabled = true;
        button.lastChild.textContent = ' ' + strings.turningOn;
        button.firstChild.className = 'fa fa-fw fa-spinner fa-pulse';
        return request('POST', 'enable_recording').then(function (res) {
            if (res && res.status === 'ok') {
                window.location.reload();
                return;
            }
            button.disabled = false;
            button.lastChild.textContent = ' ' + strings.turnOn;
            button.firstChild.className = 'fa fa-fw fa-power-off';
            if (message) {
                message.textContent = (res && res.message) ? decode(res.message) : strings.failed;
                message.hidden = false;
            }
        });
    }

    function buildBanner(state) {
        const message = el('div', {class: 'ospdr-error', role: 'alert', hidden: 'hidden'});
        const actions = [];
        if (state.can_enable) {
            const button = el('button', {type: 'button', class: 'btn btn-primary btn-xs ospdr-turn-on'},
                [icon('fa-power-off'), el('span', {text: ' ' + strings.turnOn})]);
            button.addEventListener('click', () => enable(button, message));
            actions.push(button);
        }
        actions.push(el('a', {class: 'ospdr-link', href: SETTINGS}, [icon('fa-cog'), el('span', {class: 'ospdr-link-text', text: strings.settings})]));
        const node = el('div', {class: 'ospdr-banner', role: 'status'}, [
            el('span', {class: 'ospdr-icon'}, icon('fa-exclamation-triangle')),
            el('div', {class: 'ospdr-body'}, [
                el('strong', {text: strings.title}),
                el('span', {text: ' ' + strings.text}),
                state.can_enable ? null : el('span', {class: 'ospdr-muted', text: ' ' + strings.noPermission}),
                message
            ]),
            el('div', {class: 'ospdr-actions'}, actions),
            el('button', {type: 'button', class: 'ospdr-close', title: strings.close, 'aria-label': strings.close, on: {click: function () {
                /* until the next page load, on every banner of this page */
                dismissed = true;
                banners.forEach((b) => b.remove());
            }}}, icon('fa-times'))
        ]);
        banners.push(node);
        return node;
    }

    const api = {
        /** translated strings from the partial, values may be HTML escaped */
        setStrings: function (values) {
            Object.keys(values || {}).forEach(function (key) {
                if (typeof values[key] === 'string' && values[key] !== '') {
                    strings[key] = decode(values[key]);
                }
            });
        },

        /** @return {Promise<object|null>} recording state, fetched once per page load */
        state: function (refresh) {
            if (!pending || refresh) {
                pending = request('GET', 'query_recording');
            }
            return pending;
        },

        isOff: isOff,

        /**
         * prepend (or with opts.append: append) the warning banner to target while recording is off
         * @param {string|Element} target container
         * @param {object} [opts] inUseOnly: only when a DNS filter profile is assigned or used by a policy
         * @return {Promise<Element|null>} the banner
         */
        banner: function (target, opts) {
            opts = opts || {};
            addStyles();
            return api.state().then(function (state) {
                const parent = typeof target === 'string' ? document.querySelector(target) : target;
                if (!parent || dismissed || !isOff(state) || (opts.inUseOnly && !state.dns_filter_in_use)) {
                    return null;
                }
                const node = buildBanner(state);
                if (opts.append) {
                    parent.appendChild(node);
                } else {
                    parent.insertBefore(node, parent.firstChild);
                }
                return node;
            });
        },

        /**
         * inline hint below a control while recording is off (e.g. the "Log blocked queries" switch)
         * @param {Element} parent node to append the hint to
         * @return {Promise<Element|null>}
         */
        hint: function (parent) {
            addStyles();
            return api.state().then(function (state) {
                if (!parent || !isOff(state) || parent.querySelector('.ospdr-hint')) {
                    return null;
                }
                const children = [icon('fa-exclamation-triangle'), el('span', {text: ' ' + strings.hint + ' '})];
                if (state.can_enable) {
                    const link = el('button', {type: 'button', class: 'ospdr-hint-action'}, [icon('fa-power-off'), el('span', {text: ' ' + strings.turnOn})]);
                    link.addEventListener('click', () => enable(link, null));
                    children.push(link);
                } else {
                    children.push(el('a', {href: SETTINGS, text: strings.settings}));
                }
                const node = el('div', {class: 'ospdr-hint'}, children);
                parent.appendChild(node);
                return node;
            });
        }
    };

    window.OSPolicyDnsRecording = api;
})(window, jQuery);
