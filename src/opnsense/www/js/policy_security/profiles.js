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
 * Client helper for the Security Profiles section of the policy editor (and the overview page).
 * The server is the single source of truth (compatibility matrix, engine status, profile lists):
 *
 *   PolicySecurity.options(mode, action) -> Promise<{mode, action, notes, types: {type: {label, field, page,
 *       state, reason, available, unavailable_reason, install, installed, profiles: [...]}}}>
 *   PolicySecurity.fieldStates(options)  -> {type: {visible, disabled, hint, state}}
 *       visible: false for hidden types (deny, AntiVirus in flow mode, ...), disabled: engine missing,
 *       hint: limitation (limited) or install hint (disabled)
 *   PolicySecurity.selectOptions(options, type, current) -> [{value, label, disabled, title}] (first: none)
 *   PolicySecurity.validate(mode, action, selections) -> Promise<{result, errors, warnings}>
 *   PolicySecurity.matrix() -> Promise<full matrix + engine components>
 *
 * Everything returned is plain data; render it as text (OSPolicy.util.el), never as HTML.
 */
(function (window) {
    'use strict';

    const API = '/api/policy_security/';
    const cache = {};

    /*
     * The framework sends API answers to GUI sessions HTML-escaped (&amp; &lt; &gt;, see OSPolicy.util.decodeResponse);
     * undo that exactly once, so texts such as "System > Settings" are shown as written.
     */
    function decode(value) {
        if (typeof value === 'string') {
            return value.indexOf('&') === -1 ? value
                : value.replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&');
        }
        if (Array.isArray(value)) {
            return value.map(decode);
        }
        if (value && typeof value === 'object') {
            const out = {};
            Object.keys(value).forEach((key) => { out[decode(key)] = decode(value[key]); });
            return out;
        }
        return value;
    }

    /* jQuery ajax: the OPNsense layout adds the CSRF header to every jQuery request */
    function request(method, url, body) {
        return new Promise(function (resolve, reject) {
            window.jQuery.ajax({
                url: url,
                type: method,
                dataType: 'json',
                contentType: body !== undefined ? 'application/json' : undefined,
                data: body !== undefined ? JSON.stringify(body) : undefined,
                global: false
            }).done(function (data) {
                resolve(decode(data));
            }).fail(function (xhr) {
                reject(new Error(url + ': HTTP ' + xhr.status));
            });
        });
    }

    const PolicySecurity = {
        TYPES: ['antivirus', 'webfilter', 'dnsfilter', 'appcontrol', 'ips', 'ssl'],

        options: function (mode, action, refresh) {
            const key = String(mode) + '/' + String(action || 'accept');
            if (!cache[key] || refresh) {
                cache[key] = request('GET', API + 'profiles/options?mode=' + encodeURIComponent(mode) +
                    '&action=' + encodeURIComponent(action || 'accept')).catch(function (err) {
                    delete cache[key];
                    throw err;
                });
            }
            return cache[key];
        },

        matrix: function () {
            return request('GET', API + 'matrix/get');
        },

        validate: function (mode, action, selections) {
            return request('POST', API + 'matrix/validate', {mode: mode, action: action, selections: selections || {}});
        },

        fieldStates: function (options) {
            const result = {};
            const types = (options && options.types) || {};
            Object.keys(types).forEach(function (type) {
                const t = types[type];
                const visible = t.state !== 'hidden';
                result[type] = {
                    visible: visible,
                    disabled: visible && !t.available,
                    state: t.state,
                    planned: !!t.planned,
                    hint: !visible ? t.reason : (!t.available ? t.unavailable_reason : t.reason)
                };
            });
            return result;
        },

        selectOptions: function (options, type, current, noneLabel) {
            const t = options && options.types && options.types[type];
            const list = [{value: '', label: noneLabel || '', disabled: false, title: ''}];
            if (!t) {
                return list;
            }
            let seen = false;
            (t.profiles || []).forEach(function (p) {
                seen = seen || p.uuid === current;
                list.push({value: p.uuid, label: p.name, disabled: !p.available, title: p.reason || p.description || ''});
            });
            if (current && !seen) {
                /* stored but no longer selectable (hidden in this mode or deleted): keep it visible, flagged */
                list.push({value: current, label: current, disabled: true, title: t.reason || ''});
            }
            return list;
        }
    };

    window.PolicySecurity = PolicySecurity;
})(window);
