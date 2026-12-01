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
 * User & Authentication > Authentication Settings. API: /api/policy_user/settings/.
 */
(function (window) {
    'use strict';

    const OSP = window.OSPolicy;
    const UA = OSP.UserAuth;
    const {L, el} = UA;
    const API = '/api/policy_user/settings/';

    UA.pages.settings = function () {
        document.getElementById('ua_list').hidden = true;
        document.getElementById('ua_editor').hidden = false;
        UA.O.formUi();
        L.api.get(API + 'get').then(function (res) {
            const meta = Object.assign({certificates: []}, (res.ok && res.data.meta) || {});
            const form = new OSP.Form('#ua_editor', {
                modelKey: 'settings',
                getUrl: API + 'get',
                addUrl: API + 'set',
                setUrl: API + 'set',
                uuid: '',
                returnUrl: '/ui/policy_user/settings',
                advancedDefaults: false,
                title: () => 'Authentication Settings',
                sections: [
                    {id: 'main', fields: [
                        {id: 'auth_timeout', type: 'number', label: 'Authentication timeout (minutes)',
                            help: 'How long a firewall user stays identified on its address without a lifetime of its own (login prompt, later sign-in sources). Web filter sign-ins use the warning interval of their profile.'},
                        {id: 'timeout_type', type: 'toggle', label: 'Timeout type', options: [
                            {value: 'idle', label: 'Idle'}, {value: 'hard', label: 'Hard'}, {value: 'new_session', label: 'New session'}
                        ]},
                        {id: 'prompt', type: 'toggle', label: 'Authentication prompt', options: [
                            {value: 'off', label: 'Off'}, {value: 'needed', label: 'When needed'}, {value: 'always', label: 'Always'}
                        ], help: 'Login page for unidentified users on policies with a user / group (comes with the User/group field of the firewall policy). Off: unidentified users simply do not match those policies.'},
                        {id: 'certificate', type: 'select', label: 'Certificate', options: () => meta.certificates,
                            help: 'Certificate of the HTTPS login page (used by the login prompt).'}
                    ]},
                    {id: 'lock_s', title: 'Lockout', fields: [
                        {id: 'lockout_threshold', type: 'number', label: 'Failed logins before lockout',
                            help: 'Per source address; the web filter sign-in page uses its own limit today (5 in 5 minutes).'},
                        {id: 'lockout_duration', type: 'number', label: 'Lockout duration (seconds)'}
                    ]}
                ],
                onSaved: (data, f) => { f.initial = f.fieldset.snapshot(); f._paintDirty(); },
                aside: (frm, node) => UA.aside(frm, node, () => API + 'set', [
                    'Settings of firewall user authentication. Administrator logins have their own settings in System > Settings.'
                ], [{href: '/ui/policy_user/monitor', icon: 'fa-eye', text: 'Firewall User Monitor'}])
            });
            form.load();
        });
    };
})(window);
