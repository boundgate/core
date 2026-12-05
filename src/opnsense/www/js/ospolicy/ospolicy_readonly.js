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
 * Read only pages (System > Admin Profiles: the profile grants Read on the area of this page). Loaded by the
 * layout for administrators with a restricted profile only; window.OSPolicyAccess = {readOnly, profile, areas}.
 *
 * Our list / editor components honour OSPolicy.isReadOnly() themselves (no create / delete, editors with
 * disabled fields and only Close). This file covers the rest centrally:
 *   - stock dialogs (bootstrap modals of the MVC pages) and our editors: form controls disabled while shown
 *   - legacy forms: controls disabled
 *   - a "Read only" badge next to the page title
 * The write buttons themselves are hidden by css/ospolicy_readonly.css. The server refuses writes regardless.
 */
(function (window, document) {
    'use strict';
    const access = window.OSPolicyAccess || {};
    if (!access.readOnly) {
        return;
    }
    const OSP = window.OSPolicy = window.OSPolicy || {};
    OSP.i18n = OSP.i18n || {};

    /* controls that only navigate or filter stay usable */
    const KEEP = [
        '.ospl-toolbar *', '.ospl-search-input', '.bootgrid-header *', '.osp-viewtabs *', '.osp-cancel',
        '.osp-adv-btn', '.osp-help-btn', '[data-dismiss="modal"]', '.close', '[data-osp-read]', '.nav-tabs *',
        '.osp-page-head *', '.ospt-tabs *', '.btn-group.dropdown *', '.osp-aside *'
    ].join(',');

    const SCOPES = [
        '.osp-form', '.modal-dialog .modal-body', 'section.page-content-main form', '.content-box form'
    ].join(',');

    function lock(root) {
        root.querySelectorAll('input, select, textarea, button').forEach(function (node) {
            if (node.disabled || node.matches(KEEP) || !node.closest(SCOPES)) {
                return;
            }
            if (node.type === 'search' || node.type === 'hidden') {
                return;
            }
            node.disabled = true;
            node.setAttribute('data-osp-ro-locked', '1');
        });
        /* bootstrap-select / tokenize widgets follow their select */
        if (window.jQuery && window.jQuery.fn && window.jQuery.fn.selectpicker) {
            window.jQuery(root).find('select.selectpicker[data-osp-ro-locked]').selectpicker('refresh');
        }
    }

    /*
     * buttons of our own pages that start an action (custom toolbars outside the shared list / editor), recognised
     * by their label; navigation, view, export, download and refresh buttons stay
     */
    const WRITE_LABEL = /^(new|add|create|delete|remove|apply|save|stop|start|clear|reset|import|upload|restart|reload|reboot|enable|disable|clone|move|renew|release|revoke|generate|install|uninstall|upgrade|sync|kill|flush|unlock|restore|run|capture|rename|assign|unassign|confirm|roll ?back|deauth(enticate)?|reserve|mark as|drain|maintenance|re-?sync|address object\b(?!s)|check now|recheck)\b/i;
    const BUTTONS = 'button, a.btn, input[type="button"], input[type="submit"]';
    const NEVER = '.ospl-search, .ospl-toolbar-right *, .osp-viewtabs *, .ospl-pagetabs *, .nav-tabs *, .osp-cancel, ' +
        '[data-dismiss="modal"], .close, [data-osp-read], .dropdown-menu *, .osp-adv-btn, .osp-help-btn, #navigation *, ' +
        '.page-head *, header *, .modal-footer .btn-default';

    function hideWriteButtons(root) {
        root.querySelectorAll(BUTTONS).forEach(function (node) {
            if (node.hasAttribute('data-osp-ro-hidden') || node.matches(NEVER)) {
                return;
            }
            const text = (node.textContent || node.value || node.getAttribute('title') || '').replace(/\s+/g, ' ').trim();
            if (text !== '' && WRITE_LABEL.test(text)) {
                node.setAttribute('data-osp-ro-hidden', '1');
                node.style.setProperty('display', 'none', 'important');
            }
        });
    }

    function badge() {
        const title = document.querySelector('.page-content-head h1, .page-content-head .breadcrumb, header.page-content-head');
        if (!title || title.querySelector('.osp-ro-badge')) {
            return;
        }
        const span = document.createElement('span');
        span.className = 'osp-ro-badge';
        /* High Availability secondary: the configuration comes from the primary (window.OSPolicyAccess.cluster) */
        const cluster = window.OSPolicyAccess && window.OSPolicyAccess.cluster === 'secondary';
        span.title = cluster ? (OSP.i18n.readOnlyCluster || 'Read only: this unit is a secondary of a High Availability cluster, make changes on the primary.')
            : (OSP.i18n.readOnlyNote || 'Read only: your administrator profile allows viewing, not changing.');
        const icon = document.createElement('i');
        icon.className = 'fa fa-eye';
        span.appendChild(icon);
        span.appendChild(document.createTextNode(' ' + (cluster ? (OSP.i18n.readOnlySecondary || 'Read only (HA secondary)')
            : (OSP.i18n.readOnly || 'Read only'))));
        (title.querySelector('h1') || title).appendChild(span);
    }

    let pending = false;
    function schedule() {
        if (pending) {
            return;
        }
        pending = true;
        window.requestAnimationFrame(function () {
            pending = false;
            lock(document);
            hideWriteButtons(document);
        });
    }

    document.addEventListener('DOMContentLoaded', function () {
        badge();
        lock(document);
        hideWriteButtons(document);
        new MutationObserver(schedule).observe(document.body, {childList: true, subtree: true});
        if (window.jQuery) {
            window.jQuery(document).on('shown.bs.modal', function (e) {
                lock(e.target);
            });
        }
    });
})(window, document);
