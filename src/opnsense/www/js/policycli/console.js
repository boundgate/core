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
 *
 * CLI Console: floating terminal windows (root console menu via ttyd, proxied by the GUI web server).
 *
 *   window.OSPConsole.open()     open a new console window (used by the ">_" button in the header)
 *   window.OSPConsole.list()     open console windows
 *
 * Every window asks POST /api/policy_cli/console/open for a one-time URL and shows ttyd's own
 * client (xterm.js) from that URL in a same-origin iframe; the toolbar talks to its terminal object.
 */
(function (window, document) {
    'use strict';
    if (window.OSPConsole) {
        return;
    }

    var API = '/api/policy_cli/console/';
    var MIN_W = 420, MIN_H = 220, DOCK_H = 34;
    var consoles = [];
    var counter = 0;
    var zTop = 1040;
    var layer = null, dock = null, dockAdd = null, shield = null;

    function t(text) {
        return text;
    }

    function el(tag, cls, attrs) {
        var node = document.createElement(tag);
        if (cls) {
            node.className = cls;
        }
        Object.keys(attrs || {}).forEach(function (key) {
            if (key === 'text') {
                node.textContent = attrs[key];
            } else {
                node.setAttribute(key, attrs[key]);
            }
        });
        return node;
    }

    function post(action, payload) {
        // jQuery is on every GUI page and carries the CSRF header (ajaxSetup in the layout)
        return window.jQuery.ajax({
            type: 'POST',
            url: API + action,
            dataType: 'json',
            contentType: 'application/json',
            data: JSON.stringify(payload || {})
        });
    }

    function viewport() {
        return {w: document.documentElement.clientWidth, h: window.innerHeight - (consoles.length ? DOCK_H : 0)};
    }

    function ensureLayer() {
        if (layer) {
            return;
        }
        layer = el('div', 'osp-cli-layer');
        dock = el('div', 'osp-cli-dock', {role: 'tablist', 'aria-label': t('CLI consoles')});
        shield = el('div', 'osp-cli-shield');
        dockAdd = el('button', 'osp-cli-dock-add', {type: 'button', title: t('New CLI Console'),
            'aria-label': t('New CLI Console'), text: '+'});
        dockAdd.addEventListener('click', function () { open(); });
        dock.appendChild(dockAdd);
        document.body.appendChild(layer);
        document.body.appendChild(dock);
        document.body.appendChild(shield);
        window.addEventListener('resize', function () {
            consoles.forEach(function (con) {
                if (!con.maximized) {
                    place(con, con.rect);
                }
            });
        });
    }

    function updateDock() {
        var visible = consoles.length > 0;
        dock.classList.toggle('osp-cli-dock-visible', visible);
        document.body.classList.toggle('osp-cli-docked', visible);
        consoles.forEach(function (con) {
            con.tab.classList.toggle('active', con.focused && !con.minimized);
            con.tab.classList.toggle('minimized', con.minimized);
            con.tab.setAttribute('aria-selected', con.focused && !con.minimized ? 'true' : 'false');
        });
    }

    function place(con, rect) {
        var vp = viewport();
        var w = Math.max(MIN_W, Math.min(rect.w, vp.w));
        var h = Math.max(MIN_H, Math.min(rect.h, vp.h));
        // keep the title bar reachable
        var x = Math.min(Math.max(rect.x, 40 - w), vp.w - 80);
        var y = Math.min(Math.max(rect.y, 0), vp.h - 40);
        con.rect = {x: x, y: y, w: w, h: h};
        var s = con.win.style;
        s.left = x + 'px';
        s.top = y + 'px';
        s.width = w + 'px';
        s.height = h + 'px';
    }

    function focusConsole(con) {
        consoles.forEach(function (other) {
            other.focused = other === con;
            other.win.classList.toggle('osp-cli-focused', other === con);
        });
        con.win.style.zIndex = ++zTop;
        updateDock();
        focusTerminal(con);
    }

    function terminal(con) {
        try {
            return con.frame.contentWindow && con.frame.contentWindow.term ? con.frame.contentWindow.term : null;
        } catch (e) {
            return null;
        }
    }

    function focusTerminal(con) {
        var term = terminal(con);
        if (term && !con.minimized) {
            term.focus();
        }
    }

    function fit(con) {
        var term = terminal(con);
        if (term && typeof term.fit === 'function') {
            try {
                term.fit();
            } catch (e) { /* not yet rendered */ }
        }
    }

    function flash(con, message) {
        con.status.textContent = message;
        con.status.classList.add('visible');
        clearTimeout(con.statusTimer);
        con.statusTimer = setTimeout(function () {
            con.status.classList.remove('visible');
        }, 1800);
    }

    function setTitle(con, title) {
        con.title = title;
        con.titleNode.textContent = title;
        con.tabLabel.textContent = title;
        con.tab.title = title;
    }

    function topVisible() {
        return consoles.filter(function (other) { return !other.minimized; }).sort(function (a, b) {
            return (parseInt(a.win.style.zIndex, 10) || 0) - (parseInt(b.win.style.zIndex, 10) || 0);
        }).pop();
    }

    function minimize(con, state) {
        con.minimized = state;
        con.win.classList.toggle('osp-cli-minimized', state);
        if (state) {
            con.focused = false;
            con.win.classList.remove('osp-cli-focused');
            var next = topVisible();
            if (next) {
                focusConsole(next);
            }
            updateDock();
        } else {
            focusConsole(con);
            setTimeout(function () { fit(con); }, 0);
        }
    }

    function maximize(con, state) {
        con.maximized = state;
        con.win.classList.toggle('osp-cli-maximized', state);
        con.btnMax.querySelector('i').className = state ? 'fa fa-window-restore' : 'fa fa-window-maximize';
        con.btnMax.title = state ? t('Restore') : t('Maximize');
        if (!state) {
            place(con, con.rect);
        }
        setTimeout(function () { fit(con); }, 0);
        focusTerminal(con);
    }

    function bufferText(term) {
        var buffer = term.buffer.active, lines = [];
        for (var i = 0; i < buffer.length; i++) {
            var line = buffer.getLine(i);
            lines.push(line ? line.translateToString(true) : '');
        }
        while (lines.length && lines[lines.length - 1] === '') {
            lines.pop();
        }
        return lines.join('\n') + '\n';
    }

    function copyText(text) {
        if (navigator.clipboard && window.isSecureContext) {
            return navigator.clipboard.writeText(text);
        }
        return new Promise(function (resolve, reject) {
            var area = el('textarea', 'osp-cli-clip');
            area.value = text;
            document.body.appendChild(area);
            area.select();
            var ok = false;
            try {
                ok = document.execCommand('copy');
            } catch (e) { /* refused */ }
            document.body.removeChild(area);
            ok ? resolve() : reject();
        });
    }

    function rename(con) {
        if (con.titleNode.querySelector('input')) {
            return;
        }
        var input = el('input', 'osp-cli-rename', {type: 'text', maxlength: '60', 'aria-label': t('Console name')});
        input.value = con.title;
        con.titleNode.textContent = '';
        con.titleNode.appendChild(input);
        input.focus();
        input.select();
        var done = false;
        function finish(save) {
            if (done) {
                return;
            }
            done = true;
            var value = input.value.trim();
            setTitle(con, save && value ? value : con.title);
            focusTerminal(con);
        }
        input.addEventListener('keydown', function (e) {
            e.stopPropagation();
            if (e.key === 'Enter') {
                finish(true);
            } else if (e.key === 'Escape') {
                finish(false);
            }
        });
        input.addEventListener('blur', function () { finish(true); });
    }

    function save(con) {
        var term = terminal(con);
        if (!term) {
            return flash(con, t('Nothing to save'));
        }
        var stamp = new Date().toISOString().replace(/[-:]/g, '').replace('T', '-').slice(0, 15);
        var name = con.title.replace(/[^\w.-]+/g, '_') + '-' + stamp + '.txt';
        var link = el('a', null, {download: name});
        link.href = URL.createObjectURL(new Blob([bufferText(term)], {type: 'text/plain'}));
        document.body.appendChild(link);
        link.click();
        setTimeout(function () {
            URL.revokeObjectURL(link.href);
            link.remove();
        }, 1000);
        flash(con, t('Saved') + ' ' + name);
    }

    function stopSession(con) {
        if (con.session) {
            post('close', {id: con.session.id, token: con.session.token});
            con.session = null;
        }
        clearInterval(con.watch);
    }

    function close(con) {
        stopSession(con);
        con.frame.src = 'about:blank';
        con.win.remove();
        con.tab.remove();
        consoles = consoles.filter(function (other) { return other !== con; });
        var next = topVisible();
        if (next) {
            focusConsole(next);
        }
        updateDock();
    }

    function showMessage(con, text, canReconnect) {
        con.msgText.textContent = text;
        con.msgRetry.style.display = canReconnect ? '' : 'none';
        con.msg.classList.add('visible');
        if (canReconnect) {
            con.msgRetry.focus();
        }
    }

    // ttyd shows "Connection Closed" / "Press Enter to Reconnect" in its own overlay; replace it
    // with ours: the one-time URL is gone, a reconnect needs a new session.
    function watchSession(con) {
        clearInterval(con.watch);
        con.watch = setInterval(function () {
            var term = terminal(con);
            if (!term || !term.element) {
                return;
            }
            var overlay = Array.prototype.filter.call(term.element.children, function (node) {
                return node.tagName === 'DIV' && /Connection Closed|Reconnect/.test(node.textContent || '');
            })[0];
            if (overlay) {
                overlay.style.display = 'none';
                try {
                    term.options.disableStdin = true;
                } catch (e) { /* older xterm.js */ }
                clearInterval(con.watch);
                con.session = null;
                showMessage(con, t('Session ended (logout, idle timeout or closed on the firewall).'), true);
            }
        }, 1000);
    }

    function connect(con) {
        con.msg.classList.remove('visible');
        con.frame.src = 'about:blank';
        con.win.classList.add('osp-cli-loading');
        post('open').done(function (data) {
            if (!data || data.status !== 'ok') {
                con.win.classList.remove('osp-cli-loading');
                showMessage(con, (data && data.message) || t('Unable to open a console.'), true);
                return;
            }
            con.session = {id: data.id, token: data.token};
            con.frame.onload = function () {
                con.win.classList.remove('osp-cli-loading');
                var tries = 0;
                var wait = setInterval(function () {
                    if (terminal(con) || ++tries > 50) {
                        clearInterval(wait);
                        fit(con);
                        if (con.focused) {
                            focusTerminal(con);
                        }
                    }
                }, 100);
                watchSession(con);
            };
            // the web server keeps a backend it could not reach shortly disabled (e.g. a slot that
            // was just freed), so wait until ttyd answers on its small /token endpoint first
            var started = Date.now();
            (function probe() {
                fetch(data.url + 'token', {credentials: 'same-origin', cache: 'no-store'}).then(function (resp) {
                    return resp.ok;
                }, function () {
                    return false;
                }).then(function (ok) {
                    if (ok || Date.now() - started > 8000) {
                        con.frame.src = data.url;
                    } else {
                        setTimeout(probe, 300);
                    }
                });
            })();
        }).fail(function (xhr) {
            con.win.classList.remove('osp-cli-loading');
            var denied = xhr && (xhr.status === 401 || xhr.status === 403);
            showMessage(con, denied ? t('Access denied: the CLI Console privilege is required.')
                : t('Unable to open a console.'), !denied);
        });
    }

    function button(icon, title, handler) {
        var btn = el('button', 'osp-cli-btn', {type: 'button', title: title, 'aria-label': title});
        btn.appendChild(el('i', 'fa ' + icon, {'aria-hidden': 'true'}));
        btn.addEventListener('click', function (e) {
            e.stopPropagation();
            handler();
        });
        return btn;
    }

    function startPointer(con, e, mode) {
        if (e.button !== 0 || con.maximized) {
            return;
        }
        e.preventDefault();
        focusConsole(con);
        var start = {x: e.clientX, y: e.clientY, rect: Object.assign({}, con.rect)};
        var target = e.currentTarget;
        shield.style.cursor = window.getComputedStyle(target).cursor;
        shield.classList.add('visible');
        try {
            target.setPointerCapture(e.pointerId);
        } catch (err) { /* old browser */ }
        function move(ev) {
            var dx = ev.clientX - start.x, dy = ev.clientY - start.y, r = Object.assign({}, start.rect);
            if (mode === 'move') {
                r.x += dx;
                r.y += dy;
            } else {
                if (mode.indexOf('e') >= 0) {
                    r.w = start.rect.w + dx;
                }
                if (mode.indexOf('s') >= 0) {
                    r.h = start.rect.h + dy;
                }
                if (mode.indexOf('w') >= 0) {
                    r.w = Math.max(MIN_W, start.rect.w - dx);
                    r.x = start.rect.x + start.rect.w - r.w;
                }
                if (mode.indexOf('n') >= 0) {
                    r.h = Math.max(MIN_H, start.rect.h - dy);
                    r.y = start.rect.y + start.rect.h - r.h;
                }
            }
            place(con, r);
        }
        function up() {
            target.removeEventListener('pointermove', move);
            target.removeEventListener('pointerup', up);
            target.removeEventListener('pointercancel', up);
            shield.classList.remove('visible');
            fit(con);
            focusTerminal(con);
        }
        target.addEventListener('pointermove', move);
        target.addEventListener('pointerup', up);
        target.addEventListener('pointercancel', up);
    }

    function open() {
        if (!window.jQuery) {
            return null;
        }
        ensureLayer();
        counter++;
        var con = {title: t('CLI Console') + ' (' + counter + ')', minimized: false, maximized: false};

        con.win = el('section', 'osp-cli-window', {role: 'dialog', 'aria-label': con.title});
        var bar = el('header', 'osp-cli-titlebar');
        var icon = el('span', 'osp-cli-icon', {'aria-hidden': 'true', text: '>_'});
        con.titleNode = el('span', 'osp-cli-title');
        con.status = el('span', 'osp-cli-status', {'aria-live': 'polite'});
        var tools = el('div', 'osp-cli-tools');
        tools.appendChild(button('fa-pencil', t('Rename'), function () { rename(con); }));
        tools.appendChild(button('fa-eraser', t('Clear console'), function () {
            var term = terminal(con);
            if (term) {
                term.clear();
            }
            focusTerminal(con);
        }));
        tools.appendChild(button('fa-files-o', t('Copy selection'), function () {
            var term = terminal(con);
            var text = term ? term.getSelection() : '';
            if (!text) {
                flash(con, t('Select text first'));
                return focusTerminal(con);
            }
            copyText(text).then(function () { flash(con, t('Copied')); },
                function () { flash(con, t('Copy failed')); });
            focusTerminal(con);
        }));
        tools.appendChild(button('fa-download', t('Save output'), function () { save(con); }));
        tools.appendChild(el('span', 'osp-cli-sep'));
        tools.appendChild(button('fa-window-minimize', t('Minimize'), function () { minimize(con, true); }));
        con.btnMax = button('fa-window-maximize', t('Maximize'), function () { maximize(con, !con.maximized); });
        tools.appendChild(con.btnMax);
        tools.appendChild(button('fa-times', t('Close'), function () { close(con); }));
        bar.appendChild(icon);
        bar.appendChild(con.titleNode);
        bar.appendChild(con.status);
        bar.appendChild(tools);

        var body = el('div', 'osp-cli-body');
        con.frame = el('iframe', 'osp-cli-frame', {title: con.title, src: 'about:blank'});
        con.msg = el('div', 'osp-cli-msg');
        var msgCard = el('div', 'osp-cli-msg-card');
        var msgButtons = el('div', 'osp-cli-msg-buttons');
        con.msgText = el('p');
        con.msgRetry = el('button', 'btn btn-primary btn-sm', {type: 'button', text: t('New session')});
        var msgClose = el('button', 'btn btn-default btn-sm', {type: 'button', text: t('Close')});
        con.msgRetry.addEventListener('click', function () { connect(con); });
        msgClose.addEventListener('click', function () { close(con); });
        msgButtons.appendChild(con.msgRetry);
        msgButtons.appendChild(msgClose);
        msgCard.appendChild(con.msgText);
        msgCard.appendChild(msgButtons);
        con.msg.appendChild(msgCard);
        body.appendChild(con.frame);
        body.appendChild(con.msg);
        body.appendChild(el('div', 'osp-cli-spinner', {'aria-hidden': 'true'}));
        con.win.appendChild(bar);
        con.win.appendChild(body);
        ['n', 'e', 's', 'w', 'ne', 'nw', 'se', 'sw'].forEach(function (dir) {
            var handle = el('div', 'osp-cli-resize osp-cli-resize-' + dir);
            handle.addEventListener('pointerdown', function (e) { startPointer(con, e, dir); });
            con.win.appendChild(handle);
        });
        bar.addEventListener('pointerdown', function (e) {
            if (!e.target.closest('button, input')) {
                startPointer(con, e, 'move');
            }
        });
        bar.addEventListener('dblclick', function (e) {
            if (!e.target.closest('button, input')) {
                maximize(con, !con.maximized);
            }
        });
        con.win.addEventListener('pointerdown', function () {
            if (!con.focused) {
                focusConsole(con);
            }
        });

        con.tab = el('div', 'osp-cli-tab', {role: 'tab', tabindex: '0'});
        con.tab.appendChild(el('span', 'osp-cli-icon', {'aria-hidden': 'true', text: '>_'}));
        con.tabLabel = el('span', 'osp-cli-tab-label');
        con.tab.appendChild(con.tabLabel);
        var tabClose = el('button', 'osp-cli-tab-close', {type: 'button', title: t('Close'), 'aria-label': t('Close')});
        tabClose.appendChild(el('i', 'fa fa-times', {'aria-hidden': 'true'}));
        tabClose.addEventListener('click', function (e) {
            e.stopPropagation();
            close(con);
        });
        con.tab.appendChild(tabClose);
        function tabActivate() {
            if (con.minimized) {
                minimize(con, false);
            } else if (con.focused) {
                minimize(con, true);
            } else {
                focusConsole(con);
            }
        }
        con.tab.addEventListener('click', tabActivate);
        con.tab.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                tabActivate();
            }
        });

        setTitle(con, con.title);
        layer.appendChild(con.win);
        dock.insertBefore(con.tab, dockAdd);
        consoles.push(con);

        // default geometry: large, centered below the header, cascaded per window
        var vp = viewport();
        var w = Math.min(Math.max(Math.round(vp.w * 0.8), MIN_W), 1400);
        var h = Math.min(Math.max(Math.round(vp.h * 0.75), MIN_H), 900);
        var offset = ((consoles.length - 1) % 5) * 28;
        place(con, {x: Math.round((vp.w - w) / 2) + offset, y: Math.max(Math.round((vp.h - h) / 3), 8) + offset, w: w, h: h});
        focusConsole(con);
        connect(con);
        return con;
    }

    // leaving the page closes the websockets: ttyd (--once) exits and the backend logs the close

    window.OSPConsole = {
        open: function () {
            return open() ? true : false;
        },
        list: function () {
            return consoles.map(function (con) {
                return {title: con.title, minimized: con.minimized, connected: !!con.session};
            });
        }
    };
})(window, document);
