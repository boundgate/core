/*
 * Login page of the interface captive portals (Network > Interfaces, Security mode). Settings in portal.json (written
 * by the firewall with the zone template); sign-in / sign-out through the captive portal access API of the zone.
 */
(function () {
    'use strict';
    var $ = function (id) { return document.getElementById(id); };
    var API = '/api/captiveportal/access/';
    var params = new URLSearchParams(window.location.search);
    var redirurl = params.get('redirurl');
    var cfg = {};

    function request(action, data, done) {
        var xhr = new XMLHttpRequest();
        xhr.open('POST', API + action + '/', true);
        xhr.setRequestHeader('Content-Type', 'application/x-www-form-urlencoded');
        xhr.timeout = 30000;
        xhr.onload = function () {
            var answer = null;
            try { answer = JSON.parse(xhr.responseText); } catch (e) { answer = null; }
            done(answer);
        };
        xhr.onerror = xhr.ontimeout = function () { done(null); };
        var body = Object.keys(data || {}).map(function (k) {
            return encodeURIComponent(k) + '=' + encodeURIComponent(data[k]);
        }).join('&');
        xhr.send(body);
    }

    function alertText(text) {
        $('cp-alert').textContent = text;
        $('cp-alert').hidden = !text;
    }

    /* where to go after the sign-in: a specific URL, else the request that was intercepted */
    function target() {
        if (cfg.redirect === 'specific' && cfg.redirect_url) {
            return cfg.redirect_url;
        }
        if (redirurl && !/^\/?index\.html/.test(redirurl)) {
            return /^https?:\/\//i.test(redirurl) ? redirurl : 'http://' + redirurl;
        }
        return null;
    }

    function showSignedIn(state) {
        $('cp-login').hidden = true;
        $('cp-signedin').hidden = false;
        $('cp-heading').textContent = 'Connected';
        $('cp-who').textContent = state && state.userName ? ' as ' + state.userName : '';
        var to = target();
        $('cp-continue').hidden = !to;
    }

    function showLogin() {
        $('cp-signedin').hidden = true;
        $('cp-login').hidden = false;
        $('cp-accept-row').hidden = !cfg.disclaimer;
        $('cp-user').focus();
    }

    function start() {
        document.title = cfg.title || 'Sign in';
        $('cp-title').textContent = cfg.title || 'Network access';
        if (cfg.message) {
            $('cp-message').textContent = cfg.message;
            $('cp-message').hidden = false;
        }
        request('status', {}, function (state) {
            if (state && state.clientState === 'AUTHORIZED') {
                showSignedIn(state);
                return;
            }
            if (cfg.portal === 'external' && cfg.external_url) {
                /* external portal: it posts user / password to the login URL (CORS allowed for its origin) */
                var url = cfg.external_url + (cfg.external_url.indexOf('?') === -1 ? '?' : '&') +
                    'login=' + encodeURIComponent(window.location.origin + API + 'logon/') +
                    '&logout=' + encodeURIComponent(window.location.origin + API + 'logoff/') +
                    '&redirurl=' + encodeURIComponent(target() || '');
                window.location.replace(url);
                return;
            }
            if (state === null) {
                alertText('The sign-in service is not reachable. Please try again.');
            }
            showLogin();
        });
    }

    $('cp-login').addEventListener('submit', function (ev) {
        ev.preventDefault();
        alertText('');
        if (cfg.disclaimer && !$('cp-accept').checked) {
            alertText('Please accept the terms to continue.');
            return;
        }
        var user = $('cp-user').value.trim();
        var pass = $('cp-pass').value;
        if (!user || !pass) {
            alertText('Enter your username and password.');
            return;
        }
        $('cp-submit').disabled = true;
        request('logon', {user: user, password: pass}, function (state) {
            $('cp-submit').disabled = false;
            $('cp-pass').value = '';
            if (state && state.clientState === 'AUTHORIZED') {
                var to = target();
                if (to) {
                    window.location.replace(to);
                } else {
                    showSignedIn(state);
                }
            } else {
                alertText(state === null ? 'The sign-in service is not reachable. Please try again.'
                    : 'Sign-in failed. Check your username and password.');
            }
        });
    });
    $('cp-logout').addEventListener('click', function () {
        request('logoff', {}, function () { window.location.replace('/index.html'); });
    });
    $('cp-continue').addEventListener('click', function () {
        var to = target();
        if (to) {
            window.location.replace(to);
        }
    });

    var xhr = new XMLHttpRequest();
    xhr.open('GET', 'portal.json?_=' + Date.now(), true);
    xhr.onload = function () {
        try { cfg = JSON.parse(xhr.responseText) || {}; } catch (e) { cfg = {}; }
        start();
    };
    xhr.onerror = function () { start(); };
    xhr.send();
})();
