/*
 * Slate theme behaviour (loaded on MVC and legacy pages via theme_file_or_default('/js/theme.js')).
 *
 * - top bar in a layout like the reference firewall: hostname menu above the sidebar, sidebar toggle and the
 *   search (/, Ctrl+K; pages: "Section > Page", our pages first, keywords; objects such as
 *   interfaces, policies, addresses, services: "Section > Page > object" + type, opens the editor) on the left;
 *   CLI console, help, notification bell with a count and the user menu (System /
 *   Configuration flyouts, Change Password, Logout) on the right
 * - favourite star on the active sidebar entry, mirroring the stock page-title star
 * - one active sidebar entry: when a page is linked from several menu sections (e.g. Policy &
 *   Objects and To Sort), only the entry the user clicked (or the shallowest one)
 *   stays active and expanded; the page title follows that entry; the sidebar scrolls to it
 * - dashboard: the widget grid picks its column count from its own width with more steps
 *   (1 / 3 / 6 / 12 columns), so mid-size windows get fewer, wider widgets
 *
 * Only DOM sugar on top of the stock layout; every step bails out quietly when the
 * expected element is missing, so stock pages keep working unchanged.
 */
(function () {
    'use strict';
    /* our pages (os-policy) have no title bar, set before the first paint; stock pages keep theirs */
    if (/^\/ui\/policy/.test(window.location.pathname)) {
        document.documentElement.classList.add('slate-notitle');
    }
    /* Dashboard > Status is our widget page (policy_dashboard, menu Lobby.Dashboard); the stock dashboard, where
       the login lands, forwards to it when the user's menu has it (?stock keeps the stock page) */
    if (window.location.pathname === '/ui/core/dashboard' && !/[?&]stock\b/.test(window.location.search)) {
        document.documentElement.classList.add('slate-forwarding');
        var fwdStyle = document.createElement('style');
        fwdStyle.textContent = '.slate-forwarding .page-content-main{visibility:hidden}';
        document.head.appendChild(fwdStyle);
        document.addEventListener('DOMContentLoaded', function () {
            if (document.querySelector('#mainmenu a[href="/ui/policy_dashboard/status"]')) {
                window.location.replace('/ui/policy_dashboard/status' + window.location.hash);
            } else {
                document.documentElement.classList.remove('slate-forwarding');
            }
        });
    }

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) {
            e.className = cls;
        }
        if (text !== undefined) {
            e.textContent = text;
        }
        return e;
    }

    function icon(cls) {
        var i = el('i', cls);
        i.setAttribute('aria-hidden', 'true');
        return i;
    }

    // sidebar link whose href starts with path (the sidebar only lists pages the user may open)
    function menuHas(path) {
        var links = document.querySelectorAll('#mainmenu a.list-group-item[href]');
        for (var i = 0; i < links.length; i++) {
            if (links[i].getAttribute('href').indexOf(path) === 0) {
                return true;
            }
        }
        return false;
    }

    /* =====================================================================
       Top bar (layout like the reference firewall, on top of the stock header markup)

       [mark HOSTNAME v] [=] [search]                 [>_] [? v] [bell n v] [user v]

       The stock elements stay in place where they carry behaviour: the menu search form is
       moved next to the search icon (with our own input and result list instead of the stock
       typeahead), #system_status (status dialog) becomes the bell. body.slate-hdr switches the CSS over, so a failure here leaves the stock header.
       ===================================================================== */

    var INFO_KEY = 'slate-sysinfo';
    var openMenu = null;     // the open top bar dropdown {wrap, btn, menu}

    // product name and version, read once per browser session
    function systemInfo(cb) {
        var cached = null;
        try {
            cached = JSON.parse(sessionStorage.getItem(INFO_KEY) || 'null');
        } catch (e) {
            cached = null;
        }
        if (cached && cached.version) {
            cb(cached);
            return;
        }
        if (!window.fetch) {
            return;
        }
        // plain fetch: no global jQuery error dialog when the user may not read this endpoint
        window.fetch('/api/diagnostics/system/system_information', {credentials: 'same-origin'})
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
                var line = data && data.versions && data.versions[0] ? String(data.versions[0]) : '';
                var m = /^(\S+)\s+(\S+)/.exec(line);
                if (!m) {
                    return;
                }
                var info = {
                    product: m[1],
                    version: m[2].replace(/-(amd64|aarch64|arm64|armv[67]|i386|riscv64|powerpc64)$/, '')
                };
                try {
                    sessionStorage.setItem(INFO_KEY, JSON.stringify(info));
                } catch (e) {
                    /* storage disabled */
                }
                cb(info);
            })
            .catch(function () { /* no version line */ });
    }

    function menuItems(menu) {
        return Array.prototype.filter.call(menu.children, function (li) {
            return li.style.display !== 'none' && li.querySelector(':scope > a');
        }).map(function (li) { return li.querySelector(':scope > a'); });
    }

    function focusItem(menu, step, from) {
        var items = menuItems(menu);
        if (!items.length) {
            return;
        }
        var i = items.indexOf(from);
        i = i === -1 ? (step > 0 ? 0 : items.length - 1) : (i + step + items.length) % items.length;
        items[i].focus();
    }

    function closeSub(li) {
        if (li && li.classList.contains('open')) {
            li.classList.remove('open');
            li.querySelector(':scope > a').setAttribute('aria-expanded', 'false');
        }
    }

    function openSub(li, focusFirst) {
        var parent = li.parentElement;
        Array.prototype.forEach.call(parent.querySelectorAll(':scope > li.slate-sub.open'), function (o) {
            if (o !== li) {
                closeSub(o);
            }
        });
        li.classList.add('open');
        li.querySelector(':scope > a').setAttribute('aria-expanded', 'true');
        if (focusFirst) {
            focusItem(li.querySelector(':scope > .slate-menu'), 1, null);
        }
    }

    function closeDropdown(focusButton) {
        if (!openMenu) {
            return;
        }
        var m = openMenu;
        openMenu = null;
        m.wrap.classList.remove('open');
        m.btn.setAttribute('aria-expanded', 'false');
        Array.prototype.forEach.call(m.menu.querySelectorAll('li.slate-sub.open'), closeSub);
        if (focusButton) {
            m.btn.focus();
        }
    }

    function openDropdown(m, focusFirst) {
        if (openMenu && openMenu !== m) {
            closeDropdown(false);
        }
        openMenu = m;
        m.wrap.classList.add('open');
        m.btn.setAttribute('aria-expanded', 'true');
        if (focusFirst) {
            focusItem(m.menu, 1, null);
        }
    }

    // a top bar dropdown: button + menu (ul.slate-menu); nested li.slate-sub fly out to the left
    function dropdown(cls, btnContent, title) {
        var wrap = el('div', 'slate-dd ' + cls);
        var btn = el('button', 'slate-tb-btn slate-dd-toggle');
        btn.type = 'button';
        btn.setAttribute('aria-haspopup', 'menu');
        btn.setAttribute('aria-expanded', 'false');
        if (title) {
            btn.title = title;
            btn.setAttribute('aria-label', title);
        }
        btnContent.forEach(function (c) { btn.appendChild(c); });
        btn.appendChild(icon('slate-caret fa fa-caret-down'));
        var menu = el('ul', 'slate-menu');
        menu.setAttribute('role', 'menu');
        wrap.appendChild(btn);
        wrap.appendChild(menu);
        var m = {wrap: wrap, btn: btn, menu: menu};

        btn.addEventListener('click', function (e) {
            e.preventDefault();
            if (openMenu === m) {
                closeDropdown(false);
            } else {
                openDropdown(m, e.detail === 0);   // keyboard "click" (Enter/Space) focuses the first item
            }
        });
        btn.addEventListener('keydown', function (e) {
            if (e.key === 'ArrowDown') {
                e.preventDefault();
                openDropdown(m, true);
            }
        });
        menu.addEventListener('keydown', function (e) {
            var a = e.target.closest ? e.target.closest('a') : null;
            if (!a || !menu.contains(a)) {
                return;
            }
            var li = a.parentElement;
            var list = li.parentElement;
            var sub = li.classList.contains('slate-sub');
            var inSub = list !== menu;
            switch (e.key) {
            case 'ArrowDown':
                e.preventDefault();
                focusItem(list, 1, a);
                break;
            case 'ArrowUp':
                e.preventDefault();
                focusItem(list, -1, a);
                break;
            case 'Home':
            case 'End':
                e.preventDefault();
                focusItem(list, e.key === 'Home' ? 1 : -1, null);
                break;
            case 'ArrowLeft':      // submenus fly out to the left
            case 'ArrowRight':
            case 'Enter':
            case ' ':
                if (sub) {
                    e.preventDefault();
                    openSub(li, true);
                } else if (inSub && e.key.indexOf('Arrow') === 0) {
                    e.preventDefault();
                    var owner = list.parentElement;
                    closeSub(owner);
                    owner.querySelector(':scope > a').focus();
                } else if (e.key === ' ') {
                    e.preventDefault();
                    a.click();
                }
                break;
            case 'Escape':
                e.preventDefault();
                e.stopPropagation();
                if (inSub) {
                    var parentLi = list.parentElement;
                    closeSub(parentLi);
                    parentLi.querySelector(':scope > a').focus();
                } else {
                    closeDropdown(true);
                }
                break;
            case 'Tab':
                closeDropdown(false);
                break;
            }
        });
        return m;
    }

    function menuItem(menu, label, href, iconCls, onClick) {
        var li = el('li');
        li.setAttribute('role', 'none');
        var a = el('a');
        a.setAttribute('role', 'menuitem');
        a.href = href || '#';
        a.tabIndex = -1;
        a.appendChild(icon('slate-mi-icon ' + (iconCls || '')));
        a.appendChild(el('span', 'slate-mi-label', label));
        if (onClick) {
            a.addEventListener('click', function (e) {
                e.preventDefault();
                closeDropdown(false);
                onClick();
            });
        }
        li.appendChild(a);
        menu.appendChild(li);
        return li;
    }

    function menuDivider(menu) {
        var li = el('li', 'slate-divider');
        li.setAttribute('role', 'separator');
        menu.appendChild(li);
        return li;
    }

    function menuHeader(menu, text, cls) {
        var li = el('li', 'slate-menu-head ' + (cls || ''), text);
        li.setAttribute('role', 'presentation');
        menu.appendChild(li);
        return li;
    }

    // "System >" style entry with its own flyout list
    function subMenu(menu, label, iconCls) {
        var li = menuItem(menu, label, '#', iconCls);
        li.classList.add('slate-sub');
        var a = li.querySelector('a');
        a.setAttribute('aria-haspopup', 'menu');
        a.setAttribute('aria-expanded', 'false');
        a.appendChild(icon('slate-sub-arrow fa fa-angle-right'));
        var list = el('ul', 'slate-menu slate-submenu');
        list.setAttribute('role', 'menu');
        li.appendChild(list);
        var timer = null;
        a.addEventListener('click', function (e) {
            e.preventDefault();
            if (li.classList.contains('open')) {
                closeSub(li);
            } else {
                openSub(li, e.detail === 0);
            }
        });
        li.addEventListener('mouseenter', function () {
            clearTimeout(timer);
            timer = setTimeout(function () { openSub(li, false); }, 60);
        });
        li.addEventListener('mouseleave', function () {
            clearTimeout(timer);
            timer = setTimeout(function () { closeSub(li); }, 250);
        });
        return list;
    }

    // hide entries for pages the sidebar does not offer (no privilege), keep tidy separators
    function pruneMenu(menu) {
        Array.prototype.forEach.call(menu.querySelectorAll('a[data-need]'), function (a) {
            if (document.getElementById('mainmenu') && !menuHas(a.getAttribute('data-need'))) {
                a.parentElement.style.display = 'none';
            }
        });
        [menu].concat(Array.prototype.slice.call(menu.querySelectorAll('.slate-submenu'))).forEach(function (list) {
            var prev = null;
            Array.prototype.forEach.call(list.children, function (li) {
                if (li.style.display === 'none') {
                    return;
                }
                if (li.classList.contains('slate-divider')) {
                    li.style.display = (!prev || prev.classList.contains('slate-divider')) ? 'none' : '';
                }
                if (li.style.display !== 'none') {
                    prev = li;
                }
            });
            if (prev && prev.classList.contains('slate-divider')) {
                prev.style.display = 'none';
            }
            var owner = list.parentElement;
            if (list !== menu && owner && !menuItems(list).length) {
                owner.style.display = 'none';
            }
        });
    }

    function need(li, path) {
        li.querySelector('a').setAttribute('data-need', path);
        return li;
    }

    // entry of the header menus that the administrator's profile decides (ownAccess)
    function gate(li, key) {
        li.querySelector('a').setAttribute('data-gate', key);
        return li;
    }

    /*
     * os-policy (System: Administrators): which header menu entries the logged in administrator may use
     * (GET /api/policy_admin/self/menu, e.g. no Reboot for a Read profile, no Backup for non super_admin).
     * Cached per user for the session; without the plugin or the privilege nothing is hidden.
     */
    var ownAccessItems = null;
    function ownAccess(user, cb) {
        var done = cb;
        cb = function (items) {
            ownAccessItems = items;
            done(items);
        };
        var key = 'slate.ownAccess.' + user;
        var cached = null;
        try {
            cached = JSON.parse(sessionStorage.getItem(key) || 'null');
        } catch (e) {
            cached = null;
        }
        if (cached) {
            cb(cached);
        }
        if (!window.fetch) {
            return;
        }
        window.fetch('/api/policy_admin/self/menu', {credentials: 'same-origin'})
            .then(function (r) { return r.ok ? r.json() : null; })
            .then(function (data) {
                if (data && data.items) {
                    try {
                        sessionStorage.setItem(key, JSON.stringify(data.items));
                    } catch (e) {
                        /* private mode */
                    }
                    cb(data.items);
                }
            })
            .catch(function () {});
    }

    function dialog(title, body) {
        if (window.BootstrapDialog) {
            window.BootstrapDialog.show({
                title: title,
                message: body,
                cssClass: 'slate-info-dialog',
                buttons: [{label: 'Close', action: function (d) { d.close(); }}]
            });
        }
    }

    function shortcutsDialog() {
        var rows = [
            ['/', 'Ctrl+K', 'Search pages and objects'],
            ['Esc', '', 'Close the search, a menu or a dialog'],
            ['A', '', 'Show advanced options (forms)'],
            ['H', '', 'Show all help texts (forms)'],
            ['F', '', 'Maximize / restore the grid']
        ];
        var table = el('table', 'table table-condensed slate-keys');
        rows.forEach(function (r) {
            var tr = el('tr');
            var keys = el('td');
            [r[0], r[1]].filter(Boolean).forEach(function (k, i) {
                if (i) {
                    keys.appendChild(document.createTextNode(' or '));
                }
                keys.appendChild(el('kbd', '', k));
            });
            tr.appendChild(keys);
            tr.appendChild(el('td', '', r[2]));
            table.appendChild(tr);
        });
        dialog('Keyboard shortcuts', table);
    }

    // product identity from the page (MVC layout: body data attributes), else from systemInfo
    function productName() {
        return (document.body && document.body.getAttribute('data-product')) || '';
    }

    function aboutDialog(host) {
        var body = el('div');
        var dl = el('dl', 'dl-horizontal slate-about');
        function row(k, v) {
            dl.appendChild(el('dt', '', k));
            var dd = el('dd', '', v);
            dl.appendChild(dd);
            return dd;
        }
        function link(text, href) {
            var a = el('a', '', text);
            a.href = href;
            if (href.indexOf('https://') === 0) {
                a.target = '_blank';
                a.rel = 'noopener noreferrer';
            }
            return a;
        }
        var upstream = (document.body && document.body.getAttribute('data-upstream')) || '';
        var product = row('Product', productName() || '...');
        var version = row('Version', '...');
        if (upstream) {
            row('Platform', upstream);
        }
        row('Hostname', host.fqdn);
        row('User', host.user);
        body.appendChild(dl);
        body.appendChild(el('p', 'slate-about-credits',
            'Boundgate is an open source firewall and routing platform. It is based on OPNsense\u00ae, ' +
            'copyright \u00a9 2014-2026 Deciso B.V. and contributors, and on FreeBSD, copyright \u00a9 The FreeBSD ' +
            'Project. OPNsense is a registered trademark of Deciso B.V.; Boundgate is an independent project and is ' +
            'not affiliated with or endorsed by Deciso B.V. or the OPNsense project.'));
        var links = el('p', 'slate-about-links');
        [link('Licence', '/ui/core/license'), link('Documentation', 'https://docs.boundgate.org/'),
            link('Source code', 'https://github.com/boundgate')].forEach(function (a, i) {
            if (i) {
                links.appendChild(document.createTextNode(' \u00b7 '));
            }
            links.appendChild(a);
        });
        body.appendChild(links);
        systemInfo(function (info) {
            product.textContent = info.product;
            version.textContent = info.version;
        });
        dialog('About', body);
    }

    // CLI console (os-policy): load its script and sheet on first use
    var consoleLoading = null;

    function loadConsole() {
        if (window.OSPConsole) {
            return Promise.resolve(window.OSPConsole);
        }
        if (consoleLoading) {
            return consoleLoading;
        }
        var js = '/ui/js/policycli/console.js';
        var css = '/ui/css/policycli/console.css';
        // version the URLs by the files' own modification time (Last-Modified / ETag)
        function version(url) {
            // (GET, not HEAD: a revalidation is a cheap 304 and Chromium reports HEAD as aborted)
            return window.fetch(url, {cache: 'no-cache', credentials: 'same-origin'})
                .then(function (r) {
                    if (!r.ok) {
                        throw new Error(url + ': ' + r.status);
                    }
                    var v = r.headers.get('Last-Modified') || r.headers.get('ETag') || '';
                    r.text().catch(function () { /* body not needed */ });
                    var h = 0;
                    for (var i = 0; i < v.length; i++) {
                        h = (h * 31 + v.charCodeAt(i)) | 0;
                    }
                    return url + '?v=' + (h >>> 0).toString(16);
                });
        }
        consoleLoading = Promise.all([version(js), version(css)]).then(function (urls) {
            return new Promise(function (resolve, reject) {
                var link = document.createElement('link');
                link.rel = 'stylesheet';
                link.href = urls[1];
                document.head.appendChild(link);
                var s = document.createElement('script');
                s.src = urls[0];
                s.onload = function () {
                    if (window.OSPConsole) {
                        resolve(window.OSPConsole);
                    } else {
                        reject(new Error('console unavailable'));
                    }
                };
                s.onerror = function () { reject(new Error('console unavailable')); };
                document.head.appendChild(s);
            });
        });
        consoleLoading.catch(function () { consoleLoading = null; });
        return consoleLoading;
    }

    function tbButton(cls, iconCls, title, onClick) {
        var b = el('button', 'slate-tb-btn ' + cls);
        b.type = 'button';
        b.title = title;
        b.setAttribute('aria-label', title);
        b.appendChild(icon(iconCls));
        b.addEventListener('click', onClick);
        return b;
    }

    /* ---------------------------------------------------------------------
       Menu search (like the reference firewall): replaces the stock typeahead. The index is the rendered
       sidebar (only entries the user can see and open; a page linked twice is listed with its
       first sidebar entry, so our sections win over To Sort),
       plus the top bar targets (user menu, CLI console). A keyword table sends
       common reference firewall / OPNsense words to our pages. Results read "Section > Page".
       Objects (interfaces, policies, addresses, services, profiles ...) come from
       /api/policy/search/index (only the types whose pages the user may open), kept in
       sessionStorage and refreshed in the background on page load when older than 60 s, so
       typing never waits for the network. Results read "Section > Page > object" with a type
       label ("Interface", "Policy #100", ...) and open the object's editor.
       --------------------------------------------------------------------- */

    var SEARCH_MAX = 12;

    // keyword -> pages, first listed page that exists wins per target group;
    // a target is a sidebar href (exact, or prefix up to a "#") or a top bar target id;
    // minPrefix: typed length before a partial word counts ("log" must not offer Logout)
    var SEARCH_KEYWORDS = [
        {words: ['interface', 'interfaces', 'vlan', 'vlans', 'lagg', 'aggregate', 'bridge', 'port', 'zone', 'zones'],
            targets: [['/ui/policy_net/interfaces']]},
        {words: ['dhcp', 'dhcp server'],
            targets: [['/ui/policy_net/dhcp'], ['/ui/policy_net/leases'], ['/ui/policy_net/devices']]},
        {words: ['lease', 'leases'], targets: [['/ui/policy_net/leases']]},
        {words: ['reservation', 'reservations', 'static lease', 'static mapping'],
            targets: [['/ui/policy_net/dhcp'], ['/ui/policy_net/devices']]},
        {words: ['device', 'devices', 'clients', 'hosts'], targets: [['/ui/policy_net/devices']]},
        {words: ['dns', 'dns server', 'unbound', 'dnsmasq', 'resolver', 'dns database'],
            targets: [['/ui/policy_net/dns']]},
        {words: ['rule', 'rules', 'firewall rules', 'firewall', 'policy', 'policies', 'firewall policy', 'ipv4 policy'],
            targets: [['/ui/policy/policy']]},
        {words: ['local-in', 'local in', 'localin', 'local-in policy', 'management', 'admin access', 'administrative access'],
            targets: [['/ui/policy/local_in']]},
        {words: ['nat', 'snat', 'source nat', 'outbound nat', 'outbound', 'central snat', 'masquerade'],
            targets: [['/ui/policy/central_snat', '/ui/firewall/source_nat']]},
        {words: ['port forward', 'port forwarding', 'dnat', 'destination nat', 'virtual ip', 'virtual ips', 'vip', 'vips'],
            targets: [['/ui/firewall/d_nat']]},
        {words: ['ip pool', 'ip pools', 'pool'], targets: [['/ui/policy/ip_pool']]},
        {words: ['alias', 'aliases', 'address', 'addresses', 'address group', 'geoip', 'geo ip', 'country', 'countries', 'fqdn'],
            targets: [['/ui/policy/address', '/ui/firewall/alias']]},
        {words: ['service', 'services', 'ports', 'service group'], targets: [['/ui/policy/service']]},
        {words: ['log', 'logs', 'traffic', 'traffic log', 'forward traffic', 'log & report'],
            targets: [['/ui/policy_report/forward']]},
        {words: ['geoip database', 'geoip db', 'maxmind', 'ipinfo', 'api key', 'auth-key', 'malwarebazaar'], targets: [['/ui/policy_updates#settings']]},
        {words: ['console', 'cli', 'cli console', 'shell', 'terminal', 'command line'], targets: [['#console']]},
        {words: ['reboot', 'restart'], targets: [['#reboot']], minPrefix: 4},
        {words: ['shutdown', 'shut down', 'halt', 'power off', 'poweroff'], targets: [['#shutdown']], minPrefix: 4},
        {words: ['firmware', 'update', 'updates', 'upgrade', 'plugins', 'packages', 'signatures'], targets: [['/ui/policy_updates', '/ui/core/firmware']]},
        {words: ['backup', 'backups', 'backup / restore', 'config backup'], targets: [['#backup']]},
        {words: ['restore', 'config restore', 'restore configuration'], targets: [['#restore']]},
        {words: ['revision', 'revisions', 'history', 'config history', 'configuration history'], targets: [['#revisions']]},
        {words: ['process monitor', 'processes', 'process', 'activity', 'top'], targets: [['#activity']]},
        {words: ['password', 'change password'], targets: [['#password']]},
        {words: ['logout', 'log out', 'sign out', 'signout'], targets: [['#logout']], minPrefix: 4}
    ];

    // top bar targets (no own sidebar entry); need: sidebar href that proves the privilege,
    // minQuery: shortest query that may list it by its name
    var SEARCH_EXTRA = {
        console: {path: ['System', 'CLI Console'], action: 'console', need: '/ui/policy_cli/console'},
        reboot: {path: ['User menu', 'System', 'Reboot'], href: '/ui/core/reboot', minQuery: 4, gate: 'reboot'},
        shutdown: {path: ['User menu', 'System', 'Shutdown'], href: '/ui/core/halt', minQuery: 4, gate: 'halt'},
        /* no sidebar entry (user menu only): the administrator's access decides (gate, /api/policy_admin/self/menu) */
        backup: {path: ['User menu', 'Configuration', 'Backup'], href: '/ui/policy_config/backup#backup', gate: 'backup'},
        restore: {path: ['User menu', 'Configuration', 'Restore'], href: '/ui/policy_config/backup#restore', gate: 'backup'},
        revisions: {path: ['User menu', 'Configuration', 'Revisions'], href: '/ui/policy_config/revisions', gate: 'history'},
        activity: {path: ['User menu', 'System', 'Process Monitor'], href: '/ui/diagnostics/activity', need: '/ui/diagnostics/activity', gate: 'activity'},
        password: {path: ['User menu', 'Change Password'], href: '/system_usermanager_passwordmg.php'},
        logout: {path: ['User menu', 'Logout'], href: '/index.php?logout', minQuery: 4}
    };

    function textOf(node) {
        return (node && node.textContent || '').replace(/\s+/g, ' ').trim();
    }

    // object types of the index: type label, the sidebar page that lists them (its menu path
    // prefixes the result; path: used when the sidebar has no such entry), order among objects
    var OBJ_TYPES = {
        interface: {label: 'Interface', page: '/ui/policy_net/interfaces', path: ['Network', 'Interfaces']},
        policy: {label: 'Policy', page: '/ui/policy/policy', path: ['Policy & Objects', 'Firewall Policy'], seq: true},
        localin: {label: 'Local-In Policy', page: '/ui/policy/local_in', path: ['Policy & Objects', 'Local-In Policy'], seq: true},
        snat: {label: 'Central SNAT', page: '/ui/policy/central_snat', path: ['Policy & Objects', 'Central SNAT'], seq: true},
        address: {label: 'Address', page: '/ui/policy/address', path: ['Policy & Objects', 'Addresses']},
        service: {label: 'Service', page: '/ui/policy/service', path: ['Policy & Objects', 'Services']},
        servicegroup: {label: 'Service Group', page: '/ui/policy/service', path: ['Policy & Objects', 'Services']},
        ippool: {label: 'IP Pool', page: '/ui/policy/ip_pool', path: ['Policy & Objects', 'IP Pools']},
        vip: {label: 'Virtual IP', page: '/ui/policy/vip', path: ['Policy & Objects', 'Virtual IPs']},
        device: {label: 'Device', page: '/ui/policy_net/devices', path: ['To Sort', 'Network (ours, to place)', 'Devices']},
        antivirus: {label: 'AntiVirus profile', page: '/ui/policy_proxy/antivirus', path: ['Security Profiles', 'AntiVirus']},
        webfilter: {label: 'Web Filter profile', page: '/ui/policy_proxy/webfilter', path: ['Security Profiles', 'Web Filter']},
        dnsfilter: {label: 'DNS Filter profile', page: '/ui/policy_dns/profile', path: ['Security Profiles', 'DNS Filter']},
        ips: {label: 'IPS profile', page: '/ui/policy_ips/ips', path: ['Security Profiles', 'Intrusion Prevention']},
        certinspect: {label: 'Certificate Inspection profile', page: '/ui/policy_proxy/ssl', path: ['Security Profiles', 'SSL/SSH Inspection']},
        ssl: {label: 'SSL/SSH Inspection profile', page: '/ui/policy_proxy/ssl', path: ['Security Profiles', 'SSL/SSH Inspection']}
    };
    var OBJ_ORDER = Object.keys(OBJ_TYPES);
    var OBJ_KEY = 'slate-search-objects';
    var OBJ_URL = '/api/policy/search/index';
    var OBJ_MAX_AGE = 60000;
    var objCache = null;            // {time, items} as stored
    var objLoading = false;
    var objListeners = [];

    function readObjects() {
        if (!objCache) {
            try {
                objCache = JSON.parse(sessionStorage.getItem(OBJ_KEY) || 'null');
            } catch (e) {
                objCache = null;
            }
            if (!objCache || !Array.isArray(objCache.items)) {
                objCache = null;
            }
        }
        return objCache;
    }

    // background refresh of the object index; never blocks, failures keep what is cached
    function refreshObjects(force) {
        var cached = readObjects();
        if (objLoading || !window.fetch || (!force && cached && Date.now() - cached.time < OBJ_MAX_AGE &&
                Date.now() >= cached.time)) {
            return;
        }
        objLoading = true;
        window.fetch(OBJ_URL, {credentials: 'same-origin', cache: 'no-store', headers: {Accept: 'application/json'}})
            .then(function (r) {
                // no access (old session, API not installed): an empty index until the next refresh
                return r.ok ? r.json() : (r.status === 401 || r.status === 403 || r.status === 404 ? {items: []} : null);
            })
            .then(function (data) {
                objLoading = false;
                if (!data || !Array.isArray(data.items)) {
                    return;
                }
                objCache = {time: Date.now(), items: data.items.filter(function (o) {
                    return o && OBJ_TYPES[o.type] && typeof o.url === 'string' && o.url.charAt(0) === '/' &&
                        o.url.charAt(1) !== '/';
                })};
                try {
                    sessionStorage.setItem(OBJ_KEY, JSON.stringify(objCache));
                } catch (e) {
                    /* storage full or disabled: this page keeps it in memory */
                }
                objListeners.forEach(function (fn) { fn(); });
            })
            .catch(function () { objLoading = false; });
    }

    function scheduleObjectRefresh() {
        if (!document.getElementById('mainmenu')) {
            // login page: the next user must not see the previous user's objects
            try {
                sessionStorage.removeItem(OBJ_KEY);
            } catch (e) {
                /* storage disabled */
            }
            return;
        }
        var run = function () { refreshObjects(false); };
        if (window.requestIdleCallback) {
            window.requestIdleCallback(run, {timeout: 2000});
        } else {
            setTimeout(run, 300);
        }
    }

    // search entries for the cached objects, prefixed with their page's menu path
    function objectEntries(index, items) {
        var pages = {};
        return items.map(function (o, n) {
            var t = OBJ_TYPES[o.type];
            if (!(t.page in pages)) {
                pages[t.page] = findTarget(index, t.page);
            }
            var page = pages[t.page];
            var name = String(o.name || '');
            var alias = String(o.alias || '');
            var seq = o.seq !== undefined && o.seq !== null ? String(o.seq) : '';
            var label = name && alias && alias.toLowerCase() !== name.toLowerCase() ? name + ' (' + alias + ')' :
                (name || alias || (seq ? '#' + seq : ''));
            var e = {
                obj: true,
                type: o.type,
                prio: OBJ_ORDER.indexOf(o.type),
                path: (page ? page.path : t.path).concat([label]),
                href: o.url,
                link: page ? page.link : null,
                hint: t.label + (t.seq && seq ? ' #' + seq : '') + (o.off ? ' (disabled)' : ''),
                off: !!o.off,
                seq: seq,
                info: String(o.info || ''),
                order: n
            };
            e.name = normalize(name);
            e.alias = normalize(alias);
            e.label = normalize(label);
            e.infoN = normalize(e.info);
            return e;
        });
    }

    // the key field text from shortly before the first matching word
    function snippet(text, words) {
        var lower = text.toLowerCase();
        var at = -1;
        words.forEach(function (w) {
            var i = lower.indexOf(w);
            if (i !== -1 && (at === -1 || i < at)) {
                at = i;
            }
        });
        if (at <= 24) {
            return text;
        }
        var start = text.lastIndexOf(' ', at - 12);
        return '\u2026' + text.substring(start === -1 ? at : start);
    }

    // q occurs in text at the start of a word
    function atWordStart(text, q) {
        for (var i = text.indexOf(q); i !== -1; i = text.indexOf(q, i + 1)) {
            if (i === 0 || !/[a-z0-9]/.test(text.charAt(i - 1))) {
                return true;
            }
        }
        return false;
    }

    // match quality of an object: 4 exact name / alias / ID, 3 prefix (of a word), 2 substring,
    // 1 key fields only (description, addresses, interfaces ...), 0 no match
    function objectQuality(e, q, words) {
        if (e.name === q || e.alias === q || e.label === q || (e.seq && (q === e.seq || q === '#' + e.seq))) {
            return 4;
        }
        var own = e.name + ' ' + e.alias;
        if (atWordStart(e.name, q) || atWordStart(e.alias, q)) {
            return 3;
        }
        if (own.indexOf(q) !== -1) {
            return 2;
        }
        var all = own + ' ' + e.seq + ' ' + e.infoN;
        for (var i = 0; i < words.length; i++) {
            if (all.indexOf(words[i]) === -1) {
                return 0;
            }
        }
        return words.every(function (w) { return own.indexOf(w) !== -1; }) ? 2 : 1;
    }

    function normalize(s) {
        return String(s || '').toLowerCase().replace(/\s+/g, ' ').trim();
    }

    // index of the sidebar: one entry per page, in sidebar order (sections come in the
    // reference firewall order there, the OPNsense-only sections follow)
    function buildSearchIndex() {
        var index = [];
        var seen = {};
        var menu = document.getElementById('mainmenu');
        if (menu) {
            var sections = [];
            Array.prototype.forEach.call(menu.querySelectorAll('a.list-group-item[href]'), function (a) {
                if (a.closest('#Favorites')) {
                    return;
                }
                if (a.getAttribute('data-parent') === '#mainmenu') {
                    sections.push(a);
                }
                if (!isLeaf(a) || a.getAttribute('target') === '_blank') {
                    return;
                }
                var href = a.getAttribute('href');
                if (seen[href]) {
                    return;
                }
                seen[href] = true;
                var cs = menuCollapses(a);
                var path = cs.map(function (c) { return textOf(menuToggle(c)); }).filter(Boolean);
                path.push(textOf(a));
                var top = cs.length ? menuToggle(cs[0]) : a;
                var rank = sections.indexOf(top);
                index.push({
                    path: path,
                    href: href,
                    link: a,
                    rank: rank === -1 ? sections.length : rank,
                    order: index.length
                });
            });
        }
        var systemRank = 99;
        index.forEach(function (e) {
            if (e.path[0] === 'System') {
                systemRank = Math.min(systemRank, e.rank);
            }
        });
        Object.keys(SEARCH_EXTRA).forEach(function (id) {
            var x = SEARCH_EXTRA[id];
            if ((x.need && menu && !menuHas(x.need)) || (x.gate && ownAccessItems && ownAccessItems[x.gate] === false)) {
                return;
            }
            index.push({
                id: id,
                path: x.path,
                href: x.href || '#',
                action: x.action || null,
                minQuery: x.minQuery || 0,
                rank: systemRank,
                order: index.length
            });
        });
        index.forEach(function (e) {
            e.text = normalize(e.path.join(' > '));
            e.leaf = normalize(e.path[e.path.length - 1]);
        });
        return index;
    }

    function findTarget(index, target) {
        if (target.charAt(0) === '#') {
            var id = target.substring(1);
            return index.filter(function (e) { return e.id === id; })[0] || null;
        }
        var exact = null;
        var prefix = null;
        index.forEach(function (e) {
            if (e.id) {
                return;
            }
            var base = e.href.split('#')[0];
            if (!exact && (e.href === target || (target.indexOf('#') === -1 && base === target))) {
                exact = e;
            }
            if (!prefix && e.href.indexOf(target) === 0) {
                prefix = e;
            }
        });
        return exact || prefix;
    }

    // rank the index for a query: keyword and exact page name hits first, then all pages whose
    // path holds every word, by section (sidebar order); objects by match quality (exact name /
    // alias / ID, prefix, substring, key field), ahead of pages that match no better;
    // returns [{entry, hint, quality}]
    function searchMenu(index, query, objects) {
        var q = normalize(query);
        if (!q) {
            return [];
        }
        var words = q.split(' ');
        var hits = {};

        function add(e, score, hint) {
            var key = e.order;
            if (!hits[key] || hits[key].score < score) {
                hits[key] = {entry: e, score: score, hint: hint || (hits[key] && hits[key].hint) || ''};
            }
        }

        SEARCH_KEYWORDS.forEach(function (k, kidx) {
            var best = 0;
            var term = '';
            k.words.forEach(function (w) {
                var s = 0;
                if (w === q) {
                    s = 3;
                } else if (q.length >= (k.minPrefix || 3) && w.indexOf(q) === 0) {
                    s = 2;
                }
                if (s > best) {
                    best = s;
                    term = w;
                }
            });
            if (!best) {
                return;
            }
            k.targets.forEach(function (group, gidx) {
                for (var i = 0; i < group.length; i++) {
                    var e = findTarget(index, group[i]);
                    if (e) {
                        // exact keyword 3000.., keyword prefix 2000..; earlier table rows and
                        // earlier targets of a row first
                        var score = best * 1000 - kidx * 10 - gidx;
                        add(e, score, e.text.indexOf(q) === -1 ? term : '');
                        break;
                    }
                }
            });
        });

        index.forEach(function (e) {
            if (e.minQuery && q.length < e.minQuery) {
                return;
            }
            if (e.leaf === q) {
                add(e, 2500);
                return;
            }
            for (var i = 0; i < words.length; i++) {
                if (e.text.indexOf(words[i]) === -1) {
                    return;
                }
            }
            // the page name itself matching beats a match on the section name only
            var leafHit = e.leaf.indexOf(q) === 0 ? 3 : (e.leaf.indexOf(q) !== -1 ? 2 :
                (words.every(function (w) { return e.leaf.indexOf(w) !== -1; }) ? 1 : 0));
            add(e, leafHit);
        });

        var list = Object.keys(hits).map(function (k) {
            var h = hits[k];
            // keyword or page name exact 4, keyword / page name prefix 3, page name substring 2,
            // all words in the page name 1, section name only 0
            h.quality = h.score >= 2500 ? 4 : (h.score >= 1000 ? 3 : [0, 1, 2, 3][h.score]);
            return h;
        });

        (objects || []).forEach(function (e) {
            var quality = objectQuality(e, q, words);
            if (quality) {
                list.push({entry: e, quality: quality, hint: e.hint, detail: quality === 1 ? snippet(e.info, words) : ''});
            }
        });

        return list.sort(function (a, b) {
            if (a.quality !== b.quality) {
                return b.quality - a.quality;
            }
            var oa = a.entry.obj ? 1 : 0;
            var ob = b.entry.obj ? 1 : 0;
            if (oa !== ob) {
                return ob - oa;
            }
            if (oa) {
                return a.entry.prio - b.entry.prio || (a.entry.off ? 1 : 0) - (b.entry.off ? 1 : 0) ||
                    (parseInt(a.entry.seq, 10) || 0) - (parseInt(b.entry.seq, 10) || 0) ||
                    (a.entry.label < b.entry.label ? -1 : (a.entry.label > b.entry.label ? 1 : 0)) ||
                    a.entry.order - b.entry.order;
            }
            var ta = a.score >= 1000 ? 1 : 0;
            var tb = b.score >= 1000 ? 1 : 0;
            if (ta !== tb) {
                return tb - ta;
            }
            if (ta) {
                return b.score - a.score || a.entry.rank - b.entry.rank || a.entry.order - b.entry.order;
            }
            return a.entry.rank - b.entry.rank || b.score - a.score || a.entry.order - b.entry.order;
        }).slice(0, SEARCH_MAX);
    }

    // text with the query words in bold
    function highlight(parent, text, words) {
        var lower = text.toLowerCase();
        var marks = [];
        words.forEach(function (w) {
            if (!w) {
                return;
            }
            for (var i = lower.indexOf(w); i !== -1; i = lower.indexOf(w, i + w.length)) {
                marks.push([i, i + w.length]);
            }
        });
        marks.sort(function (a, b) { return a[0] - b[0]; });
        var pos = 0;
        marks.forEach(function (m) {
            if (m[1] <= pos) {
                return;
            }
            var start = Math.max(m[0], pos);
            if (start > pos) {
                parent.appendChild(document.createTextNode(text.substring(pos, start)));
            }
            parent.appendChild(el('b', '', text.substring(start, m[1])));
            pos = m[1];
        });
        if (pos < text.length) {
            parent.appendChild(document.createTextNode(text.substring(pos)));
        }
    }

    function openSearchEntry(e) {
        if (e.action === 'console') {
            loadConsole().then(function (c) {
                c.open();
            }, function () {
                dialog('CLI Console', 'The CLI console is not available on this system.');
            });
            return;
        }
        if (e.link) {
            // the sidebar keeps this entry active when the page is linked more than once
            try {
                sessionStorage.setItem(PICK_KEY, JSON.stringify({
                    href: e.link.getAttribute('href'),
                    path: menuCollapses(e.link).map(function (c) { return c.id; }).join('/')
                }));
            } catch (err) {
                /* storage full or disabled */
            }
        }
        var here = window.location.pathname + window.location.search;
        if (e.href.indexOf('#') !== -1 && e.href.split('#')[0] === here) {
            window.location.href = e.href;   // same page, other tab: the hash alone does not reload
            window.location.reload();
        } else {
            window.location.href = e.href;
        }
    }

    // menu search: icon that expands the input in place, result list below it
    function buildSearch(container, after) {
        var stock = document.getElementById('menu_search_box');
        var form = stock ? stock.closest('form') : null;
        if (!form) {
            return;
        }
        // a fresh input (other id): the stock typeahead and its focus handlers never bind to it
        var input = el('input', 'form-control slate-search-input');
        input.type = 'text';
        input.id = 'slate_menu_search';
        input.autocomplete = 'off';
        input.spellcheck = false;
        input.setAttribute('placeholder', 'Search');
        input.setAttribute('aria-label', 'Search pages and objects');
        input.setAttribute('role', 'combobox');
        input.setAttribute('aria-autocomplete', 'list');
        input.setAttribute('aria-expanded', 'false');
        input.setAttribute('aria-controls', 'slate_search_results');
        input.tabIndex = -1;
        stock.parentNode.replaceChild(input, stock);
        form.removeAttribute('role');
        form.setAttribute('role', 'search');
        form.addEventListener('submit', function (e) { e.preventDefault(); });

        var list = el('ul', 'slate-search-results');
        list.id = 'slate_search_results';
        list.setAttribute('role', 'listbox');
        list.setAttribute('aria-label', 'Search results');
        form.appendChild(list);

        var wrap = el('div', 'slate-search');
        var btn = tbButton('slate-search-btn', 'fa fa-magnifying-glass', 'Search pages and objects (/ or Ctrl+K)', function () {
            if (wrap.classList.contains('open')) {
                close();
            } else {
                open();
            }
        });
        var oldLi = form.parentElement;
        wrap.appendChild(btn);
        wrap.appendChild(form);
        container.insertBefore(wrap, after.nextSibling);
        if (oldLi && oldLi.tagName === 'LI' && !oldLi.children.length) {
            oldLi.parentElement.removeChild(oldLi);
        }

        var index = null;
        var objects = null;
        var objectsFrom = null;     // the cached item list objects was built from
        var results = [];
        var active = -1;

        // a fresh object index while the list is open: show it at once
        objListeners.push(function () {
            if (wrap.classList.contains('open') && input.value) {
                var keep = results[active] ? results[active].entry : null;
                render();
                if (keep) {
                    for (var i = 0; i < results.length; i++) {
                        if (results[i].entry.href === keep.href && results[i].entry.path.join() === keep.path.join()) {
                            setActive(i);
                            break;
                        }
                    }
                }
            }
        });

        function setActive(i) {
            var items = list.querySelectorAll('li.slate-sr-item');
            active = items.length ? (i + items.length) % items.length : -1;
            Array.prototype.forEach.call(items, function (li, n) {
                li.classList.toggle('active', n === active);
                li.setAttribute('aria-selected', n === active ? 'true' : 'false');
            });
            if (active !== -1) {
                input.setAttribute('aria-activedescendant', items[active].id);
                if (items[active].scrollIntoView) {
                    items[active].scrollIntoView({block: 'nearest'});
                }
            } else {
                input.removeAttribute('aria-activedescendant');
            }
        }

        function render() {
            var q = normalize(input.value);
            list.textContent = '';
            if (!q) {
                results = [];
                wrap.classList.remove('slate-has-results');
                input.setAttribute('aria-expanded', 'false');
                input.removeAttribute('aria-activedescendant');
                return;
            }
            if (!index) {
                index = buildSearchIndex();
            }
            var cached = readObjects();
            if (cached && cached.items !== objectsFrom) {
                objectsFrom = cached.items;
                objects = objectEntries(index, cached.items);
            }
            results = searchMenu(index, q, objects);
            var words = q.split(' ');
            results.forEach(function (r, n) {
                var li = el('li', 'slate-sr-item');
                li.id = 'slate_sr_' + n;
                li.setAttribute('role', 'option');
                var path = el('span', 'slate-sr-path');
                r.entry.path.forEach(function (part, i) {
                    if (i) {
                        path.appendChild(el('span', 'slate-sr-sep', ' > '));
                    }
                    var span = el('span', i === r.entry.path.length - 1 ? 'slate-sr-page' : 'slate-sr-section');
                    highlight(span, part, words);
                    path.appendChild(span);
                });
                if (r.entry.obj) {
                    li.classList.add('slate-sr-obj');
                }
                if (r.detail) {
                    var main = el('span', 'slate-sr-main');
                    main.appendChild(path);
                    var detail = el('span', 'slate-sr-detail');
                    highlight(detail, r.detail, words);
                    main.appendChild(detail);
                    li.appendChild(main);
                } else {
                    li.appendChild(path);
                }
                if (r.hint) {
                    li.appendChild(el('span', r.entry.obj ? 'slate-sr-hint slate-sr-type' : 'slate-sr-hint', r.hint));
                }
                li.addEventListener('mousedown', function (e) {
                    e.preventDefault();     // keep the focus in the input
                });
                li.addEventListener('click', function () {
                    choose(n);
                });
                li.addEventListener('mousemove', function () {
                    if (active !== n) {
                        setActive(n);
                    }
                });
                list.appendChild(li);
            });
            if (!results.length) {
                var none = el('li', 'slate-sr-empty', 'No matching pages or objects');
                none.setAttribute('role', 'presentation');
                list.appendChild(none);
            }
            wrap.classList.add('slate-has-results');
            input.setAttribute('aria-expanded', 'true');
            setActive(0);
        }

        function choose(n) {
            var r = results[n];
            if (!r) {
                return;
            }
            close();
            openSearchEntry(r.entry);
        }

        function open() {
            refreshObjects(false);
            closeDropdown(false);
            wrap.classList.add('open');
            input.tabIndex = 0;
            input.focus();
            input.select();
            render();
        }

        function close() {
            wrap.classList.remove('open', 'slate-has-results');
            input.tabIndex = -1;
            input.value = '';
            list.textContent = '';
            results = [];
            input.setAttribute('aria-expanded', 'false');
            input.removeAttribute('aria-activedescendant');
        }

        input.addEventListener('input', render);
        input.addEventListener('keydown', function (e) {
            switch (e.key) {
            case 'ArrowDown':
            case 'ArrowUp':
                if (results.length) {
                    e.preventDefault();
                    setActive(active + (e.key === 'ArrowDown' ? 1 : -1));
                }
                break;
            case 'Enter':
                e.preventDefault();
                choose(active === -1 ? 0 : active);
                break;
            case 'Escape':
                e.preventDefault();
                e.stopPropagation();
                if (input.value) {
                    input.value = '';
                    render();
                } else {
                    close();
                    btn.focus();
                }
                break;
            case 'Tab':
                close();
                break;
            }
        });
        input.addEventListener('blur', function () {
            setTimeout(function () {
                if (!wrap.contains(document.activeElement)) {
                    close();
                }
            }, 150);
        });
        document.addEventListener('mousedown', function (e) {
            if (wrap.classList.contains('open') && !wrap.contains(e.target)) {
                close();
            }
        });
        document.addEventListener('keydown', function (e) {
            var t = e.target;
            var tag = (t && t.tagName || '').toLowerCase();
            var typing = tag === 'input' || tag === 'textarea' || tag === 'select' || (t && t.isContentEditable);
            if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && (e.key === 'k' || e.key === 'K')) {
                e.preventDefault();
                open();
            } else if (e.key === '/' && !typing && !e.ctrlKey && !e.metaKey && !e.altKey) {
                if (document.querySelector('.modal.in')) {
                    return;
                }
                e.preventDefault();
                open();
            }
        });
    }

    // system status: the stock #system_status icon becomes a bell with a count badge.
    // The stock Status object (opnsense_status.js) is wrapped so every update also counts the
    // messages its dialog lists (non OK, non banner subsystems).
    function statusCount(data) {
        var n = 0;
        var subs = data && data.subsystems ? data.subsystems : {};
        Object.keys(subs).forEach(function (k) {
            if (subs[k] && subs[k].status !== 'OK' && !subs[k].isBanner) {
                n++;
            }
        });
        var badge = document.querySelector('.slate-bell-count');
        if (badge) {
            badge.textContent = n > 99 ? '99+' : (n ? String(n) : '');
            badge.classList.toggle('slate-empty', !n);
            badge.parentElement.classList.toggle('slate-has-count', !!n);
        }
        var bell = document.getElementById('system_status');
        if (bell) {
            bell.setAttribute('aria-label', n ? n + ' notification(s)' : 'No notifications');
        }
    }

    function hookStatus() {
        /* global statusObj */
        if (typeof statusObj === 'undefined' || !statusObj || statusObj.__slate) {
            return;
        }
        var notify = statusObj.notify;
        statusObj.notify = function (data) {
            var r = notify.apply(this, arguments);
            try {
                statusCount(data);
            } catch (e) {
                /* keep the stock icon */
            }
            return r;
        };
        statusObj.__slate = true;
    }

    function buildBell(statusLi) {
        var icn = document.getElementById('system_status');
        var holder = icn ? icn.parentElement : null;
        if (!holder) {
            return;
        }
        statusLi.classList.add('slate-bell');
        holder.classList.add('slate-bell-wrap');
        icn.setAttribute('role', 'button');
        icn.setAttribute('tabindex', '0');
        icn.removeAttribute('data-toggle');
        icn.title = 'Notifications';
        icn.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') {
                e.preventDefault();
                icn.click();
            }
        });
        var badge = el('span', 'slate-bell-count slate-empty');
        badge.setAttribute('aria-hidden', 'true');
        holder.appendChild(badge);
        holder.appendChild(icon('slate-caret fa fa-caret-down'));
    }

    // pages that are only reachable from the user menu have no sidebar entry, so no title
    function titleFallback() {
        var titles = {
            '/system_usermanager_passwordmg.php': 'Change Password',
            '/ui/core/reboot': 'Reboot',
            '/ui/core/halt': 'Shutdown'
        };
        var t = titles[window.location.pathname.replace(/\/+$/, '')];
        var h1 = document.querySelector('header.page-content-head h1');
        if (!t || !h1 || (h1.textContent || '').trim() !== '') {
            return;
        }
        h1.insertBefore(document.createTextNode(t), h1.firstChild);
        var bar = document.title.lastIndexOf('|');
        document.title = t + (bar !== -1 ? ' ' + document.title.substring(bar) : '');
    }

    function buildHeader() {
        var bar = document.querySelector('.page-head .navbar-default > .container-fluid');
        var userLi = document.getElementById('menu_messages');
        var span = userLi ? userLi.querySelector('.navbar-text') : null;
        var head = bar ? bar.querySelector('.navbar-header') : null;
        var right = bar ? bar.querySelector('.navbar-right') : null;
        var statusIcon = document.getElementById('system_status');
        if (!bar || !span || !head || !right || document.body.classList.contains('slate-hdr')) {
            return;
        }
        var full = (span.textContent || '').trim();
        var at = full.indexOf('@');
        var host = {
            user: at > 0 ? full.substring(0, at) : full,
            fqdn: at > 0 ? full.substring(at + 1) : ''
        };
        host.name = host.fqdn.split('.')[0] || '';

        // --- sidebar top: mark + hostname, small menu ---
        var markSrc = head.querySelector('img.brand-icon');
        var mark = el('img', 'slate-host-mark');
        mark.alt = '';
        if (markSrc) {
            mark.src = markSrc.getAttribute('src');
        }
        var hostDd = dropdown('slate-host', [mark, el('span', 'slate-host-name', host.name)], host.fqdn || host.name);
        hostDd.btn.classList.remove('slate-tb-btn');
        menuHeader(hostDd.menu, host.fqdn || host.name, 'slate-strong');
        var hostVer = menuHeader(hostDd.menu, '', 'slate-muted slate-version');
        menuDivider(hostDd.menu);
        menuItem(hostDd.menu, 'Dashboard', '/', 'fa fa-gauge-high');
        gate(need(menuItem(hostDd.menu, 'General settings', '/system_general.php', 'fa fa-gear'), '/system_general.php'), 'general');
        pruneMenu(hostDd.menu);
        head.insertBefore(hostDd.wrap, head.firstChild);

        // --- left: sidebar toggle, then the search icon ---
        var toggle = bar.querySelector('button.toggle-sidebar');
        if (toggle) {
            toggle.removeAttribute('data-toggle');
            toggle.title = 'Collapse / expand the menu';
            toggle.setAttribute('aria-label', toggle.title);
        }
        buildSearch(bar, toggle || head);

        // --- right: CLI console, help, notifications, user ---
        var statusLi = statusIcon ? statusIcon.closest('li') : null;
        var cliLi = el('li', 'slate-cli');
        var cliBtn = tbButton('slate-cli-btn', 'slate-prompt', 'CLI Console', function () {
            cliBtn.disabled = true;
            loadConsole().then(function (c) {
                c.open();
            }, function () {
                dialog('CLI Console', 'The CLI console is not available on this system.');
            }).then(function () {
                cliBtn.disabled = false;
            });
        });
        cliBtn.querySelector('i').textContent = '>_';
        cliLi.appendChild(cliBtn);

        var helpLi = el('li', 'slate-help');
        var helpDd = dropdown('slate-help-dd', [icon('fa-regular fa-circle-question')], 'Help');
        menuItem(helpDd.menu, 'Keyboard shortcuts', '#', 'fa-regular fa-keyboard', shortcutsDialog);
        menuItem(helpDd.menu, 'Report a problem', '/crash_reporter.php', 'fa-regular fa-flag');
        menuItem(helpDd.menu, 'About', '#', 'fa fa-circle-info', function () { aboutDialog(host); });
        helpLi.appendChild(helpDd.wrap);

        var userDd = dropdown('slate-user', [icon('fa-regular fa-circle-user'), el('span', 'slate-user-name', host.user)], host.user);
        var m = userDd.menu;
        var prodLine = menuHeader(m, productName(), 'slate-strong');
        var verLine = menuHeader(m, '', 'slate-version');
        menuDivider(m);
        var sys = subMenu(m, 'System', 'fa fa-gear');
        gate(menuItem(sys, 'Reboot', '/ui/core/reboot', 'fa fa-rotate-right'), 'reboot');
        gate(menuItem(sys, 'Shutdown', '/ui/core/halt', 'fa fa-power-off'), 'halt');
        menuDivider(sys);
        gate(need(menuItem(sys, 'Firmware & Updates', '/ui/policy_updates#firmware', 'fa fa-box-archive'), '/ui/policy_updates'), 'firmware');
        menuDivider(sys);
        gate(need(menuItem(sys, 'Process Monitor', '/ui/diagnostics/activity', 'fa fa-list-check'), '/ui/diagnostics/activity'), 'activity');
        var cfg = subMenu(m, 'Configuration', 'fa-regular fa-file');
        /* pages without a sidebar entry: shown by the administrator's access alone (gate) */
        gate(menuItem(cfg, 'Backup', '/ui/policy_config/backup#backup', 'fa fa-download'), 'backup');
        gate(menuItem(cfg, 'Restore', '/ui/policy_config/backup#restore', 'fa fa-upload'), 'backup');
        gate(menuItem(cfg, 'Revisions', '/ui/policy_config/revisions', 'fa fa-clock-rotate-left'), 'history');
        menuDivider(m);
        menuItem(m, 'Change Password', '/system_usermanager_passwordmg.php', 'fa fa-lock');
        menuItem(m, 'Logout', '/index.php?logout', 'fa fa-right-from-bracket');
        pruneMenu(m);
        ownAccess(host.user, function (items) {
            [hostDd.menu, m].forEach(function (menu) {
                Array.prototype.forEach.call(menu.querySelectorAll('a[data-gate]'), function (a) {
                    if (items[a.getAttribute('data-gate')] === false) {
                        a.parentElement.style.display = 'none';
                    }
                });
                pruneMenu(menu);
            });
        });

        var userLiNew = el('li', 'slate-user-li');
        userLiNew.appendChild(userDd.wrap);

        systemInfo(function (info) {
            prodLine.textContent = info.product;
            verLine.textContent = info.version;
            hostVer.textContent = info.product + ' ' + info.version;
            userDd.wrap.classList.add('slate-has-version');
            hostDd.wrap.classList.add('slate-has-version');
        });

        span.style.display = 'none';
        right.appendChild(cliLi);
        right.appendChild(helpLi);
        if (statusLi) {
            right.appendChild(statusLi);
            buildBell(statusLi);
        }
        right.appendChild(userLiNew);
        right.appendChild(userLi);       // the stock (now empty) user item stays for other scripts

        document.addEventListener('mousedown', function (e) {
            if (openMenu && !openMenu.wrap.contains(e.target)) {
                closeDropdown(false);
            }
        });
        document.addEventListener('keydown', function (e) {
            if (e.key === 'Escape' && openMenu) {
                closeDropdown(true);
            }
        });
        document.body.classList.add('slate-hdr');
    }

    function buildFavoriteStar() {
        var headStar = document.querySelector('header.page-content-head .menu-favorite-star');
        if (!headStar) {
            return;
        }
        var active = document.querySelector('#mainmenu a.list-group-item.active:not([data-toggle])');
        if (!active || active.closest('#Favorites') || active.querySelector('.slate-fav')) {
            return;
        }
        var star = el('i', 'slate-fav');
        star.setAttribute('role', 'button');

        function sync() {
            var fav = headStar.classList.contains('fa-star');
            star.className = 'slate-fav fa ' + (fav ? 'fa-star' : 'fa-star-o');
            star.title = headStar.getAttribute('data-original-title') || headStar.getAttribute('title') || '';
        }
        sync();
        star.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            headStar.click();
        });
        if (window.MutationObserver) {
            new MutationObserver(sync).observe(headStar, {attributes: true, attributeFilter: ['class', 'data-original-title']});
        }
        active.appendChild(star);
    }

    var PICK_KEY = 'slate-menu-pick';

    function isLeaf(a) {
        return a && a.matches('a.list-group-item[href]') && !a.hasAttribute('data-toggle') &&
            (a.getAttribute('href') || '').charAt(0) !== '#';
    }

    // collapse containers around a menu link, outermost first
    function menuCollapses(a) {
        var out = [];
        var menu = document.getElementById('mainmenu');
        for (var p = a.parentElement; p && p !== menu; p = p.parentElement) {
            if (p.classList.contains('collapse') && p.id) {
                out.unshift(p);
            }
        }
        return out;
    }

    function menuToggle(collapse) {
        return document.querySelector('#mainmenu a[href="#' + collapse.id + '"]');
    }

    function rememberMenuClicks() {
        var menu = document.getElementById('mainmenu');
        if (!menu || !window.sessionStorage) {
            return;
        }
        menu.addEventListener('click', function (e) {
            var a = e.target.closest ? e.target.closest('a.list-group-item') : null;
            if (!isLeaf(a)) {
                return;
            }
            var path = menuCollapses(a).map(function (c) { return c.id; }).join('/');
            try {
                sessionStorage.setItem(PICK_KEY, JSON.stringify({href: a.getAttribute('href'), path: path}));
            } catch (err) {
                /* storage full or disabled */
            }
        });
    }

    function pickActiveEntry() {
        var leaves = Array.prototype.filter.call(
            document.querySelectorAll('#mainmenu a.list-group-item.active'),
            function (a) { return isLeaf(a) && !a.closest('#Favorites'); }
        );
        if (leaves.length < 2) {
            return leaves[0] || null;
        }
        var keep = null;
        var pick = null;
        try {
            pick = JSON.parse(sessionStorage.getItem(PICK_KEY) || 'null');
        } catch (err) {
            pick = null;
        }
        if (pick) {
            leaves.forEach(function (a) {
                var path = menuCollapses(a).map(function (c) { return c.id; }).join('/');
                if (!keep && a.getAttribute('href') === pick.href && path === pick.path) {
                    keep = a;
                }
            });
        }
        if (!keep) {
            // shallowest entry wins (a direct section entry over a nested copy)
            leaves.forEach(function (a) {
                if (!keep || menuCollapses(a).length < menuCollapses(keep).length) {
                    keep = a;
                }
            });
        }
        var keepCollapses = menuCollapses(keep);
        leaves.forEach(function (a) {
            if (a === keep) {
                return;
            }
            a.classList.remove('active');
            menuCollapses(a).forEach(function (c) {
                if (keepCollapses.indexOf(c) !== -1) {
                    return;
                }
                c.classList.remove('in', 'active-menu');
                var t = menuToggle(c);
                if (t) {
                    t.classList.remove('active', 'active-menu-title');
                    t.classList.add('collapsed');
                    t.setAttribute('aria-expanded', 'false');
                }
            });
        });
        keepCollapses.forEach(function (c) {
            c.classList.add('in', 'active-menu');
            var t = menuToggle(c);
            if (t) {
                t.classList.add('active-menu-title');
                t.classList.remove('collapsed');
                t.setAttribute('aria-expanded', 'true');
            }
        });
        // page title: the breadcrumb of the kept entry ("Policy & Objects: Virtual IPs (DNAT)")
        var h1 = document.querySelector('header.page-content-head h1');
        if (h1) {
            var parts = keepCollapses.map(function (c) {
                var t = menuToggle(c);
                return t ? (t.textContent || '').trim() : '';
            }).filter(Boolean);
            parts.push((keep.textContent || '').trim());
            for (var n = h1.firstChild; n; n = n.nextSibling) {
                if (n.nodeType === 3 && n.nodeValue.trim() !== '') {
                    n.nodeValue = parts.join(': ');
                    document.title = document.title.replace(/^[^|]*/, parts.join(': ') + ' ');
                    break;
                }
            }
        }
        return keep;
    }

    // scroll the sidebar (not the page) so the active entry is visible, its section header too
    // when it fits; rows are never left half hidden at the top edge
    function scrollMenuTo(active) {
        var nav = document.getElementById('navigation');
        if (!active || !nav || nav.scrollHeight <= nav.clientHeight) {
            return;
        }
        var navTop = nav.getBoundingClientRect().top;
        var r = active.getBoundingClientRect();
        var top = r.top - navTop + nav.scrollTop;
        var target = top - (nav.clientHeight - r.height) / 2;
        var cs = menuCollapses(active);
        var head = cs.length ? menuToggle(cs[0]) : null;
        if (head) {
            var headTop = head.getBoundingClientRect().top - navTop + nav.scrollTop;
            if (top + r.height - headTop <= nav.clientHeight) {
                target = Math.min(target, headTop);
            }
        }
        target = Math.max(0, Math.min(target, nav.scrollHeight - nav.clientHeight));
        // align to the top edge of the first row in view
        var rows = nav.querySelectorAll('#mainmenu a.list-group-item');
        for (var i = 0; i < rows.length; i++) {
            if (!rows[i].offsetParent) {
                continue;
            }
            var rt = rows[i].getBoundingClientRect().top - navTop + nav.scrollTop;
            var rb = rt + rows[i].offsetHeight;
            if (rb > target) {
                if (rt < target) {
                    target = rt;
                }
                break;
            }
        }
        nav.scrollTop = target;
    }

    // dashboard: GridStack breakpoints by the grid's own width (stock: 1 / 3 / 12 columns)
    function tuneDashboardGrid() {
        var GS = window.GridStack;
        if (!GS || typeof GS.init !== 'function' || GS.__slateTuned) {
            return;
        }
        var init = GS.init;
        GS.init = function (opts) {
            /* columnOpts.own: the page brings its own breakpoints (Dashboard > Status, policy_dashboard) */
            if (opts && opts.columnOpts && !opts.columnOpts.own && Array.isArray(opts.columnOpts.breakpoints)) {
                opts.columnOpts.breakpoints = [
                    {w: 560, c: 1},
                    {w: 900, c: 3},
                    {w: 1800, c: 6},
                    {w: 99999, c: 12}
                ];
                opts.columnOpts.breakpointForWindow = false;
            }
            return init.apply(this, arguments);
        };
        GS.__slateTuned = true;
    }

    // The stock "fix menu scroll position" code scrolls html and the sidebar together so the
    // active entry is centred. With a fixed sidebar that also scrolls the page itself, hiding the
    // page title under the top bar. Undo the page part once all ready handlers have run.
    function keepPageTop() {
        var nav = document.getElementById('navigation');
        var root = document.scrollingElement || document.documentElement;
        if (!nav || window.location.hash || root.scrollTop === 0) {
            return;
        }
        if (window.getComputedStyle(nav).position === 'fixed' && nav.offsetWidth > 0) {
            root.scrollTop = 0;
        }
    }

    function init() {
        var active = null;
        try {
            active = pickActiveEntry();
            rememberMenuClicks();
        } catch (e) {
            /* keep the stock menu state */
        }
        if (window.jQuery) {
            window.jQuery(function () {
                setTimeout(function () {
                    keepPageTop();
                    try {
                        scrollMenuTo(active);
                    } catch (e) {
                        /* stock scroll position */
                    }
                }, 0);
            });
        }
        try {
            buildHeader();
        } catch (e) {
            /* keep the stock header */
            if (window.console) {
                window.console.warn('slate header:', e);
            }
        }
        try {
            scheduleObjectRefresh();
        } catch (e) {
            /* pages only */
        }
        try {
            titleFallback();
        } catch (e) {
            /* no title */
        }
        try {
            buildFavoriteStar();
        } catch (e) {
            /* keep the stock star only */
        }
    }

    try {
        tuneDashboardGrid();
    } catch (e) {
        /* stock dashboard grid */
    }

    try {
        hookStatus();   // opnsense_status.js is loaded before this file
    } catch (e) {
        /* no notification count */
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
