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
 * Page tabs: on a tabbed page the tab bar is the page header.
 *
 * Markup (anywhere in the page content, the panels stay where they are):
 *   <ul class="ospl-pagetabs" id="x_tabs" aria-label="...">
 *     <li class="active"><a data-toggle="tab" href="#panel1">First</a></li>
 *     <li><a data-toggle="tab" href="#panel2">Second</a></li>
 *   </ul>
 * Load ospolicy_pagetabs.css and this script before the markup (with the other page assets).
 *
 * The bar is moved into the layout header (header.page-content-head) in place of the page title, which
 * stays in the DOM for assistive technology, the document title and the favourites star. The page title
 * comes back whenever the bar is hidden: its original container hidden or removed (e.g. a full page
 * editor replacing the lists) or the bar itself hidden (style="display: none", hidden attribute).
 *
 * Switching tabs stays with the page: Bootstrap tabs (data-toggle="tab"), or the page's own click handler.
 * The component only adds the presentation and accessibility layer on top of it:
 *   - role tablist / tab / tabpanel, aria-selected, aria-controls (href="#id" or an existing aria-controls)
 *   - the active tab is li.active, a.active or a[aria-selected="true"], kept in sync with a MutationObserver,
 *     so the page may re-render the tabs at any time (Log & Report Top Views does)
 *   - keyboard: Left/Right (Up/Down) move to and activate the previous/next tab, Home/End the first/last,
 *     Enter/Space activate; one tab stop (roving tabindex)
 *   - narrow widths: one row, scrolls horizontally (wheel too), the active tab is kept in view
 * Deep links (#hash) are handled by the pages as before.
 *
 * API: OSPolicy.PageTabs.init(ul) for bars added after the page was loaded; bars present in the HTML are
 * picked up automatically while the page is parsed (no flash of the old title).
 */
(function (window, document) {
    'use strict';

    const OSP = window.OSPolicy = window.OSPolicy || {};
    if (OSP.PageTabs) {
        return;
    }

    const SELECTOR = 'ul.ospl-pagetabs';
    const BODY_ON = 'ospl-pagetabs-on';
    const bars = [];

    function tabsOf(ul) {
        return Array.prototype.slice.call(ul.querySelectorAll(':scope > li > a'));
    }

    function isActive(a) {
        return a.parentNode.classList.contains('active') || a.classList.contains('active');
    }

    function isShown(node) {
        return !!node && node.isConnected && node.getClientRects().length > 0;
    }

    /* roles, selection, roving tabindex: run after every change of the tabs */
    function sync(bar) {
        const ul = bar.ul;
        const tabs = tabsOf(ul);
        let active = tabs.filter(isActive)[0] || null;
        if (!active) {
            active = tabs.filter((a) => a.getAttribute('aria-selected') === 'true')[0] || tabs[0] || null;
        }
        bar.syncing = true;
        tabs.forEach((a) => {
            const on = a === active;
            if (a.parentNode.getAttribute('role') !== 'presentation') {
                a.parentNode.setAttribute('role', 'presentation');
            }
            if (a.getAttribute('role') !== 'tab') {
                a.setAttribute('role', 'tab');
            }
            if (a.getAttribute('aria-selected') !== String(on)) {
                a.setAttribute('aria-selected', String(on));
            }
            if (a.getAttribute('tabindex') !== (on ? '0' : '-1')) {
                a.setAttribute('tabindex', on ? '0' : '-1');
            }
            if (!a.id) {
                a.id = (ul.id || 'ospl-pagetabs') + '-tab-' + tabs.indexOf(a);
            }
            let panel = null;
            if (a.getAttribute('aria-controls')) {
                panel = document.getElementById(a.getAttribute('aria-controls'));
            } else {
                const href = a.getAttribute('href') || '';
                if (/^#[A-Za-z][\w-]*$/.test(href)) {
                    panel = document.getElementById(href.substring(1));
                    if (panel) {
                        a.setAttribute('aria-controls', panel.id);
                    }
                }
            }
            if (panel) {
                if (panel.getAttribute('role') !== 'tabpanel') {
                    panel.setAttribute('role', 'tabpanel');
                }
                if (!panel.getAttribute('aria-labelledby')) {
                    panel.setAttribute('aria-labelledby', a.id);
                }
            }
        });
        bar.syncing = false;
        if (active && active !== bar.lastActive) {
            bar.lastActive = active;
            reveal(ul, active);
        }
        /* a page that re-renders its tabs on click drops the focus: give it back to the active tab */
        const lost = !document.activeElement || document.activeElement === document.body;
        if (bar.refocus && active && lost) {
            active.focus();
        }
        overflow(bar);
    }

    /* keep the active tab inside the scrolled strip (narrow widths) */
    function reveal(ul, a) {
        if (ul.scrollWidth <= ul.clientWidth) {
            return;
        }
        const left = a.offsetLeft - ul.offsetLeft;
        if (left < ul.scrollLeft) {
            ul.scrollLeft = left;
        } else if (left + a.offsetWidth > ul.scrollLeft + ul.clientWidth) {
            ul.scrollLeft = left + a.offsetWidth - ul.clientWidth;
        }
    }

    /* fade the strip edge where more tabs are hidden */
    function overflow(bar) {
        const ul = bar.ul;
        const more = ul.scrollWidth > ul.clientWidth + 1;
        ul.classList.toggle('ospl-pagetabs--more-start', more && ul.scrollLeft > 1);
        ul.classList.toggle('ospl-pagetabs--more-end', more && ul.scrollLeft + ul.clientWidth < ul.scrollWidth - 1);
    }

    /* header mode while the bar is visible where the page put it, page title otherwise */
    function placement() {
        const on = bars.some((bar) => {
            const ownHidden = bar.ul.hidden || bar.ul.style.display === 'none';
            return !ownHidden && bar.ul.childElementCount > 0 && (bar.home === null || isShown(bar.home));
        });
        document.body.classList.toggle(BODY_ON, on);
        bars.forEach((bar) => overflow(bar));
    }

    let placementQueued = false;
    function queuePlacement() {
        if (!placementQueued) {
            placementQueued = true;
            window.requestAnimationFrame(() => {
                placementQueued = false;
                placement();
            });
        }
    }

    function onKey(bar, e) {
        const tabs = tabsOf(bar.ul).filter((a) => !a.parentNode.classList.contains('disabled'));
        const at = tabs.indexOf(e.target);
        if (at === -1) {
            return;
        }
        let to = -1;
        switch (e.key) {
            case 'ArrowLeft':
            case 'ArrowUp':
                to = (at - 1 + tabs.length) % tabs.length;
                break;
            case 'ArrowRight':
            case 'ArrowDown':
                to = (at + 1) % tabs.length;
                break;
            case 'Home':
                to = 0;
                break;
            case 'End':
                to = tabs.length - 1;
                break;
            case 'Enter':
            case ' ':
                e.preventDefault();
                e.target.click();
                return;
            default:
                return;
        }
        e.preventDefault();
        tabs[to].focus();
        if (!isActive(tabs[to])) {
            tabs[to].click();
        }
    }

    function init(ul) {
        if (!ul || ul.dataset.osplPagetabs === '1') {
            return null;
        }
        ul.dataset.osplPagetabs = '1';
        ul.setAttribute('role', 'tablist');
        ul.setAttribute('aria-orientation', 'horizontal');
        if (!ul.getAttribute('aria-label') && !ul.getAttribute('aria-labelledby')) {
            const h1 = document.querySelector('header.page-content-head h1');
            const label = h1 ? (h1.textContent || '').trim() : '';
            if (label) {
                ul.setAttribute('aria-label', label);
            }
        }
        const bar = {ul: ul, home: ul.parentElement, lastActive: null, refocus: false, refocusTimer: 0, syncing: false};
        const head = document.querySelector('header.page-content-head');
        if (head) {
            head.insertBefore(ul, head.firstChild);
        } else {
            bar.home = null;
        }
        bars.push(bar);

        /* interaction in the bar: keep the focus in it while the page handles the switch */
        const interacting = () => {
            bar.refocus = true;
            window.clearTimeout(bar.refocusTimer);
            bar.refocusTimer = window.setTimeout(() => {
                bar.refocus = false;
            }, 0);
        };
        ul.addEventListener('keydown', (e) => {
            interacting();
            onKey(bar, e);
        });
        ul.addEventListener('mousedown', () => {
            bar.refocus = true;
            window.addEventListener('mouseup', interacting, {once: true});
        });
        ul.addEventListener('click', (e) => {
            interacting();
            /* tabs without a page handler of their own (plain href="#x") must not jump */
            const a = e.target.closest('a');
            const href = a ? (a.getAttribute('href') || '#') : '#';
            if (a && ul.contains(a) && href.charAt(0) === '#' && !a.dataset.toggle) {
                e.preventDefault();
                /*
                 * pages that route on the hash (e.g. "#interfaces" -> their hashchange handler) still need it: set it
                 * when no element has that id, so there is nothing to jump to
                 */
                const id = href.substring(1);
                if (id && !document.getElementById(id) && window.location.hash !== href) {
                    window.location.hash = href;
                }
            }
        });
        ul.addEventListener('scroll', () => overflow(bar), {passive: true});
        ul.addEventListener('wheel', (e) => {
            if (ul.scrollWidth > ul.clientWidth && Math.abs(e.deltaY) > Math.abs(e.deltaX)) {
                ul.scrollLeft += e.deltaY;
                e.preventDefault();
            }
        }, {passive: false});

        new MutationObserver(() => {
            if (!bar.syncing) {
                sync(bar);
                queuePlacement();
            }
        }).observe(ul, {childList: true, subtree: true, attributes: true,
            attributeFilter: ['class', 'aria-selected', 'style', 'hidden']});

        sync(bar);
        placement();
        return bar;
    }

    /* the page container that held the bar may be hidden/removed later (editor mode): watch the content */
    function watchContent() {
        const main = document.querySelector('.page-content-main') || document.body;
        new MutationObserver(queuePlacement).observe(main, {childList: true, subtree: true, attributes: true,
            attributeFilter: ['class', 'style', 'hidden']});
        window.addEventListener('resize', queuePlacement);
    }

    function scan(root) {
        (root || document).querySelectorAll(SELECTOR).forEach(init);
    }

    OSP.PageTabs = {init: init, refresh: placement};

    /* pick the bars up while the page is parsed, so the header is in place before the first paint */
    if (document.readyState === 'loading') {
        const parsing = new MutationObserver(() => scan());
        parsing.observe(document.documentElement, {childList: true, subtree: true});
        document.addEventListener('DOMContentLoaded', () => {
            parsing.disconnect();
            scan();
            watchContent();
            placement();
        });
    } else {
        scan();
        watchContent();
    }
})(window, document);
