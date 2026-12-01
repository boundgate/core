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
 * Operating system and device type icons of the passive device detection (Asset Identity Center, hover cards).
 * Font Awesome glyphs shipped with the GUI only (no logo artwork) and our own brick wall with a flame for firewalls,
 * coloured per OS by ospolicy_osicon.css; the
 * page's dark / light background is detected once (osp-os-dark on <html>) so the colours keep their contrast.
 *   OSPolicyOS.icon(iconKey, label)     <span role="img" aria-label=label> with the glyph, null for unknown keys
 *   OSPolicyOS.typeIcon(type, label)    device type glyph (neutral colour)
 *   OSPolicyOS.deviceKey(type)          icon key of network equipment types (firewall, switch, ap, router, wlc)
 */
window.OSPolicyOS = (function () {
    'use strict';

    const OS = {
        windows: 'fa-brands fa-windows',
        apple: 'fa-brands fa-apple',
        android: 'fa-brands fa-android',
        linux: 'fa-brands fa-linux',
        chrome: 'fa-brands fa-chrome',
        freebsd: 'fa-brands fa-freebsd',
        microchip: 'fa-solid fa-microchip',
        print: 'fa-solid fa-print',
        network: 'fa-solid fa-network-wired',
        /* network equipment: the device type wins over the OS */
        firewall: 'osp-icon-firewall',
        switch: 'fa-solid fa-network-wired',
        ap: 'fa-solid fa-wifi',
        router: 'fa-solid fa-shuffle',
        wlc: 'fa-solid fa-server'
    };
    const TYPES = {
        computer: 'fa-solid fa-desktop', laptop: 'fa-solid fa-laptop', phone: 'fa-solid fa-mobile-screen-button',
        tablet: 'fa-solid fa-tablet-screen-button', mobile: 'fa-solid fa-mobile-screen-button', printer: 'fa-solid fa-print',
        network: 'fa-solid fa-network-wired', firewall: 'osp-icon-firewall', iot: 'fa-solid fa-microchip',
        switch: 'fa-solid fa-network-wired', ap: 'fa-solid fa-wifi', router: 'fa-solid fa-shuffle', wlc: 'fa-solid fa-server',
        endpoint: 'fa-solid fa-display',
        media: 'fa-solid fa-tv', speaker: 'fa-solid fa-volume-high', camera: 'fa-solid fa-video', phone_voip: 'fa-solid fa-phone',
        plug: 'fa-solid fa-plug', light: 'fa-solid fa-lightbulb', thermostat: 'fa-solid fa-temperature-half',
        hub: 'fa-solid fa-house-signal',
        gaming: 'fa-solid fa-gamepad', vm: 'fa-solid fa-cube', server: 'fa-solid fa-server', storage: 'fa-solid fa-hard-drive'
    };
    let themed = false;

    function theme() {
        if (themed || !document.body) {
            return;
        }
        themed = true;
        const probe = document.querySelector('.page-content-main') || document.body;
        let color = getComputedStyle(probe).backgroundColor;
        if (!color || color === 'transparent' || /rgba\(.*,\s*0\)$/.test(color)) {
            color = getComputedStyle(document.body).backgroundColor;
        }
        const m = (color || '').match(/\d+(\.\d+)?/g);
        if (m && m.length >= 3) {
            const [r, g, b] = m.map(Number);
            document.documentElement.classList.toggle('osp-os-dark', (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255 < 0.4);
        }
    }

    /* firewall: our own drawing (no free glyph exists), a brick wall of two rows with a flame on top, in currentColor */
    const BRICKS = [[0.5, 9, 7], [8.5, 9, 7], [0.5, 12.75, 3], [4.5, 12.75, 7], [12.5, 12.75, 3]];
    const FLAME = 'M8 .4C9.3 2.4 11.4 3.5 11.4 5.7A3.4 2.6 0 0 1 4.6 5.7C4.6 4.3 5.5 3.3 6.4 2.7' +
        'C6.5 3.9 7 4.7 7.8 5C7.5 3.5 7.6 1.9 8 .4Z';

    function brickWall() {
        const ns = 'http://www.w3.org/2000/svg';
        const svg = document.createElementNS(ns, 'svg');
        svg.setAttribute('viewBox', '0 0 16 16');
        svg.setAttribute('class', 'osp-icon-firewall');
        svg.setAttribute('aria-hidden', 'true');
        svg.setAttribute('focusable', 'false');
        BRICKS.forEach(([x, y, w]) => {
            const r = document.createElementNS(ns, 'rect');
            r.setAttribute('x', x);
            r.setAttribute('y', y);
            r.setAttribute('width', w);
            r.setAttribute('height', 3);
            r.setAttribute('rx', 0.5);
            r.setAttribute('fill', 'currentColor');
            svg.appendChild(r);
        });
        const flame = document.createElementNS(ns, 'path');
        flame.setAttribute('d', FLAME);
        flame.setAttribute('fill', 'currentColor');
        svg.appendChild(flame);
        return svg;
    }

    function glyph(cls, extra, label) {
        theme();
        const span = document.createElement('span');
        span.className = 'osp-os ' + extra;
        span.setAttribute('role', 'img');
        span.setAttribute('aria-label', label || '');
        span.title = label || '';
        if (cls === 'osp-icon-firewall') {
            span.appendChild(brickWall());
            return span;
        }
        const i = document.createElement('i');
        i.className = cls;
        i.setAttribute('aria-hidden', 'true');
        span.appendChild(i);
        return span;
    }

    /* device types whose glyph replaces the OS glyph (also when the OS itself is not identified) */
    const DEVICE_ICON_TYPES = ['firewall', 'switch', 'ap', 'router', 'wlc'];

    return {
        firewallIcon: brickWall,
        deviceKey: (type) => (DEVICE_ICON_TYPES.indexOf(type) !== -1 ? type : null),
        known: (key) => Object.prototype.hasOwnProperty.call(OS, key || ''),
        icon: (key, label) => (OS[key] ? glyph(OS[key], 'osp-os--' + key, label) : null),
        typeIcon: (type, label) => (TYPES[type] ? glyph(TYPES[type], 'osp-os--type', label) : null)
    };
})();
