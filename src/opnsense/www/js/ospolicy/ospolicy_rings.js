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
 * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * * *
 *
 * Concentric usage rings with a legend below (Status dashboard Disk widget, DHCP Monitor pool usage):
 * outermost ring = first item, start at 12 o'clock clockwise, round caps, faint track; a ring turns amber
 * from 75 % and red from 90 %; a value that rounds to 0 % still shows a dot. Styles: ospolicy_rings.css.
 *
 *   OSPolicyRings.draw(host, [{key, pct, color, title, name, value, detail, hint, ring}], {label})
 *     pct    0..100 (the arc length), color the ring colour below the thresholds (see color())
 *     title  ring tooltip, name / value / detail the legend row (detail: second line), hint the row tooltip
 *     ring   false: legend row only (no ring, hollow dot), e.g. "IPv6: SLAAC (no pool)"
 *   Drawing again into the same host updates the rings in place (no flicker) while the items keep their keys.
 * Plain script (no module): the dashboard widgets and classic pages both use window.OSPolicyRings.
 */
(function (window) {
    'use strict';

    const NS = 'http://www.w3.org/2000/svg';
    const STROKE = 9.5;
    const GAP = 3;
    const SIZE = 120;
    const WARNING = 'var(--pd-warning, #c98a00)';
    const CRITICAL = 'var(--pd-critical, #dc3c3d)';

    /** ring colour: the base colour, amber from 75 %, red from 90 % (rounded percent) */
    function color(pct, base) {
        const p = Math.round(pct);
        return p >= 90 ? CRITICAL : (p >= 75 ? WARNING : base);
    }

    function node(tag, cls, text) {
        const n = document.createElement(tag);
        n.className = cls;
        if (text !== undefined) {
            n.textContent = text;
        }
        return n;
    }

    function build(host, items) {
        const centre = SIZE / 2;
        const svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('viewBox', `0 0 ${SIZE} ${SIZE}`);
        svg.setAttribute('class', 'osr-rings');
        svg.setAttribute('role', 'img');
        const legend = node('div', 'osr-legend');
        const refs = [];
        let ringNo = 0;
        items.forEach((item) => {
            const ref = {};
            if (item.ring !== false) {
                const r = centre - STROKE / 2 - ringNo * (STROKE + GAP) - 2;
                ringNo++;
                ref.length = 2 * Math.PI * r;
                ref.track = document.createElementNS(NS, 'circle');
                ref.arc = document.createElementNS(NS, 'circle');
                for (const c of [ref.track, ref.arc]) {
                    c.setAttribute('cx', centre);
                    c.setAttribute('cy', centre);
                    c.setAttribute('r', r);
                    c.setAttribute('fill', 'none');
                    c.setAttribute('stroke-width', STROKE);
                }
                ref.track.setAttribute('class', 'osr-track');
                ref.arc.setAttribute('class', 'osr-arc');
                ref.arc.setAttribute('stroke-linecap', 'round');
                ref.arc.setAttribute('transform', `rotate(-90 ${centre} ${centre})`);
                ref.title = document.createElementNS(NS, 'title');
                ref.arc.appendChild(ref.title);
                svg.append(ref.track, ref.arc);
            }
            ref.dot = node('span', 'osr-legend__dot' + (item.ring === false ? ' osr-legend__dot--none' : ''));
            ref.name = node('span', 'osr-legend__name');
            ref.value = node('span', 'osr-legend__value');
            ref.detail = node('span', 'osr-legend__detail');
            ref.row = node('div', 'osr-legend__row');
            ref.row.append(ref.dot, ref.name, ref.value, ref.detail);
            legend.appendChild(ref.row);
            refs.push(ref);
        });
        const wrap = node('div', 'osr-wrap');
        if (ringNo) {
            wrap.appendChild(svg);
        }
        wrap.appendChild(legend);
        host.replaceChildren(wrap);
        return {svg: svg, wrap: wrap, refs: refs};
    }

    /** draw (or update in place) the rings and legend of items into host */
    function draw(host, items, opts) {
        const sig = items.map((i) => (i.ring === false ? '-' : '+') + i.key).join('|');
        if (!host._osr || host._osr.sig !== sig || host.firstChild !== host._osr.wrap) {
            host._osr = Object.assign(build(host, items), {sig: sig});
        }
        const state = host._osr;
        items.forEach((item, i) => {
            const ref = state.refs[i];
            const pct = Math.max(0, Math.min(100, Number(item.pct) || 0));
            if (ref.arc) {
                const c = color(pct, item.color);
                ref.track.style.stroke = c;
                ref.arc.style.stroke = c;
                /* a tiny value still shows a dot */
                ref.arc.setAttribute('stroke-dasharray', `${Math.max(0.001, ref.length * pct / 100)} ${ref.length}`);
                ref.title.textContent = item.title || '';
                ref.dot.style.background = c;
            } else {
                ref.dot.style.borderColor = item.color || '';
            }
            ref.name.textContent = item.name || '';
            ref.value.textContent = item.value || '';
            ref.detail.textContent = item.detail || '';
            ref.detail.hidden = !item.detail;
            if (item.hint) {
                ref.row.title = item.hint;
            } else {
                ref.row.removeAttribute('title');
            }
        });
        const label = (opts && opts.label) || items.map((i) => `${i.name} ${i.value}`).join(', ');
        state.svg.setAttribute('aria-label', label);
        return host.firstChild;
    }

    window.OSPolicyRings = {draw: draw, color: color, STROKE: STROKE, GAP: GAP, SIZE: SIZE};
})(window);
