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

import {PolicyStatusWidget, fetchJSON, el, icon, formatBits, interfaceRates, link, fmt, utilisationBadge} from './PolicyStatusLib.js';

const EDIT = '/ui/policy_net/interfaces/edit/';

/* Interfaces faceplate: one port per physical interface (port1..N) with link state, role colour, speed and the
   current rate (with the utilisation of the estimated bandwidth, when set); hover shows the interface card
   (addresses, DHCP, access), click opens the interface editor */
export default class PolicyStatusPorts extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
        this.rows = [];
        this.rowsTime = 0;
    }

    getGridOptions() {
        return {minW: 4};
    }

    port(r, rates) {
        const id = r.identifier || r.device;
        const state = r.enabled !== '1' ? 'disabled' : (r.link === 'up' ? 'up' : 'down');
        const rate = r.identifier ? rates[r.identifier] : null;
        const t = (key, fallback) => this.t(key, fallback);
        const stateText = {up: this.t('up', 'up'), down: this.t('down', 'down'), disabled: this.t('disabled', 'not configured')}[state];
        return el('a', {
            class: `pd-port pd-port--${state}`, href: EDIT + encodeURIComponent(r.id),
            'data-ospl-card': 'intf', 'data-value': id,
            'aria-label': `${r.name} ${r.descr || ''} ${stateText}`
        }, [
            el('span', {class: 'pd-port__role pd-role--' + (r.role || 'none')}),
            el('span', {class: 'pd-port__jack'}, [el('span', {class: 'pd-port__led'})]),
            el('span', {class: 'pd-port__name', text: r.name}),
            el('span', {class: 'pd-port__descr', text: r.descr || ' '}),
            el('span', {class: 'pd-port__speed', text: state === 'up' ? (r.speed || stateText) : stateText}),
            rate ? el('span', {class: 'pd-port__rate', title: this.t('rate', 'Current rate in / out')}, [
                el('span', {}, ['↓ ' + formatBits(rate.in, 0), utilisationBadge(t, 'down', rate.in, r.bw_down)]),
                el('span', {}, ['↑ ' + formatBits(rate.out, 0), utilisationBadge(t, 'up', rate.out, r.bw_up)])
            ]) : el('span', {class: 'pd-port__rate'}, [' '])
        ]);
    }

    /* even faceplate: as many ports per row as fit (at least 80 px each), reduced so the rows are equally full
       (6 ports: 6, else 3 + 3, never 5 + 1); the ports share the width */
    fitPorts() {
        const plate = this.root ? this.root.querySelector('.pd-faceplate') : null;
        if (!plate) {
            return;
        }
        const count = plate.children.length || 1;
        const width = (this.root.clientWidth || 400) - 24 - 20; /* widget and faceplate padding */
        const fit = Math.max(1, Math.floor((width + 8) / (80 + 8)));
        const rows = Math.ceil(count / fit);
        plate.style.gridTemplateColumns = `repeat(${Math.ceil(count / rows)}, minmax(0, 1fr))`;
    }

    onWidgetResize(elem, width, height) {
        this.fitPorts();
        return super.onWidgetResize(elem, width, height);
    }

    async onWidgetTick() {
        if (Date.now() - this.rowsTime > 30000) {
            const data = await fetchJSON('/api/policy_net/interfaces/search_item', {maxAge: 25000});
            this.rows = (data.rows || []).slice().sort((a, b) => String(a.sortkey).localeCompare(String(b.sortkey), undefined, {numeric: true}));
            this.rowsTime = Date.now();
        }
        const rates = await interfaceRates().catch(() => ({}));
        const physical = this.rows.filter((r) => r.kind === 'physical');
        const logical = this.rows.filter((r) => r.kind !== 'physical');
        const up = physical.filter((r) => r.enabled === '1' && r.link === 'up').length;
        this.root.replaceChildren(el('div', {}, [
            el('div', {class: 'pd-faceplate'}, physical.map((r) => this.port(r, rates))),
            el('div', {class: 'pd-legend'}, [
                el('span', {}, [el('span', {class: 'pd-dot pd-dot--up'}), this.t('up', 'up')]),
                el('span', {}, [el('span', {class: 'pd-dot pd-dot--down'}), this.t('down', 'down')]),
                el('span', {}, [el('span', {class: 'pd-dot pd-dot--disabled'}), this.t('disabled', 'not configured')]),
                el('span', {class: 'pd-legend__sep'}),
                el('span', {}, [el('span', {class: 'pd-swatch pd-role--lan'}), this.t('lan', 'LAN')]),
                el('span', {}, [el('span', {class: 'pd-swatch pd-role--wan'}), this.t('wan', 'WAN')]),
                el('span', {}, [el('span', {class: 'pd-swatch pd-role--dmz'}), this.t('dmz', 'DMZ')])
            ]),
            el('div', {class: 'pd-footer'}, [
                el('span', {class: 'pd-muted', text: fmt(this.t('summary', '%s of %s ports up'), up, physical.length) +
                    (logical.length ? ' · ' + fmt(this.t('logical', '%s logical interfaces'), logical.length) : '')}),
                el('span', {class: 'pd-grow'}),
                link('/ui/policy_net/interfaces', this.t('all', 'Interfaces'))
            ])
        ]));
        this.fitPorts();
    }
}
