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

import {PolicyStatusWidget, TimeChart, fetchJSON, interfaceRates, formatBits, el, fmt, categorical, rebootMarker, token,
    utilisationBadge} from './PolicyStatusLib.js';

/**
 * Bandwidth of several interfaces in one chart: one colour per interface (categorical order), in = solid line,
 * out = dashed line of the same colour. The footer is the legend (click toggles an interface) with the current
 * in / out rates and, for interfaces with an estimated bandwidth, the utilisation (in = down, out = up).
 * Interfaces: all with the WAN role (default, follows role changes), all, or a chosen list.
 */
export default class PolicyStatusBandwidth extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
        this.configurable = true;
        this.interfaces = [];
        this.selected = [];
        this.hidden = new Set();
        this.history = {};
        this.historyTime = 0;
        this.historyKey = '';
        this.chartKey = '';
    }

    getGridOptions() {
        return {minW: 3};
    }

    async loadInterfaces() {
        const data = await fetchJSON('/api/policy_net/interfaces/search_item', {maxAge: 30000});
        this.interfaces = (data.rows || []).filter((r) => r.identifier && r.enabled === '1')
            .sort((a, b) => String(a.sortkey).localeCompare(String(b.sortkey), undefined, {numeric: true}));
        return this.interfaces;
    }

    label(r) {
        return r.descr ? `${r.name} (${r.descr})` : r.name;
    }

    async getWidgetOptions() {
        const rows = this.interfaces.length ? this.interfaces : await this.loadInterfaces().catch(() => []);
        return {
            mode: {
                title: this.t('mode', 'Interfaces'),
                type: 'select',
                options: [
                    {value: 'wan', label: this.t('mode_wan', 'All WAN interfaces')},
                    {value: 'all', label: this.t('mode_all', 'All interfaces')},
                    {value: 'custom', label: this.t('mode_custom', 'Chosen interfaces (below)')}
                ],
                default: 'wan'
            },
            interfaces: {
                title: this.t('chosen', 'Chosen interfaces'),
                type: 'select_multiple',
                options: rows.map((r) => ({value: r.identifier, label: this.label(r)})),
                default: rows.filter((r) => r.role === 'wan').map((r) => r.identifier)
            }
        };
    }

    /* instances from before the interface modes stored one interface; the old default (first WAN) becomes
       "All WAN interfaces", another interface becomes a chosen list */
    async migrate() {
        const stored = this.config.widget || {};
        if (stored.mode || !stored.interface) {
            return;
        }
        const firstWan = this.interfaces.find((r) => r.role === 'wan');
        this.setWidgetConfig(firstWan && stored.interface === firstWan.identifier ?
            {mode: 'wan'} : {mode: 'custom', interfaces: [stored.interface]});
    }

    async select() {
        const config = await this.getWidgetConfig();
        const rows = this.interfaces;
        let chosen;
        if (config.mode === 'all') {
            chosen = rows;
        } else if (config.mode === 'custom') {
            chosen = rows.filter((r) => (config.interfaces || []).includes(r.identifier));
        } else {
            chosen = rows.filter((r) => r.role === 'wan');
        }
        this.selected = chosen.slice(0, 8);
        let title = this.t('title', 'Bandwidth');
        if (config.mode === 'all') {
            title += ': ' + this.t('title_all', 'all interfaces');
        } else if (config.mode === 'custom') {
            title += ': ' + (this.selected.length <= 2 ? this.selected.map((r) => r.descr || r.name).join(', ') :
                fmt(this.t('title_n', '%s interfaces'), this.selected.length));
        } else {
            title += ': ' + this.t('title_wan', 'WAN');
        }
        this.config.callbacks?.updateTitle?.(title);
    }

    async onWidgetOptionsChanged() {
        await this.select();
        this.historyTime = 0;
    }

    async onMarkupRendered() {
        await super.onMarkupRendered();
        await this.loadInterfaces().catch(() => []);
        await this.migrate();
        await this.select();
        this.canvas = el('canvas', {role: 'img', 'aria-label': this.t('title', 'Bandwidth')});
        this.footer = el('div', {class: 'pd-chart-footer pd-legend-rates'});
        this.root.replaceChildren(
            el('div', {class: 'pd-chart-head'}, [
                el('span', {class: 'pd-muted pd-small', text: this.t('key', 'solid: in, dashed: out')}),
                el('span', {class: 'pd-grow'}),
                this.rangeSelect(() => {
                    this.historyTime = 0;
                    this.onWidgetTick();
                })
            ]),
            el('div', {class: 'pd-chart'}, [this.canvas]),
            this.footer
        );
    }

    series() {
        const result = [];
        this.selected.forEach((r, i) => {
            const color = categorical(i);
            const name = r.name;
            result.push({key: r.identifier + ':in', label: `${name} ${this.t('in', 'in')}`, color, hidden: this.hidden.has(r.identifier)});
            result.push({key: r.identifier + ':out', label: `${name} ${this.t('out', 'out')}`, color, dash: true,
                         hidden: this.hidden.has(r.identifier)});
        });
        return result;
    }

    ensureChart() {
        const key = this.selected.map((r) => r.identifier).join(',');
        if (this.chart && key === this.chartKey) {
            return;
        }
        if (this.chart) {
            this.chart.destroy();
            this.charts = this.charts.filter((c) => c !== this.chart);
        }
        this.chartKey = key;
        this.chart = new TimeChart(this.canvas, {
            series: this.series(), fill: false, suggestedMax: 1000,
            format: (v) => formatBits(v, v >= 1000 && v < 10000 ? 1 : 0)
        });
        this.charts.push(this.chart);
    }

    toggle(id) {
        if (this.hidden.has(id)) {
            this.hidden.delete(id);
        } else {
            this.hidden.add(id);
        }
        const index = this.selected.findIndex((r) => r.identifier === id);
        if (index >= 0 && this.chart) {
            this.chart.setHidden(index * 2, this.hidden.has(id));
            this.chart.setHidden(index * 2 + 1, this.hidden.has(id));
        }
        this.renderFooter();
    }

    renderFooter() {
        const rates = this.rates || {};
        const t = (key, fallback) => this.t(key, fallback);
        this.footer.replaceChildren(...this.selected.map((r, i) => {
            const rate = rates[r.identifier];
            const off = this.hidden.has(r.identifier);
            return el('button', {
                type: 'button', class: 'pd-legend-item' + (off ? ' pd-legend-item--off' : ''),
                'aria-pressed': off ? 'false' : 'true', title: this.t('toggle', 'Show or hide in the chart'),
                onclick: () => this.toggle(r.identifier)
            }, [
                el('span', {class: 'pd-key', style: {background: categorical(i)}}),
                el('span', {class: 'pd-figure__label', text: this.label(r)}),
                rate ? el('b', {}, [
                    `↓${formatBits(rate.in)}`, utilisationBadge(t, 'down', rate.in, r.bw_down),
                    ` ↑${formatBits(rate.out)}`, utilisationBadge(t, 'up', rate.out, r.bw_up)
                ]) : el('b', {text: '-'})
            ]);
        }));
        if (!this.selected.length) {
            this.footer.replaceChildren(el('span', {class: 'pd-muted', text: this.t('none', 'No interface selected')}));
        }
    }

    async onWidgetTick() {
        if (Date.now() - (this.interfacesTime || 0) > 60000) {
            /* roles can change: "All WAN interfaces" follows them */
            await this.loadInterfaces().catch(() => []);
            this.interfacesTime = Date.now();
            await this.select();
        }
        this.ensureChart();
        const key = this.chartKey + '/' + this.range;
        if (Date.now() - this.historyTime > 60000 || key !== this.historyKey) {
            const results = await Promise.all(this.selected.map((r) => fetchJSON(
                `/api/policy_dashboard/status/history/traffic-${encodeURIComponent(r.identifier)}/${this.range}`, {maxAge: 30000}
            ).catch(() => ({series: {}}))));
            this.history = {};
            this.selected.forEach((r, i) => {
                const series = results[i].series || {};
                this.history[r.identifier + ':in'] = series.in || [];
                this.history[r.identifier + ':out'] = series.out || [];
            });
            this.historyTime = Date.now();
            this.historyKey = key;
            this.chart.setMarkers(await rebootMarker(this), this.t('nodata', 'no data'));
        }
        this.rates = await interfaceRates().catch(() => ({}));
        const now = Date.now();
        const data = {};
        for (const r of this.selected) {
            const rate = this.rates[r.identifier];
            data[r.identifier + ':in'] = (this.history[r.identifier + ':in'] || []).concat(rate ? [[now, rate.in]] : []);
            data[r.identifier + ':out'] = (this.history[r.identifier + ':out'] || []).concat(rate ? [[now, rate.out]] : []);
        }
        this.chart.update(data);
        this.renderFooter();
    }
}
