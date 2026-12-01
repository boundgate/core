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
 * Shared code of the Dashboard > Status widgets (PolicyStatus*.js, metadata in Metadata/PolicyStatus.xml).
 * Not a widget itself (no metadata entry). Widgets import it statically, so all of them share one instance:
 *  - fetchJSON(): one request per URL (+ body) within maxAge, so CPU / Memory / Disk / Sessions share one
 *    resources call per tick and Interfaces / Bandwidth share the interface counters;
 *  - el(): DOM builder, text always via textContent (labels are data);
 *  - TimeChart: Chart.js time series (the library the stock dashboard loads), one y axis, line keys in the
 *    tooltip, crosshair, colours from CSS custom properties (policy_dashboard.css);
 *  - PolicyStatusWidget: BaseWidget with a root lookup, a time range selector and timer cleanup.
 */

const cache = new Map();

export function fetchJSON(url, {maxAge = 5000, method = 'GET', body = null} = {}) {
    const key = method + ' ' + url + (body ? ' ' + JSON.stringify(body) : '');
    const hit = cache.get(key);
    const now = Date.now();
    if (hit && now - hit.time < maxAge) {
        return hit.promise;
    }
    const promise = new Promise((resolve, reject) => {
        $.ajax({
            url,
            type: method,
            dataType: 'json',
            contentType: 'application/json',
            data: body ? JSON.stringify(body) : undefined,
            timeout: 15000,
            success: resolve,
            error: (xhr, status) => reject(new Error(`${url}: ${status} ${xhr.status}`))
        });
    });
    cache.set(key, {time: now, promise});
    promise.catch(() => cache.delete(key));
    return promise;
}

export function el(tag, attrs = {}, children = []) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
        if (value === null || value === undefined || value === false) {
            continue;
        }
        if (key === 'text') {
            node.textContent = value;
        } else if (key === 'class') {
            node.className = value;
        } else if (key === 'style' && typeof value === 'object') {
            Object.assign(node.style, value);
        } else if (key.startsWith('on') && typeof value === 'function') {
            node.addEventListener(key.slice(2), value);
        } else {
            node.setAttribute(key, value === true ? '' : value);
        }
    }
    for (const child of [].concat(children)) {
        if (child === null || child === undefined || child === false) {
            continue;
        }
        node.appendChild(typeof child === 'string' || typeof child === 'number' ? document.createTextNode(String(child)) : child);
    }
    return node;
}

export function icon(cls, title = null) {
    return el('i', {class: 'fa fa-fw ' + cls, 'aria-hidden': 'true', title});
}

/* translations arrive HTML escaped from gettext, show them as text */
export function plain(text) {
    const ta = document.createElement('textarea');
    ta.innerHTML = text ?? '';
    return ta.value;
}

export function fmt(template, ...args) {
    let i = 0;
    return plain(template).replace(/%[sd]/g, () => String(args[i++] ?? ''));
}

export function formatBytes(value, decimals = 1) {
    value = Number(value) || 0;
    const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
    let i = 0;
    while (Math.abs(value) >= 1000 && i < units.length - 1) {
        value /= 1000;
        i++;
    }
    return `${value.toFixed(i === 0 ? 0 : decimals)} ${units[i]}`;
}

export function formatBits(value, decimals = 1) {
    value = Number(value) || 0;
    const units = ['bps', 'kbps', 'Mbps', 'Gbps', 'Tbps'];
    let i = 0;
    while (Math.abs(value) >= 1000 && i < units.length - 1) {
        value /= 1000;
        i++;
    }
    return `${value.toFixed(i === 0 ? 0 : decimals)} ${units[i]}`;
}

/* utilisation of an interface's estimated bandwidth (interface editor, kbit/s): percent and level, null without an
   estimate or a rate; warning from 80 %, critical from 95 % (OPNsense\PolicyNet\Bandwidth) */
export function utilisation(bps, kbps) {
    kbps = Number(kbps) || 0;
    if (kbps <= 0 || bps === null || bps === undefined || Number.isNaN(Number(bps))) {
        return null;
    }
    const pct = Number(bps) * 100 / (kbps * 1000);
    return {pct, estimate: kbps * 1000, level: pct >= 95 ? 'critical' : (pct >= 80 ? 'warning' : '')};
}

/* "41 %" (with a status icon from 80 %) and the tooltip "Down: 12.3 Mbps of 30.0 Mbps estimated (41 %)";
   t(key, fallback) is the widget's translation */
export function utilisationBadge(t, direction, bps, kbps) {
    const u = utilisation(bps, kbps);
    if (u === null) {
        return null;
    }
    const pct = u.pct >= 10 ? Math.round(u.pct) : Math.round(u.pct * 10) / 10;
    const dir = direction === 'up' ? t('util_up', 'Up') : t('util_down', 'Down');
    const level = {warning: t('util_warning', 'high'), critical: t('util_critical', 'near capacity')}[u.level];
    const title = fmt(t('util_tip', '%s: %s of %s estimated (%s)'), dir, formatBits(bps), formatBits(u.estimate), `${pct} %`) +
        (level ? ' · ' + level : '');
    return el('span', {class: 'pd-util' + (u.level ? ' pd-util--' + u.level : ''), title}, [
        u.level ? icon(u.level === 'critical' ? 'fa-exclamation-circle' : 'fa-exclamation-triangle') : null,
        `${pct} %`
    ]);
}

export function formatNumber(value) {
    return Number(value || 0).toLocaleString();
}

export function formatDuration(seconds) {
    seconds = Math.max(0, Math.floor(seconds));
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    const s = seconds % 60;
    if (d > 0) {
        return `${d}d ${h}h ${m}m`;
    }
    if (h > 0) {
        return `${h}h ${m}m ${s}s`;
    }
    return `${m}m ${s}s`;
}

export function formatAgo(epoch) {
    const diff = Math.max(0, Date.now() / 1000 - epoch);
    if (diff < 60) {
        return `${Math.round(diff)}s`;
    }
    if (diff < 3600) {
        return `${Math.round(diff / 60)}m`;
    }
    if (diff < 86400) {
        return `${Math.round(diff / 3600)}h`;
    }
    return `${Math.round(diff / 86400)}d`;
}

/* CSS custom property of the dashboard (policy_dashboard.css), with a fallback */
export function token(name, fallback) {
    const value = getComputedStyle(document.body).getPropertyValue(name).trim();
    return value || fallback;
}

function alpha(color, a) {
    const m = /^#([0-9a-f]{6})$/i.exec(color);
    if (!m) {
        return color;
    }
    const n = parseInt(m[1], 16);
    return `rgba(${(n >> 16) & 255}, ${(n >> 8) & 255}, ${n & 255}, ${a})`;
}

/* vertical hairline at the hovered x (the tooltip lists every series there) */
const crosshair = {
    id: 'pdCrosshair',
    afterDatasetsDraw(chart) {
        const active = chart.tooltip?.getActiveElements?.() || [];
        if (!active.length) {
            return;
        }
        const x = active[0].element.x;
        const {top, bottom} = chart.chartArea;
        const ctx = chart.ctx;
        ctx.save();
        ctx.beginPath();
        ctx.moveTo(x, top);
        ctx.lineTo(x, bottom);
        ctx.lineWidth = 1;
        ctx.strokeStyle = token('--pd-axis', '#c2c2c2');
        ctx.stroke();
        ctx.restore();
    }
};

/* reboot marker (dashed line + label at the boot time) and a faint "no data" over gaps of the history */
const markers = {
    id: 'pdMarkers',
    afterDatasetsDraw(chart, args, opts) {
        const {ctx, chartArea, scales} = chart;
        const ink = token('--pd-ink-2', '#666666');
        ctx.save();
        ctx.font = '10px ' + (Chart.defaults.font.family || 'sans-serif');
        ctx.fillStyle = ink;
        ctx.textAlign = 'center';
        const first = chart.data.datasets[0]?.data || [];
        let gapStart = null;
        for (let i = 0; i < first.length; i++) {
            const missing = first[i].y === null || first[i].y === undefined;
            if (missing && gapStart === null) {
                gapStart = i > 0 ? first[i - 1].x : first[i].x;
            }
            if (!missing && gapStart !== null) {
                const x1 = scales.x.getPixelForValue(gapStart);
                const x2 = scales.x.getPixelForValue(first[i].x);
                if (x2 - x1 > 34) {
                    ctx.globalAlpha = 0.7;
                    ctx.fillText(opts.noData || 'no data', (x1 + x2) / 2, chartArea.bottom - 6);
                    ctx.globalAlpha = 1;
                }
                gapStart = null;
            }
        }
        for (const marker of opts.items || []) {
            if (marker.x < scales.x.min || marker.x > scales.x.max) {
                continue;
            }
            const x = scales.x.getPixelForValue(marker.x);
            ctx.strokeStyle = ink;
            ctx.setLineDash([3, 3]);
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(x, chartArea.top + 12);
            ctx.lineTo(x, chartArea.bottom);
            ctx.stroke();
            ctx.setLineDash([]);
            ctx.fillText(marker.label, x, chartArea.top + 8);
        }
        ctx.restore();
    }
};

/**
 * time series chart: series = [{key, label, color}], format(value) for axis + tooltip, max (fixed y max) or
 * suggestedMax
 */
export class TimeChart {
    constructor(canvas, {series, format = (v) => String(v), max = null, suggestedMax = null, fill = true}) {
        this.series = series;
        this.format = format;
        const grid = token('--pd-grid', '#e7e7e7');
        const ink = token('--pd-ink-2', '#666666');
        this.chart = new Chart(canvas, {
            type: 'line',
            data: {
                datasets: series.map((s) => ({
                    label: s.label,
                    data: [],
                    borderColor: s.color,
                    backgroundColor: alpha(s.color, series.length > 1 ? 0.08 : 0.16),
                    fill: fill ? 'origin' : false,
                    borderWidth: 2,
                    borderDash: s.dash ? [5, 4] : [],
                    hidden: !!s.hidden,
                    pointRadius: 0,
                    pointHoverRadius: 4,
                    pointHitRadius: 8,
                    pointHoverBorderWidth: 2,
                    pointHoverBorderColor: token('--pd-surface', '#ffffff'),
                    pointHoverBackgroundColor: s.color,
                    tension: 0.25,
                    spanGaps: false
                }))
            },
            options: {
                responsive: true,
                maintainAspectRatio: false,
                animation: false,
                normalized: true,
                parsing: false,
                interaction: {mode: 'index', intersect: false},
                layout: {padding: {top: 4, right: 4}},
                scales: {
                    x: {
                        type: 'time',
                        grid: {display: false},
                        border: {color: token('--pd-axis', '#c2c2c2')},
                        ticks: {color: ink, maxRotation: 0, autoSkipPadding: 24, font: {size: 11}}
                    },
                    y: {
                        min: 0,
                        max: max ?? undefined,
                        suggestedMax: suggestedMax ?? undefined,
                        grid: {color: grid, drawTicks: false},
                        border: {display: false},
                        ticks: {color: ink, maxTicksLimit: 5, padding: 6, font: {size: 11}, callback: (v) => format(v)}
                    }
                },
                plugins: {
                    legend: {display: false},
                    colorschemes: false,
                    pdMarkers: {items: []},
                    tooltip: {
                        backgroundColor: token('--pd-tooltip-bg', '#ffffff'),
                        borderColor: token('--pd-border', 'rgba(11,11,11,0.10)'),
                        borderWidth: 1,
                        titleColor: ink,
                        bodyColor: token('--pd-ink', '#191919'),
                        bodyFont: {weight: '600'},
                        padding: 8,
                        boxWidth: 12,
                        boxHeight: 2,
                        usePointStyle: false,
                        callbacks: {
                            label: (ctx) => ` ${format(ctx.parsed.y)}  ${ctx.dataset.label}`,
                            labelColor: (ctx) => ({borderColor: ctx.dataset.borderColor, backgroundColor: ctx.dataset.borderColor,
                                                   borderDash: ctx.dataset.borderDash})
                        }
                    }
                }
            },
            plugins: [crosshair, markers]
        });
    }

    /* [{x: ms, label}], noData: label of history gaps */
    setMarkers(items, noData) {
        this.chart.options.plugins.pdMarkers = {items, noData};
    }

    /* data: {key: [[ms, value], ...]} */
    update(data, {suggestedMax = null} = {}) {
        this.series.forEach((s, i) => {
            this.chart.data.datasets[i].data = (data[s.key] || []).map(([x, y]) => ({x, y}));
        });
        if (suggestedMax !== null) {
            this.chart.options.scales.y.suggestedMax = suggestedMax;
        }
        this.chart.update('none');
    }

    setHidden(index, hidden) {
        this.chart.setDatasetVisibility(index, !hidden);
        this.chart.update('none');
    }

    destroy() {
        this.chart.destroy();
    }
}

/* categorical slots in their validated order (identity of a series, e.g. one per interface) */
export function categorical(i) {
    const fallback = ['#257de0', '#e76624', '#00a888', '#d28e05', '#e24d8b', '#0a8f1f', '#6a4ce2', '#dc3c3d'];
    return token(`--pd-cat-${(i % 8) + 1}`, fallback[i % 8]);
}

/* boot time of the firewall for the reboot marker of history charts (cached 5 minutes) */
export async function rebootMarker(widget) {
    const sys = await fetchJSON('/api/policy_dashboard/status/sysinfo', {maxAge: 300000}).catch(() => null);
    return sys && sys.boottime ? [{x: sys.boottime * 1000, label: widget.t('reboot', 'reboot')}] : [];
}

export const RANGES = ['1h', '24h', '7d'];

/**
 * Base class of our widgets: this.root (the widget element), translations as plain text (this.t()),
 * an optional range selector, interval cleanup.
 */
export class PolicyStatusWidget extends BaseWidget {
    constructor(config) {
        super(config);
        this.timers = [];
        this.charts = [];
        /* no polling while the browser tab is hidden (after the first load); the next tick after it is shown
           refreshes the widget */
        const tick = this.onWidgetTick.bind(this);
        let loaded = false;
        this.onWidgetTick = async () => {
            if (loaded && document.hidden) {
                return null;
            }
            loaded = true;
            return tick();
        };
    }

    /* smallest width that still shows the content (new widgets get 4 columns, Dashboard > Status page) */
    getGridOptions() {
        return {minW: 2};
    }

    get root() {
        return document.querySelector(`[data-widget-instance-id="${CSS.escape(this.id)}"] .pd-widget`);
    }

    t(key, fallback = '') {
        return plain(this.translations[key] ?? fallback);
    }

    getMarkup() {
        return $('<div class="pd-widget"></div>');
    }

    /* the framework shows the title as text: decode entities of translated titles ("&amp;") */
    async onMarkupRendered() {
        const title = this.translations.title;
        if (title && /&(#\d+|\w+);/.test(title)) {
            this.config.callbacks?.updateTitle?.(plain(title));
        }
    }

    /* small select in the widget body (reference: "1 hour" next to the widget menu); kept per widget instance */
    rangeSelect(onChange) {
        const store = `pd-range-${this.id}`;
        let current = localStorage.getItem(store);
        if (!RANGES.includes(current)) {
            current = '1h';
        }
        this.range = current;
        const labels = {'1h': this.t('range_1h', '1 hour'), '24h': this.t('range_24h', '24 hours'), '7d': this.t('range_7d', '7 days')};
        const select = el('select', {class: 'pd-range', 'aria-label': this.t('range', 'Time range')},
            RANGES.map((r) => el('option', {value: r, text: labels[r], selected: r === current})));
        select.addEventListener('change', () => {
            this.range = select.value;
            localStorage.setItem(store, select.value);
            onChange(select.value);
        });
        return select;
    }

    every(ms, fn) {
        this.timers.push(setInterval(fn, ms));
    }

    onWidgetResize() {
        this.charts.forEach((c) => c.chart.resize());
        return true;
    }

    onWidgetClose() {
        this.timers.forEach((t) => clearInterval(t));
        this.timers = [];
        this.charts.forEach((c) => c.destroy());
        this.charts = [];
        super.onWidgetClose();
    }
}

/* shared interface counters -> rates (bits per second) per interface identifier */
let lastCounters = null;
let lastRates = {};
let priming = null;
export async function interfaceRates() {
    if (lastCounters === null) {
        /* first call of the page (shared by all widgets): two samples 2 s apart, so rates show right away */
        priming ??= (async () => {
            interfaceSample(await fetchJSON('/api/diagnostics/traffic/interface', {maxAge: 8000}));
            await new Promise((resolve) => setTimeout(resolve, 2000));
            return interfaceSample(await fetchJSON('/api/diagnostics/traffic/interface', {maxAge: 1000}));
        })().finally(() => {
            priming = null;
        });
        return priming;
    }
    return interfaceSample(await fetchJSON('/api/diagnostics/traffic/interface', {maxAge: 8000}));
}

function interfaceSample(data) {
    const now = data.time ? data.time * 1000 : Date.now();
    const counters = {};
    for (const [id, intf] of Object.entries(data.interfaces || {})) {
        counters[id] = {in: Number(intf['bytes received'] || 0), out: Number(intf['bytes transmitted'] || 0)};
    }
    if (lastCounters && now > lastCounters.time) {
        const dt = (now - lastCounters.time) / 1000;
        const rates = {};
        for (const [id, c] of Object.entries(counters)) {
            const p = lastCounters.counters[id];
            if (p && c.in >= p.in && c.out >= p.out) {
                rates[id] = {in: (c.in - p.in) * 8 / dt, out: (c.out - p.out) * 8 / dt};
            }
        }
        lastRates = rates;
    }
    if (!lastCounters || now > lastCounters.time) {
        lastCounters = {time: now, counters};
    }
    return lastRates;
}

/* status words -> class (colour) + icon; colour never alone, always with icon + label */
export function statusClass(kind) {
    return {
        good: ['pd-status--good', 'fa-check-circle'],
        warning: ['pd-status--warning', 'fa-exclamation-triangle'],
        critical: ['pd-status--critical', 'fa-times-circle'],
        muted: ['pd-status--muted', 'fa-minus-circle'],
        busy: ['pd-status--busy', 'fa-refresh fa-spin']
    }[kind] || ['pd-status--muted', 'fa-question-circle'];
}

export function statusChip(kind, label) {
    const [cls, ic] = statusClass(kind);
    return el('span', {class: 'pd-status ' + cls}, [icon(ic), el('span', {text: label})]);
}

export function link(href, text, iconCls = 'fa-angle-right') {
    return el('a', {class: 'pd-link', href}, [el('span', {text}), icon(iconCls)]);
}

/**
 * History chart widget (CPU, Memory, Sessions, Bandwidth): RRD history of the selected range, refreshed every
 * 60 s, with the live value (every tick, 10 s) appended as the last point and shown in the footer.
 * Subclasses define: metric() (history name), series() ([{key, label, color}]), format(v), chartOptions(),
 * live() -> {values: {key: number}, footer: [nodes]}
 */
export class HistoryWidget extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 10;
        this.history = null;
        this.historyTime = 0;
        this.historyKey = '';
    }

    chartOptions() {
        return {};
    }

    getGridOptions() {
        return {minW: 3};
    }

    headerExtras() {
        return [];
    }

    async onMarkupRendered() {
        await super.onMarkupRendered();
        const canvas = el('canvas', {role: 'img', 'aria-label': this.t('title', '')});
        this.footer = el('div', {class: 'pd-chart-footer'});
        const head = el('div', {class: 'pd-chart-head'}, [
            ...this.headerExtras(),
            el('span', {class: 'pd-grow'}),
            this.rangeSelect(() => {
                this.historyTime = 0;
                this.onWidgetTick();
            })
        ]);
        this.root.replaceChildren(head, el('div', {class: 'pd-chart'}, [canvas]), this.footer);
        this.chart = new TimeChart(canvas, {series: this.series(), format: (v) => this.format(v), ...this.chartOptions()});
        this.charts.push(this.chart);
    }

    async onWidgetTick() {
        const key = this.metric() + '/' + this.range;
        const [live] = await Promise.all([
            this.live(),
            (Date.now() - this.historyTime > 60000 || key !== this.historyKey) ? fetchJSON(
                `/api/policy_dashboard/status/history/${encodeURIComponent(this.metric())}/${this.range}`, {maxAge: 30000}
            ).then((h) => {
                this.history = h.series || {};
                this.historyTime = Date.now();
                this.historyKey = key;
            }) : null
        ]);
        const sys = await fetchJSON('/api/policy_dashboard/status/sysinfo', {maxAge: 300000}).catch(() => null);
        if (sys && sys.boottime) {
            this.chart.setMarkers([{x: sys.boottime * 1000, label: this.t('reboot', 'reboot')}], this.t('nodata', 'no data'));
        }
        const data = {};
        for (const s of this.series()) {
            const points = (this.history?.[s.key] || []).slice();
            if (live.values && live.values[s.key] !== undefined && live.values[s.key] !== null) {
                points.push([Date.now(), live.values[s.key]]);
            }
            data[s.key] = points;
        }
        this.chart.update(data, live.suggestedMax !== undefined ? {suggestedMax: live.suggestedMax} : {});
        this.footer.replaceChildren(...live.footer);
    }
}

export function figure(label, value, color = null) {
    return el('span', {class: 'pd-figure'}, [
        color ? el('span', {class: 'pd-key', style: {background: color}}) : null,
        el('span', {class: 'pd-figure__label', text: label}),
        el('b', {text: value})
    ]);
}

export function resources() {
    return fetchJSON('/api/policy_dashboard/status/resources', {maxAge: 8000});
}
