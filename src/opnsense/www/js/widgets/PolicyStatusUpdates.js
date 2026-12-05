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

import {PolicyStatusWidget, fetchJSON, el, icon, statusChip, statusClass, link, formatAgo, fmt} from './PolicyStatusLib.js';

const ICONS = {
    av: 'fa-bug', ips: 'fa-shield', appcontrol: 'fa-th-large', webcat: 'fa-filter', dnsfilter: 'fa-ban',
    geoip: 'fa-globe', ipinfo: 'fa-info-circle', isdb: 'fa-cloud', asn: 'fa-sitemap', bogons: 'fa-eye-slash',
    hosts: 'fa-tags'
};

function itemKind(row) {
    if (row.activity) {
        return 'busy';
    }
    if (!row.enabled || row.state === 'disabled' || row.state === 'not_installed') {
        return 'muted';
    }
    if (['ok', 'valid'].includes(row.state)) {
        return 'good';
    }
    if (['failed', 'expired'].includes(row.state)) {
        return 'critical';
    }
    if (['outdated', 'warning', 'expiring'].includes(row.state)) {
        return 'warning';
    }
    return 'muted';
}

/* Firmware & security updates: firmware status plus one tile per security service (like the reference's
   licence tiles), the other update items summarised in one line */
export default class PolicyStatusUpdates extends PolicyStatusWidget {
    constructor(config) {
        super(config);
        this.tickTimeout = 120;
    }

    firmware(fw) {
        let kind = 'good';
        let label = this.t('uptodate', 'Up to date');
        const upgrades = (fw.upgrade_packages || []).length + (fw.new_packages || []).length;
        if (fw.needs_reboot === '1' || fw.upgrade_needs_reboot === '1' && upgrades) {
            kind = 'warning';
            label = this.t('reboot', 'Reboot required');
        }
        if (upgrades > 0) {
            kind = 'warning';
            label = fmt(this.t('available', '%s updates available'), upgrades);
        }
        if (fw.upgrade_major_version) {
            kind = 'warning';
            label = fmt(this.t('major', 'Upgrade to %s available'), fw.upgrade_major_version);
        }
        /* status "none": nothing to install, or (without a last check) never checked */
        if (fw.status === 'none' && !fw.last_check) {
            kind = this.checking ? 'busy' : 'warning';
            label = this.checking ? this.t('checking', 'Checking for updates…') : this.t('unchecked', 'Not checked yet');
        }
        if (fw.status === 'error' || (fw.connection && fw.connection !== 'ok')) {
            kind = 'critical';
            label = this.t('nocheck', 'Update check failed');
        }
        return el('a', {class: 'pd-fw', href: '/ui/policy_updates#firmware'}, [
            el('div', {class: 'pd-fw__title'}, [icon('fa-microchip'), el('span', {text: this.t('fw', 'Firmware')}),
                el('span', {class: 'pd-muted', text: ` ${fw.product?.product_name || ''} ${fw.product_version || fw.product?.product_version || ''}`})]),
            el('div', {class: 'pd-fw__state'}, [statusChip(kind, label),
                fw.last_check ? el('span', {class: 'pd-muted', text: ' · ' + fmt(this.t('checked', 'checked %s'), fw.last_check)}) : null])
        ]);
    }

    /* managed WiFi access points: OpenWrt updates found by the daily check (hidden without access points or
       without access to the WiFi controller) */
    accessPoints(fwap) {
        const rows = (fwap && fwap.rows) || [];
        if (!rows.length) {
            return null;
        }
        const avail = rows.filter((r) => r.enabled === '1' && r.state === 'available');
        const failed = rows.filter((r) => r.upgrade && r.upgrade.state === 'failed' && r.state === 'available');
        let chip = statusChip('good', fmt(this.t('apscurrent', '%s up to date'), rows.length));
        if (fwap.job && fwap.job.running) {
            chip = statusChip('busy', this.t('apsrunning', 'Upgrade running'));
        } else if (failed.length) {
            chip = statusChip('critical', this.t('apsfailed', 'Upgrade failed'));
        } else if (avail.length) {
            chip = statusChip('warning', fmt(this.t('apsavail', 'OpenWrt update for %s of %s'), avail.length, rows.length));
        }
        return el('a', {class: 'pd-fw', href: '/ui/policy_updates#access-points'}, [
            el('div', {class: 'pd-fw__title'}, [icon('fa-wifi'), el('span', {text: this.t('aps', 'Access points')})]),
            el('div', {class: 'pd-fw__state'}, [chip])
        ]);
    }

    /* no firmware check since boot: start the stock background check once (throttled on the firewall), then
       look again every 15 s until the result is there */
    async ensureChecked(fw) {
        const unchecked = fw.status === 'none' && !fw.last_check;
        if (!unchecked) {
            this.checking = false;
            this.tickTimeout = 120;
            return;
        }
        /* read only dashboard or System not Read-Write (System: Admin Profiles): starting the check is a write of
           System > Firmware (the API refuses it, $ospWriteAlso), only show what is there */
        const access = window.OSPolicyAccess;
        const readOnly = !!(access && (access.readOnly || (access.areas && access.areas.system !== 'rw')));
        if (!this.checkRequested && !readOnly) {
            this.checkRequested = true;
            const res = await fetchJSON('/api/policy_dashboard/status/firmware_check', {method: 'POST', body: {}, maxAge: 0})
                .catch(() => ({}));
            this.checking = ['started', 'throttled'].includes(res.status);
        }
        this.tickTimeout = this.checking ? 15 : 120;
    }

    /* even grid: as many columns as fit (tiles of about 100 px), reduced until the rows are full or the last row
       is as full as possible (at most 3 columns: 6 tiles = 3 + 3, never 5 + 1) */
    balanceTiles() {
        if (!this.tiles || !this.tileCount) {
            return;
        }
        const width = this.tiles.clientWidth || (this.root ? this.root.clientWidth : 0) || 400;
        const n = this.tileCount;
        const fit = Math.max(2, Math.min(3, Math.floor((width + 6) / 104), n));
        let best = fit;
        for (let c = fit; c >= 2; c--) {
            const rest = n % c;
            if (rest === 0) {
                best = c;
                break;
            }
            if (rest > n % best) {
                best = c;
            }
        }
        this.tiles.style.gridTemplateColumns = `repeat(${best}, minmax(0, 1fr))`;
    }

    onWidgetResize(elem, width, height) {
        this.balanceTiles();
        return super.onWidgetResize(elem, width, height);
    }

    async onWidgetTick() {
        const [fw, items, fwap] = await Promise.all([
            fetchJSON('/api/core/firmware/status', {maxAge: this.checking ? 10000 : 60000}).catch(() => ({})),
            fetchJSON('/api/policy_updates/items/list', {maxAge: 60000}).catch(() => ({rows: []})),
            fetchJSON('/api/policy_wifi/aps/firmware', {maxAge: 60000}).catch(() => ({rows: []}))
        ]);
        await this.ensureChecked(fw);
        const rows = items.rows || [];
        const security = rows.filter((r) => r.category === 'security');
        const others = rows.filter((r) => r.category !== 'security' && r.enabled);
        const othersOk = others.filter((r) => itemKind(r) === 'good').length;
        const tiles = el('div', {class: 'pd-tiles'}, security.map((r) => {
            const kind = itemKind(r);
            const [cls] = statusClass(kind);
            const when = r.last_success ? fmt(this.t('ago', '%s ago'), formatAgo(r.last_success)) : this.t('never', 'never updated');
            const full = r.last_success ? fmt(this.t('updated', 'updated %s ago'), formatAgo(r.last_success)) : when;
            return el('a', {class: 'pd-tile ' + cls, href: '/ui/policy_updates#security',
                            title: `${r.name}: ${r.state}${r.error ? ' - ' + r.error : ''} (${full})`}, [
                icon(ICONS[r.id] || (r.id.startsWith('feed_') ? 'fa-rss' : 'fa-database')),
                el('span', {class: 'pd-tile__name', text: r.name.replace(/^Threat feed: /, '')}),
                statusChip(kind, kind === 'good' ? when : (r.state || '').replace('_', ' '))
            ]);
        }));
        this.tiles = tiles;
        this.tileCount = security.length;
        this.balanceTiles();
        const summary = items.summary || {};
        this.root.replaceChildren(el('div', {}, [
            this.firmware(fw),
            this.accessPoints(fwap),
            security.length ? tiles : el('div', {class: 'pd-empty', text: this.t('noitems', 'No security services installed')}),
            others.length ? el('div', {class: 'pd-subline'}, [
                statusChip(othersOk === others.length ? 'good' : 'warning',
                    fmt(this.t('data', 'Other databases: %s of %s up to date'), othersOk, others.length)),
                summary.next ? el('span', {class: 'pd-muted', text: ' · ' + fmt(this.t('next', 'next run %s'),
                    new Date(summary.next * 1000).toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}))}) : null
            ]) : null,
            el('div', {class: 'pd-footer'}, [
                link('/ui/policy_updates#firmware', this.t('fwlink', 'Firmware')),
                (fwap.rows || []).length ? link('/ui/policy_updates#access-points', this.t('apslink', 'Access points')) : null,
                link('/ui/policy_updates#security', this.t('seclink', 'Security updates'))
            ])
        ]));
    }
}
