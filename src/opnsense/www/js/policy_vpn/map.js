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
 * VPN > VPN Location Map: this firewall and the remote gateway of every tunnel on a map, lines coloured by the
 * tunnel state (like the reference firewall's VPN Location Map).
 *
 *   map        Leaflet (js/policy_vpn/leaflet, bundled). Background: raster tiles of OpenStreetMap or a configured
 *              tile server, loaded by the administrator's browser (not the firewall), or the bundled Natural Earth
 *              outlines (worldmap_data.js, public domain) without any external request; the outlines are also the
 *              automatic fallback when the tiles do not load.
 *   positions  this firewall: its Device Location (latitude / longitude), else the country of its public address;
 *              peers: the country of their address in the firewall's local IP database (label point of the
 *              country, several of one country = one pin with a count badge). Private and other non public peer
 *              addresses have no location: listed only ("Local network"), never drawn.
 *   live       /api/policy_vpn/map/state every 5 s while the tab is visible (states and counters, updated in
 *              place: view, pinned card and a drag in progress are kept); /api/policy_vpn/map/list (with the
 *              location lookups) on load, when tunnels or peer addresses change, and every 60 s
 *   drag       administrators with write access drag this firewall's pin: saved as Device Location, Undo on the card
 *   #tunnel=<name> selects a tunnel (for "Locate on VPN map" links of other pages)
 */
(function (window, $) {
    'use strict';

    const OSP = window.OSPolicy;
    const L = window.L;
    const el = OSP.util.el;
    const icon = OSP.util.icon;
    const clear = OSP.util.clear;
    const List = OSP.List;
    const API = '/api/policy_vpn/map/';
    const POLL_MS = 5000;
    const FULL_MS = 60000;
    const OSM_ATTRIBUTION = '&copy; <a href="https://www.openstreetmap.org/copyright" target="_blank" rel="noopener">OpenStreetMap</a> contributors';

    let t = {};
    let world = null;
    let nodes = {};
    let data = null;          // last full answer of list (peers updated by state)
    let lmap = null;
    let base = null;          // {kind: 'tiles'|'outline', layer}
    let outlines = null;      // country polygons (outline map)
    let fitted = false;
    let selected = null;      // key of the pinned card ('@self' or a tunnel name)
    let hovered = null;       // key of the card shown on hover
    let dragging = false;
    let dragPoint = null;     // L.LatLng of this firewall's pin while it is dragged / saved
    let undoLocation = null;  // Device Location before the last drag, for Undo
    let marks = {};           // key => {key, kind, peer, marker, line, sig}
    let pollTimer = null;
    let fullAt = 0;
    const boxes = {};

    /* ---------------------------------------------------------------------------------- geometry */

    /* Miller projection of the bundled outlines (boundgate/tools/worldmap/build.py) */
    function miller(lat) {
        const clamped = Math.max(Math.min(lat, world.latMax), world.latMin);
        return 1.25 * Math.log(Math.tan(Math.PI / 4 + 0.4 * clamped * Math.PI / 180));
    }

    function unproject(x, y) {
        const scale = world.w / (2 * Math.PI);
        const ym = miller(world.latMax) - y / scale;
        const lat = (2.5 * Math.atan(Math.exp(0.8 * ym)) - 0.625 * Math.PI) * 180 / Math.PI;
        return L.latLng(lat, x / world.w * 360 - 180);
    }

    function project(lon, lat) {
        const scale = world.w / (2 * Math.PI);
        return [(lon + 180) / 360 * world.w, (miller(world.latMax) - miller(lat)) * scale];
    }

    /** sub paths of a country outline as arrays of [x, y] (map units) */
    function subpaths(d) {
        return String(d || '').split('M').filter(Boolean).map((sub) => {
            const parts = sub.replace(/z/g, '').split('l');
            let [x, y] = parts[0].trim().split(/\s+/).map(Number);
            const pts = [[x, y]];
            parts.slice(1).forEach((delta) => {
                const [dx, dy] = delta.trim().split(/\s+/).map(Number);
                x += dx;
                y += dy;
                pts.push([x, y]);
            });
            return pts;
        });
    }

    /*
     * bounds of a country for "zoom to tunnels": only the outline parts near its label point, so far away
     * territories (Alaska / Hawaii, overseas departments, Svalbard, ...) do not widen the view
     */
    const NEAR = 30;   // map units (about 11 degrees of longitude)
    function countryBounds(code) {
        if (boxes[code] !== undefined) {
            return boxes[code];
        }
        const c = world.countries[code];
        if (!c) {
            return (boxes[code] = null);
        }
        const [lx, ly] = project(c.c[0], c.c[1]);
        const box = [lx, ly, lx, ly];
        subpaths(c.d).forEach((pts) => {
            const xs = pts.map((p) => p[0]);
            const ys = pts.map((p) => p[1]);
            const b = [Math.min(...xs), Math.min(...ys), Math.max(...xs), Math.max(...ys)];
            if (Math.hypot(Math.max(b[0] - lx, 0, lx - b[2]), Math.max(b[1] - ly, 0, ly - b[3])) <= NEAR) {
                box[0] = Math.min(box[0], b[0]);
                box[1] = Math.min(box[1], b[1]);
                box[2] = Math.max(box[2], b[2]);
                box[3] = Math.max(box[3], b[3]);
            }
        });
        return (boxes[code] = L.latLngBounds(unproject(box[0], box[3]), unproject(box[2], box[1])));
    }

    function countryPoint(code) {
        const c = world.countries[code];
        return c ? L.latLng(c.c[1], c.c[0]) : null;
    }

    /* ---------------------------------------------------------------------------------- formatting */

    function fmtDuration(seconds) {
        let s = Math.max(0, Math.floor(Number(seconds) || 0));
        const d = Math.floor(s / 86400);
        s -= d * 86400;
        const h = Math.floor(s / 3600);
        s -= h * 3600;
        const m = Math.floor(s / 60);
        s -= m * 60;
        return (d ? d + 'd ' : '') + (d || h ? h + 'h ' : '') + (d || h || m ? m + 'm ' : '') + s + 's';
    }

    function flag(code) {
        return /^[A-Za-z]{2}$/.test(code || '') ? el('img', {
            class: 'vpnmap-flag', alt: '', 'aria-hidden': 'true', src: '/ui/css/flags/4x3/' + code.toLowerCase() + '.svg'
        }) : null;
    }

    function escapeHtml(text) {
        return String(text).replace(/[&<>"']/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'})[c]);
    }

    function statusLabel(status) {
        return ({up: t.up, partial: t.partial, ike: t.ikeOnly, connecting: t.connecting, idle: t.idle, down: t.down, disabled: t.disabled})[status] || status;
    }

    function statusNode(status) {
        return el('span', {class: 'vpnmap-state vpnmap-state--' + status}, [
            el('span', {class: 'vpnmap-dot', 'aria-hidden': 'true'}), el('span', {text: statusLabel(status)})
        ]);
    }

    /** where a peer goes: country | local | unknown */
    function placement(peer) {
        if (!peer.address) {
            return 'unknown';
        }
        if (peer.scope && peer.scope !== 'public') {
            return 'local';
        }
        if (peer.geo && peer.geo.kind === 'city') {
            return 'country';
        }
        return peer.country_code && world.countries[peer.country_code] ? 'country' : 'unknown';
    }

    /**
     * position of a located address: city coordinates (MaxMind GeoLite2 City) or the country's label point;
     * key groups the pins (one per city / country)
     */
    function geoPosition(geo, countryCode) {
        if (geo && geo.kind === 'city') {
            return {key: 'g:@' + Number(geo.latitude).toFixed(3) + ',' + Number(geo.longitude).toFixed(3),
                latlng: L.latLng(Number(geo.latitude), Number(geo.longitude)), city: true};
        }
        const pos = countryPoint(countryCode);
        return pos ? {key: 'g:' + countryCode, latlng: pos, city: false} : null;
    }

    /** "City: London, England (MaxMind, ±20 km)" / "Country: United Kingdom (IPinfo)" */
    function geoText(geo, countryCode, countryName) {
        if (geo && geo.kind === 'city') {
            const where = [geo.city, geo.subdivision].filter(Boolean).join(', ') + (geo.country_code ? ', ' + geo.country_code : '');
            return OSP.fmt(t.posCity, where) + ' (' + (geo.radius ? OSP.fmt(t.posMaxmindRadius, geo.radius) : 'MaxMind') + ')';
        }
        const name = countryName || (world.countries[countryCode] ? world.countries[countryCode].n : countryCode);
        return OSP.fmt(t.posCountry, name) + ' (' + (geo && geo.source === 'maxmind' ? 'MaxMind' : 'IPinfo') + ')';
    }

    /** this firewall's position, null when unknown */
    function selfLatLng() {
        if (dragPoint) {
            return dragPoint;
        }
        const s = data.self;
        if (s.source === 'manual' && s.latitude !== null && s.longitude !== null) {
            return L.latLng(Number(s.latitude), Number(s.longitude));
        }
        if (s.source === 'geoip' && s.geo) {
            const pos = geoPosition(s.geo, s.country_code);
            return pos ? pos.latlng : null;
        }
        return s.country_code ? countryPoint(s.country_code) : null;
    }

    /* ---------------------------------------------------------------------------------- page layout */

    function build(root) {
        const ro = OSP.isReadOnly();
        const btn = (cls, label, fn) => el('button', {type: 'button', class: 'btn btn-default btn-sm', 'data-osp-read': '1',
            on: {click: fn}}, [icon(cls), el('span', {text: label})]);
        const toolbar = el('div', {class: 'ospl-toolbar'}, [
            el('div', {class: 'ospl-toolbar-left'}, [
                btn('fa-refresh', t.refresh, () => loadFull()),
                btn('fa-map-marker', t.deviceLocation, () => openLocation()),
                btn('fa-map-o', t.mapSettings, () => openSettings())
            ])
        ]);
        const zbtn = (cls, label, fn) => el('button', {type: 'button', class: 'btn btn-default btn-xs', title: label,
            'aria-label': label, 'data-osp-read': '1', on: {click: fn}}, icon(cls));

        nodes.mapEl = el('div', {class: 'vpnmap-leaflet', role: 'application', 'aria-label': t.mapLabel});
        nodes.card = el('div', {class: 'vpnmap-card', role: 'tooltip', hidden: true});
        nodes.notice = el('div', {class: 'vpnmap-notice', hidden: true});
        /* reference style: type filter chips (up / down per VPN type) and a Legend button, top right of the map */
        nodes.chips = el('div', {class: 'vpnmap-filters', role: 'group', 'aria-label': t.filters});
        nodes.legend = el('div', {class: 'vpnmap-legend-panel', hidden: true});
        nodes.canvas = el('div', {class: 'vpnmap-canvas'}, [
            nodes.mapEl,
            el('div', {class: 'vpnmap-zoom btn-group-vertical'}, [
                zbtn('fa-plus', t.zoomIn, () => lmap.zoomIn()),
                zbtn('fa-minus', t.zoomOut, () => lmap.zoomOut()),
                zbtn('fa-arrows-alt', t.zoomFit, () => fit()),
                zbtn('fa-globe', t.zoomWorld, () => lmap.setView([30, 10], 2))
            ]),
            nodes.notice, nodes.chips, nodes.legend, nodes.card
        ]);
        nodes.aside = el('div', {class: 'vpnmap-aside'});
        nodes.note = el('p', {class: 'vpnmap-note'});
        root.appendChild(el('div', {class: 'ospl-root vpnmap' + (ro ? ' is-readonly' : '')}, [
            toolbar, el('div', {class: 'vpnmap-body'}, [nodes.canvas, nodes.aside]), nodes.note
        ]));

        lmap = L.map(nodes.mapEl, {
            zoomControl: false, minZoom: 1, maxZoom: 18, zoomSnap: 0.25, zoomDelta: 0.5,
            /* Mac trackpads / smooth wheels: many small wheel events; more pixels per zoom level = gentler zoom */
            wheelPxPerZoomLevel: 140, wheelDebounceTime: 30,
            /* one copy of the world: tiles do not wrap, so pins and lines never sit on another copy */
            maxBounds: [[-85, -200], [85, 200]], maxBoundsViscosity: 0.8, worldCopyJump: false
        });
        lmap.attributionControl.setPrefix('<a href="https://leafletjs.com" target="_blank" rel="noopener">Leaflet</a>');
        lmap.setView([30, 10], 2);
        lmap.on('zoomend', () => layout());
        lmap.on('move zoom', () => positionCard());
        lmap.on('click', () => select(null));
        /* keyboard: a focused pin shows its card */
        nodes.mapEl.addEventListener('focusin', (e) => {
            const pin = e.target.querySelector && (e.target.closest('[data-key]') || e.target.querySelector('[data-key]'));
            if (pin) {
                showCard(pin.dataset.key, false);
            }
        });
        nodes.mapEl.addEventListener('focusout', () => hideCard());
        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape' && selected !== null) {
                select(null);
            }
        });
        window.addEventListener('resize', () => layout());
    }

    /* ---------------------------------------------------------------------------------- background */

    function setBase(cfg) {
        const want = cfg && cfg.mode !== 'offline' && cfg.url && !tileProblem ? 'tiles' : 'outline';
        const key = want === 'tiles' ? cfg.url + '|' + cfg.attribution : 'outline';
        if (base && base.key === key) {
            return;
        }
        if (base) {
            lmap.removeLayer(base.layer);
            if (base.kind === 'outline') {
                lmap.attributionControl.removeAttribution(t.credit);
            }
        }
        nodes.canvas.classList.toggle('is-outline', want === 'outline');
        if (want === 'outline') {
            base = {kind: 'outline', key: key, layer: outlineLayer()};
            base.layer.addTo(lmap);
            lmap.attributionControl.addAttribution(t.credit);
            highlightCountries();
            return;
        }
        const layer = L.tileLayer(cfg.url, {
            maxZoom: 19,
            attribution: cfg.mode === 'osm' ? OSM_ATTRIBUTION : escapeHtml(cfg.attribution),
            /* OpenStreetMap's tile policy wants a Referer: send this GUI's origin (the page itself sends none) */
            referrerPolicy: 'strict-origin-when-cross-origin',
            subdomains: 'abc',
            noWrap: true
        });
        let loaded = 0;
        let failed = 0;
        layer.on('tileload', () => {
            loaded++;
        });
        layer.on('tileerror', () => {
            failed++;
            if (failed >= 4) {
                fallback();
            }
        });
        const fallback = () => {
            if (loaded === 0 && base && base.layer === layer) {
                /* tiles blocked, unreachable or too slow: the bundled outlines instead */
                tileProblem = true;
                setBase({mode: 'offline'});
                renderNotice();
                renderNote();
            }
        };
        base = {kind: 'tiles', key: key, layer: layer};
        layer.addTo(lmap);
        /* a firewalled browser may never get an answer (no tileerror): give up after 8 s without any tile */
        setTimeout(fallback, 8000);
    }
    let tileProblem = false;

    function outlineLayer() {
        if (outlines) {
            return outlines.group;
        }
        /* own pane below the lines (overlay pane): added later (tile fallback), it must not cover them */
        if (!lmap.getPane('vpnmapOutline')) {
            lmap.createPane('vpnmapOutline').style.zIndex = 250;
        }
        const renderer = L.svg({padding: 0.5, pane: 'vpnmapOutline'});
        const group = L.layerGroup();
        const byCode = {};
        Object.keys(world.countries).forEach((code) => {
            const c = world.countries[code];
            if (!c.d) {
                return;
            }
            const rings = subpaths(c.d).map((pts) => pts.map((p) => unproject(p[0], p[1])));
            const poly = L.polygon(rings, {renderer: renderer, interactive: false, className: 'vpnmap-country',
                stroke: true, weight: 0.8, color: '#ffffff', fillColor: '#d5dde4', fillOpacity: 1});
            byCode[code] = poly;
            group.addLayer(poly);
        });
        outlines = {group: group, byCode: byCode};
        return group;
    }

    function highlightCountries() {
        if (!outlines || !base || base.kind !== 'outline' || !data) {
            return;
        }
        const codes = {};
        data.peers.forEach((p) => {
            if (placement(p) === 'country') {
                codes[p.country_code] = true;
            }
        });
        if (data.self.source === 'geoip') {
            codes[data.self.country_code] = true;
        }
        Object.keys(outlines.byCode).forEach((code) => {
            outlines.byCode[code].setStyle({fillColor: codes[code] ? '#c3d3e2' : '#d5dde4'});
        });
    }

    /* ---------------------------------------------------------------------------------- types, filters, groups */

    /* line colours by VPN type like the reference (IPsec orange, SSL VPN purple); down: grey dashed */
    const TYPES = {
        ipsec: {color: '#f0a030'},
        wireguard: {color: '#17a2a2'},
        openvpn: {color: '#9966ff'}
    };
    const UP_STATES = ['up', 'partial', 'ike', 'connecting', 'idle'];
    const SEVERITY = {down: 4, connecting: 3, ike: 3, partial: 3, idle: 2, up: 1, disabled: 0};
    let filters = {};

    function typeLabel(type) {
        return ({ipsec: t.typeIpsec, wireguard: t.typeWireguard, openvpn: t.typeOpenvpn})[type] || type;
    }

    function isUp(peer) {
        return UP_STATES.indexOf(peer.status) !== -1;
    }

    function filterKey(peer) {
        return peer.type + (isUp(peer) ? '-up' : '-down');
    }

    function visiblePeers() {
        return data.peers.filter((p) => filters[filterKey(p)] !== false);
    }

    /** state of a group of peers: up (all up), down (none up, some enabled), disabled, partial (mixed) */
    function groupState(peers) {
        const enabled = peers.filter((p) => p.status !== 'disabled');
        if (!enabled.length) {
            return 'disabled';
        }
        const up = enabled.filter(isUp);
        if (!up.length) {
            return 'down';
        }
        return up.length === enabled.length && up.every((p) => p.status === 'up') ? 'up' : 'partial';
    }

    /** peers on the map grouped by position: one pin per country (or "local network"), a count badge for several */
    function groups() {
        const result = {};
        visiblePeers().forEach((peer) => {
            const where = placement(peer);
            /* private / non public addresses have no location: listed only, never drawn */
            if (where !== 'country') {
                return;
            }
            const pos = geoPosition(peer.geo, peer.country_code);
            if (!pos) {
                return;
            }
            (result[pos.key] = result[pos.key] || {key: pos.key, where: where, code: peer.country_code, latlng: pos.latlng,
                city: pos.city ? peer.geo : null, peers: []}).peers.push(peer);
        });
        Object.values(result).forEach((g) => {
            g.peers.sort((a, b) => SEVERITY[b.status] - SEVERITY[a.status] || a.name.localeCompare(b.name));
            g.state = groupState(g.peers);
            /* line colour: the type of the group's peers (the first, most severe one when mixed) */
            g.type = g.peers[0].type;
        });
        return result;
    }

    function groupOfPeer(peerKey) {
        const peer = data.peers.find((p) => p.key === peerKey);
        if (!peer) {
            return null;
        }
        const pos = placement(peer) === 'country' ? geoPosition(peer.geo, peer.country_code) : null;
        return pos ? pos.key : null;
    }

    /* ---------------------------------------------------------------------------------- marks */

    /*
     * marker size factor by zoom level: world view 1 (pins about 22 px, 3 px lines, 13 px labels), country /
     * region (zoom 5) 1.5, city / street (zoom 10 and closer) 2
     */
    function sizeFactor(zoom) {
        const z = zoom === undefined ? lmap.getZoom() : zoom;
        if (z <= 2) {
            return 1;
        }
        if (z <= 5) {
            return 1 + (z - 2) / 3 * 0.5;
        }
        return Math.min(2, 1.5 + (z - 5) / 5 * 0.5);
    }

    /*
     * every mark sits on its own latitude / longitude (Leaflet reprojects markers and lines at every zoom and during
     * the zoom animation); only icon sizes and label sides change with the zoom. A group in this firewall's own
     * (automatic) country has the same position as the firewall: its pin is drawn beside it with a short leader
     * inside the icon (an icon offset, the position itself is unchanged).
     */
    function anchors(zoom) {
        const k = sizeFactor(zoom);
        const result = [];
        const self = selfLatLng();
        if (self) {
            result.push({key: '@self', kind: 'self', anchor: self});
        }
        Object.values(groups()).forEach((g) => {
            const pos = g.latlng;
            const coincide = !!(self && pos && self.equals(pos, 1e-6));
            result.push({key: g.key, kind: 'group', group: g, anchor: coincide ? self : pos, coincide: coincide});
        });
        result.k = k;
        return result;
    }

    function labelText(m) {
        if (m.kind === 'self') {
            return data.self.hostname || t.thisFirewall;
        }
        const g = m.group;
        return g.peers.length === 1 ? g.peers[0].name : OSP.fmt(t.tunnelCount, g.peers.length);
    }

    function overlaps(a, list) {
        return list.some((b) => a.x1 < b.x2 && a.x2 > b.x1 && a.y1 < b.y2 && a.y2 > b.y1);
    }

    /* icon offset of a group drawn beside this firewall (screen pixels, scaled) */
    const BESIDE = [38, -34];

    /** place the marks on their positions, decide the label chips (screen collision test), draw */
    function layout() {
        if (!data || !lmap) {
            return;
        }
        const list = anchors();
        const k = list.k;
        nodes.canvas.style.setProperty('--vpnmap-k', k.toFixed(3));
        const selfEntry = list.find((m) => m.kind === 'self');
        const selfPt = selfEntry ? lmap.latLngToLayerPoint(selfEntry.anchor) : null;
        list.forEach((m) => {
            m.latlng = m.anchor;
            m.k = k;
            /* screen point of the pin (for the label test only) */
            m.pt = lmap.latLngToLayerPoint(m.anchor).add(m.coincide ? [BESIDE[0] * k, BESIDE[1] * k] : [0, 0]);
        });
        /*
         * label chips: this firewall always (below), groups from country zoom on (or selected), beside their pin
         * away from the firewall; a chip that would cover another chip or pin is left out (names: hover, side list)
         */
        const zoom = lmap.getZoom();
        const fontPx = 10 + 3 * k;
        const taken = list.map((m) => m.kind === 'self'
            ? {x1: m.pt.x - 18 * k, x2: m.pt.x + 18 * k, y1: m.pt.y - 12 * k, y2: m.pt.y + 12 * k}
            : {x1: m.pt.x - 11 * k, x2: m.pt.x + 11 * k, y1: m.pt.y - 30 * k, y2: m.pt.y});
        const order = list.slice().sort((a, b) => (b.kind === 'self') - (a.kind === 'self') ||
            ((b.key === selected) - (a.key === selected)));
        order.forEach((m) => {
            m.side = null;
            if (m.kind === 'group' && zoom < 4 && m.key !== selected) {
                return;
            }
            const text = labelText(m);
            const w = text.length * fontPx * 0.58 + 14;
            const h = fontPx + 8;
            const p = m.pt;
            const cy = m.kind === 'self' ? p.y : p.y - 16 * k;
            const gap = (m.kind === 'self' ? 18 : 13) * k;
            const boxes2 = {
                below: {x1: p.x - w / 2, x2: p.x + w / 2, y1: p.y + gap, y2: p.y + gap + h},
                right: {x1: p.x + gap, x2: p.x + gap + w, y1: cy - h / 2, y2: cy + h / 2},
                left: {x1: p.x - gap - w, x2: p.x - gap, y1: cy - h / 2, y2: cy + h / 2},
                above: {x1: p.x - w / 2, x2: p.x + w / 2, y1: p.y - 32 * k - h, y2: p.y - 32 * k}
            };
            let sides;
            if (m.kind === 'self') {
                sides = ['below', 'above', 'right', 'left'];
            } else {
                const away = selfPt && p.x < selfPt.x - 1 ? 'left' : 'right';
                sides = [away, away === 'left' ? 'right' : 'left', 'above'];
            }
            m.side = sides.find((sd) => !overlaps(boxes2[sd], taken)) || (m.kind === 'self' || m.key === selected ? sides[0] : null);
            if (m.side) {
                taken.push(boxes2[m.side]);
            }
        });
        draw(list, selfEntry);
    }

    function pinIcon(m) {
        const k = m.k;
        if (m.kind === 'self') {
            /* this firewall: a small appliance (rack unit) like the reference's device icon */
            const node = el('span', {class: ['vpnmap-pin', 'vpnmap-pin--self', m.key === selected ? 'is-selected' : '',
                OSP.isReadOnly() ? '' : 'is-draggable'], 'data-key': m.key}, [
                el('span', {class: 'vpnmap-device'}, [el('span', {class: 'vpnmap-device-led'}), el('span', {class: 'vpnmap-device-led'}),
                    el('span', {class: 'vpnmap-device-led'}), el('span', {class: 'vpnmap-device-led'})]),
                m.side ? el('span', {class: 'vpnmap-chip vpnmap-chip--' + m.side, text: labelText(m)}) : null
            ]);
            const w = Math.round(48 * k);
            const h = Math.round(40 * k);
            return L.divIcon({className: 'vpnmap-icon', html: node, iconSize: [w, h], iconAnchor: [w / 2, h / 2]});
        }
        const g = m.group;
        /* teardrop: its tip (bottom centre of the icon, 4 px up) is the position */
        const w = Math.round(36 * k);
        const h = Math.round(44 * k);
        const tipY = h - Math.round(4 * k);
        let leader = null;
        let anchor = [w / 2, tipY];
        if (m.coincide) {
            const dx = BESIDE[0] * k;
            const dy = BESIDE[1] * k;
            anchor = [w / 2 - dx, tipY - dy];
            /* dashed leader from the pin's tip back to the shared position */
            leader = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
            leader.setAttribute('class', 'vpnmap-leader');
            leader.setAttribute('width', String(Math.ceil(dx + 4)));
            leader.setAttribute('height', String(Math.ceil(-dy + 4)));
            leader.style.left = (w / 2 - dx - 2) + 'px';
            leader.style.top = (tipY - 2) + 'px';
            const ln = document.createElementNS('http://www.w3.org/2000/svg', 'line');
            ln.setAttribute('x1', String(dx + 2));
            ln.setAttribute('y1', '2');
            ln.setAttribute('x2', '2');
            ln.setAttribute('y2', String(-dy + 2));
            leader.appendChild(ln);
        }
        const node = el('span', {class: ['vpnmap-pin', 'vpnmap-pin--' + g.state, 'vpnmap-pin--' + g.type, m.key === selected ? 'is-selected' : ''],
            'data-key': m.key}, [
            leader,
            el('span', {class: 'vpnmap-drop'}),
            g.peers.length > 1 ? el('span', {class: 'vpnmap-badge', text: String(g.peers.length)}) : null,
            m.side ? el('span', {class: 'vpnmap-chip vpnmap-chip--' + m.side, text: labelText(m)}) : null
        ]);
        return L.divIcon({className: 'vpnmap-icon', html: node, iconSize: [w, h], iconAnchor: anchor});
    }

    /**
     * arc between two positions as latitude / longitude points (a quadratic curve bowing towards the pole side),
     * so Leaflet reprojects it at every zoom
     */
    function curve(a, b) {
        const dLat = b.lat - a.lat;
        const dLng = b.lng - a.lng;
        const len = Math.hypot(dLat, dLng);
        let nLat = len ? dLng / len : 0;
        let nLng = len ? -dLat / len : 0;
        if (nLat < 0) {
            nLat = -nLat;
            nLng = -nLng;
        }
        const bend = len * 0.2;
        const c = L.latLng(Math.max(-84, Math.min(84, (a.lat + b.lat) / 2 + nLat * bend)), (a.lng + b.lng) / 2 + nLng * bend);
        const pts = [];
        for (let i = 0; i <= 40; i++) {
            const s2 = i / 40;
            pts.push(L.latLng(
                (1 - s2) * (1 - s2) * a.lat + 2 * (1 - s2) * s2 * c.lat + s2 * s2 * b.lat,
                (1 - s2) * (1 - s2) * a.lng + 2 * (1 - s2) * s2 * c.lng + s2 * s2 * b.lng));
        }
        return pts;
    }

    function draw(list, selfEntry) {
        const seen = {};
        list.forEach((m) => {
            seen[m.key] = true;
            let mk = marks[m.key];
            const sig = [m.kind === 'self' ? 'self' : m.group.state + m.group.type, m.group ? m.group.peers.length : 0, m.side,
                m.key === selected ? 1 : 0, labelText(m), m.k, m.coincide ? 1 : 0].join('|');
            if (!mk) {
                mk = marks[m.key] = {key: m.key};
                mk.marker = L.marker(m.latlng, {icon: pinIcon(m), keyboard: true, riseOnHover: true,
                    title: m.kind === 'self' ? t.thisFirewall : labelText(m),
                    draggable: m.kind === 'self' && !OSP.isReadOnly(), zIndexOffset: m.kind === 'self' ? 1000 : 0});
                mk.marker.on('mouseover', () => showCard(m.key, false));
                mk.marker.on('mouseout', () => hideCard());
                mk.marker.on('click', (e) => {
                    L.DomEvent.stopPropagation(e);
                    select(selected === m.key ? null : m.key);
                });
                if (m.kind === 'self') {
                    bindDrag(mk.marker);
                }
                mk.marker.addTo(lmap);
                mk.sig = sig;
            } else if (!(m.kind === 'self' && dragging)) {
                if (!mk.marker.getLatLng().equals(m.latlng)) {
                    mk.marker.setLatLng(m.latlng);
                }
                if (mk.sig !== sig) {
                    mk.marker.setIcon(pinIcon(m));
                    mk.sig = sig;
                }
            }
            mk.kind = m.kind;
            mk.group = m.group || null;
            if (m.kind === 'group' && selfEntry && !m.coincide) {
                const from = selfEntry.latlng || selfEntry.anchor;
                const lineKey = [from.lat, from.lng, m.latlng.lat, m.latlng.lng].join(',');
                const cls = 'vpnmap-line vpnmap-line--' + m.group.state + (m.key === selected ? ' is-selected' : '');
                const color = TYPES[m.group.type] ? TYPES[m.group.type].color : TYPES.ipsec.color;
                if (!mk.line) {
                    mk.line = L.polyline(curve(from, m.latlng), {className: cls, interactive: false, weight: 3, color: color,
                        smoothFactor: 0, noClip: true}).addTo(lmap);
                } else {
                    if (mk.lineKey !== lineKey) {
                        mk.line.setLatLngs(curve(from, m.latlng));
                    }
                    mk.line.setStyle({color: color});
                    if (mk.line.getElement()) {
                        mk.line.getElement().setAttribute('class', cls);
                    }
                }
                mk.lineKey = lineKey;
            } else if (mk.line) {
                lmap.removeLayer(mk.line);
                mk.line = null;
                mk.lineKey = null;
            }
        });
        Object.keys(marks).forEach((key) => {
            if (!seen[key] && !(key === '@self' && dragging)) {
                lmap.removeLayer(marks[key].marker);
                if (marks[key].line) {
                    lmap.removeLayer(marks[key].line);
                }
                delete marks[key];
            }
        });
        positionCard();
    }

    function flash(peerKey) {
        const groupKey = groupOfPeer(peerKey);
        const mk = groupKey && marks[groupKey];
        const node = mk && mk.marker.getElement();
        const item = nodes.aside.querySelector('.vpnmap-item[data-key="' + CSS.escape(peerKey) + '"]');
        [node && node.querySelector('.vpnmap-pin'), item].forEach((n) => {
            if (n) {
                n.classList.remove('is-changed');
                void n.offsetWidth;
                n.classList.add('is-changed');
                setTimeout(() => n.classList.remove('is-changed'), 2600);
            }
        });
    }

    /* ---------------------------------------------------------------------------------- type filter chips, legend */

    function renderChips() {
        clear(nodes.chips);
        const types = data.types || ['ipsec'];
        types.forEach((type) => {
            const peers = data.peers.filter((p) => p.type === type);
            if (type !== 'ipsec' && !peers.length) {
                return;
            }
            [['up', 'fa-arrow-circle-up'], ['down', 'fa-arrow-circle-down']].forEach(([dir, iconCls]) => {
                const count = peers.filter((p) => (dir === 'up') === isUp(p)).length;
                const key = type + '-' + dir;
                const on = filters[key] !== false;
                nodes.chips.appendChild(el('button', {type: 'button', 'data-osp-read': '1',
                    class: ['vpnmap-filter', 'vpnmap-filter--' + dir, on ? 'is-on' : ''], 'aria-pressed': on ? 'true' : 'false',
                    title: OSP.fmt(on ? t.filterHide : t.filterShow, typeLabel(type) + ' ' + (dir === 'up' ? t.up : t.down)),
                    on: {click: () => {
                        filters[key] = !on;
                        try {
                            sessionStorage.setItem('ospVpnMapFilters', JSON.stringify(filters));
                        } catch (e) {
                            /* private mode: not kept */
                        }
                        render([]);
                    }}}, [icon(iconCls), el('span', {text: typeLabel(type)}), el('span', {class: 'vpnmap-filter-count', text: String(count)})]));
            });
        });
        nodes.chips.appendChild(el('button', {type: 'button', 'data-osp-read': '1',
            class: ['vpnmap-filter', 'vpnmap-filter--legend', nodes.legend.hidden ? '' : 'is-on'],
            on: {click: () => {
                nodes.legend.hidden = !nodes.legend.hidden;
                renderChips();
            }}}, el('span', {text: t.legend})));
    }

    function renderLegend() {
        clear(nodes.legend);
        const line = (color, dash, text) => el('div', {class: 'vpnmap-legend-row'}, [
            el('span', {class: 'vpnmap-legend-line', style: {borderTopColor: color, borderTopStyle: dash ? 'dashed' : 'solid'}}),
            el('span', {text: text})]);
        (data.types || ['ipsec']).forEach((type) => nodes.legend.appendChild(line(TYPES[type].color, false, typeLabel(type))));
        nodes.legend.appendChild(line(TYPES.ipsec.color, true, t.legendPartial));
        nodes.legend.appendChild(line('#a0a0a0', true, t.legendDown));
        [['up', t.up], ['partial', t.partial], ['down', t.down], ['disabled', t.disabled]].forEach(([s, text]) => {
            nodes.legend.appendChild(el('div', {class: 'vpnmap-legend-row'}, [
                el('span', {class: 'vpnmap-legend-pin vpnmap-pin--' + s}, el('span', {class: 'vpnmap-drop'})), el('span', {text: text})]));
        });
        nodes.legend.appendChild(el('div', {class: 'vpnmap-legend-row'}, [
            el('span', {class: 'vpnmap-legend-device'}, el('span', {class: 'vpnmap-device'})), el('span', {text: t.thisFirewall})]));
        nodes.legend.appendChild(el('div', {class: 'vpnmap-legend-row'}, [
            el('span', {class: 'vpnmap-legend-pin'}, el('span', {class: 'vpnmap-badge', text: '2'})), el('span', {text: t.legendCount})]));
    }

    /* ---------------------------------------------------------------------------------- zoom to tunnels */

    /**
     * zoom to the markers: the geographic positions of this firewall and the peer pins fill the map, padded by the
     * marker sizes (pins beside the firewall, label chips: screen pixels). With a single position (only this
     * firewall, or every peer beside it) the country outline of the firewall (automatic location) is the frame,
     * else a regional zoom around the manual position.
     */
    function fit() {
        fitted = true;
        /* the container may have changed size since the map was created (narrow layout) */
        lmap.invalidateSize({pan: false});
        const points = [];
        anchors(6).forEach((m) => {
            if (m.anchor && !points.some((p) => p.equals(m.anchor, 1e-6))) {
                points.push(m.anchor);
            }
        });
        if (!points.length) {
            lmap.setView([30, 10], 2);
            return;
        }
        /* pins, the pin beside the firewall and label chips (sizes around the zoom the fit ends at) */
        const k = 1.6;
        const padX = 60 * k + 90;
        const padY = 50 * k + 10;
        if (points.length === 1) {
            const own = data.self.source === 'geoip' && !dragPoint && !(data.self.geo && data.self.geo.kind === 'city')
                ? countryBounds(data.self.country_code) : null;
            if (own) {
                lmap.fitBounds(own, {paddingTopLeft: [padX, padY], paddingBottomRight: [padX, padY], maxZoom: 7, animate: false});
            } else {
                lmap.setView(points[0], 7, {animate: false});
            }
        } else {
            lmap.fitBounds(L.latLngBounds(points), {paddingTopLeft: [padX, padY + 10], paddingBottomRight: [padX, padY],
                maxZoom: 10, animate: false});
        }
        layout();
    }

    /* ---------------------------------------------------------------------------------- drag this firewall */

    function bindDrag(marker) {
        marker.on('dragstart', () => {
            dragging = true;
            hovered = null;
            nodes.card.hidden = true;
        });
        marker.on('drag', () => {
            dragPoint = marker.getLatLng();
            layout();
        });
        marker.on('dragend', () => {
            dragging = false;
            const p = marker.getLatLng().wrap();
            dragPoint = p;
            const before = Object.assign({}, data.location);
            saveLocation({mode: 'manual', latitude: p.lat.toFixed(5), longitude: p.lng.toFixed(5)}).then((ok) => {
                undoLocation = ok ? before : null;
                return loadFull();
            }).then(() => {
                dragPoint = null;
                layout();
                select('@self');
            });
        });
    }

    /** POST the Device Location, true when saved (failures are shown in the notice) */
    function saveLocation(location) {
        return List.api.post(API + 'set_location', {location: location}).then((res) => {
            if (res.ok && res.data && res.data.result === 'saved') {
                return true;
            }
            const v = res.data && res.data.validations ? Object.values(res.data.validations).join(' ') : '';
            nodes.notice.textContent = OSP.deniedMessage(res.data) || (res.data && res.data.errorMessage) || v || t.saveFailed;
            nodes.notice.hidden = false;
            return false;
        });
    }

    function undoMove() {
        const previous = undoLocation;
        undoLocation = null;
        if (previous) {
            saveLocation({mode: previous.mode, latitude: previous.latitude, longitude: previous.longitude})
                .then(() => loadFull()).then(() => select('@self'));
        }
    }

    /* ---------------------------------------------------------------------------------- cards */

    let focusPeer = null;     // peer key shown in full inside a group card

    function row(label, value) {
        return value === null || value === undefined || value === '' ? null : el('div', {class: 'vpnmap-card-row'}, [
            el('span', {class: 'vpnmap-card-label', text: label}),
            el('span', {class: 'vpnmap-card-value'}, value instanceof Node ? value : String(value))
        ]);
    }

    function locationNode(peer) {
        const where = placement(peer);
        if (where === 'country') {
            return el('span', {class: 'vpnmap-country'}, [flag(peer.country_code),
                el('span', {text: geoText(peer.geo, peer.country_code, peer.country)})]);
        }
        if (where === 'local') {
            return el('span', {text: t.localNetwork + ' (' + (t['scope_' + peer.scope] || peer.scope) + ')'});
        }
        return el('span', {class: 'vpnmap-muted', text: peer.address ? t.unknownLocation : t.unresolved});
    }

    function peerLink(peer) {
        const url = peer.type === 'ipsec' ? '/ui/policy_vpn#edit=' + encodeURIComponent(peer.uuid)
            : (peer.type === 'wireguard' ? '/ui/policy_wireguard/monitor' : '/ui/policy_ovpn/monitor');
        return el('a', {href: url, class: 'vpnmap-card-title', text: peer.name});
    }

    function peerRows(peer) {
        const gateway = (peer.remote_gateway || '') + (peer.address && peer.address !== peer.remote_gateway ? ' (' + peer.address + ')' : '');
        const up = isUp(peer);
        return [
            row(t.type, typeLabel(peer.type)),
            row(peer.type === 'ipsec' ? t.remoteGateway : t.endpoint, gateway || '-'),
            row(t.location, locationNode(peer)),
            row(t.as, peer.asn ? peer.asn + (peer.as_name ? ' ' + peer.as_name : '') : ''),
            row(peer.type === 'ipsec' ? t.interface : t.instance, peer.interface_descr),
            row(t.selectors, peer.selectors ? OSP.fmt(OSP.fmt(t.selectorsUp, peer.selectors_up), peer.selectors) : ''),
            row(t.incoming, up || peer.bytes_in ? List.fmtBytes(peer.bytes_in) : ''),
            row(t.outgoing, up || peer.bytes_out ? List.fmtBytes(peer.bytes_out) : ''),
            row(t.uptime, up && peer.established !== null && peer.established !== undefined ? fmtDuration(peer.established) : ''),
            row(t.handshake, peer.handshake_age !== null && peer.handshake_age !== undefined ? OSP.fmt(t.ago, fmtDuration(peer.handshake_age)) : ''),
            peer.comments ? el('div', {class: 'vpnmap-card-comment', text: peer.comments}) : null
        ];
    }

    function groupCard(g) {
        if (g.peers.length === 1 || (focusPeer && g.peers.some((p) => p.key === focusPeer))) {
            const peer = g.peers.length === 1 ? g.peers[0] : g.peers.find((p) => p.key === focusPeer);
            return [
                el('div', {class: 'vpnmap-card-head'}, [peerLink(peer), statusNode(peer.status)]),
                g.peers.length > 1 ? el('button', {type: 'button', class: 'btn btn-link btn-xs vpnmap-card-back', 'data-osp-read': '1',
                    on: {click: (e) => {
                        e.stopPropagation();
                        focusPeer = null;
                        showCard(g.key, true);
                    }}}, [icon('fa-angle-left'), el('span', {text: OSP.fmt(t.tunnelCount, g.peers.length)})]) : null
            ].concat(peerRows(peer));
        }
        const where = g.city ? [g.city.city, g.city.country_code].filter(Boolean).join(', ')
            : (world.countries[g.code] ? world.countries[g.code].n : g.code);
        return [
            el('div', {class: 'vpnmap-card-head'}, [
                el('span', {class: 'vpnmap-country vpnmap-card-title'}, [g.where === 'local' ? null : flag(g.code), el('span', {text: where})]),
                el('span', {class: 'vpnmap-muted', text: OSP.fmt(t.tunnelCount, g.peers.length)})
            ]),
            el('div', {class: 'vpnmap-card-list'}, g.peers.map((peer) => el('button', {type: 'button', class: 'vpnmap-card-member',
                'data-osp-read': '1', on: {click: (e) => {
                    e.stopPropagation();
                    focusPeer = peer.key;
                    showCard(g.key, true);
                }}}, [
                el('span', {class: 'vpnmap-dot vpnmap-dot--' + peer.status, title: statusLabel(peer.status)}),
                el('span', {class: 'vpnmap-card-member-name', text: peer.name}),
                el('span', {class: 'vpnmap-muted', text: typeLabel(peer.type)}),
                el('span', {class: 'vpnmap-card-member-traffic', text: peer.bytes_in || peer.bytes_out
                    ? List.fmtBytes(peer.bytes_in) + ' / ' + List.fmtBytes(peer.bytes_out) : ''})
            ])))
        ];
    }

    function selfCard() {
        const s = data.self;
        let where;
        if (s.source === 'manual') {
            where = OSP.fmt(OSP.fmt(t.setManually, Number(s.latitude).toFixed(5)), Number(s.longitude).toFixed(5));
        } else if (s.source === 'geoip') {
            where = el('span', {class: 'vpnmap-country'}, [flag(s.country_code), el('span', {text: geoText(s.geo, s.country_code, s.country)})]);
        } else {
            where = t.locationUnknown;
        }
        const counts = {};
        data.peers.forEach((p) => {
            counts[p.type] = (counts[p.type] || 0) + 1;
        });
        return [
            el('div', {class: 'vpnmap-card-head'}, [el('span', {class: 'vpnmap-card-title', text: s.hostname || t.thisFirewall}),
                el('span', {class: 'vpnmap-muted', text: t.thisFirewall})]),
            row(t.location, where),
            row(t.locatedBy, s.source === 'geoip' ? OSP.fmt(t.locatedByIp, s.address) : ''),
            row(t.tunnels, Object.keys(counts).map((type) => typeLabel(type) + ' ' + counts[type]).join(', ') || '0'),
            undoLocation && s.source === 'manual' ? el('div', {class: 'vpnmap-card-actions'}, [
                el('span', {text: OSP.fmt(t.locationSaved, Number(s.latitude).toFixed(5) + ', ' + Number(s.longitude).toFixed(5))}),
                el('button', {type: 'button', class: 'btn btn-default btn-xs', 'data-osp-read': '1',
                    on: {click: (e) => {
                        e.stopPropagation();
                        undoMove();
                    }}}, [icon('fa-undo'), el('span', {text: t.undo})])
            ]) : null,
            OSP.isReadOnly() ? null : el('div', {class: 'vpnmap-card-comment', text: t.dragHint})
        ];
    }

    function cardContent(key) {
        if (key === '@self') {
            return data.self ? selfCard() : null;
        }
        const mk = marks[key];
        return mk && mk.group ? groupCard(mk.group) : null;
    }

    function showCard(key, pinned) {
        if ((selected !== null && !pinned) || dragging || !marks[key]) {
            return;
        }
        const content = cardContent(key);
        if (!content) {
            return;
        }
        hovered = key;
        clear(nodes.card);
        OSP.util.append(nodes.card, content);
        nodes.card.classList.toggle('is-pinned', !!pinned);
        nodes.card.hidden = false;
        positionCard();
    }

    function hideCard() {
        if (selected === null) {
            hovered = null;
            nodes.card.hidden = true;
        }
    }

    function positionCard() {
        if (!hovered || nodes.card.hidden || !marks[hovered]) {
            return;
        }
        const p = lmap.latLngToContainerPoint(marks[hovered].marker.getLatLng());
        const box = nodes.canvas.getBoundingClientRect();
        const cw = nodes.card.offsetWidth;
        const ch = nodes.card.offsetHeight;
        let left = p.x + 26;
        if (left + cw > box.width - 8) {
            left = p.x - cw - 26;
        }
        left = Math.max(8, left);
        const top = Math.min(Math.max(8, p.y - 30), Math.max(8, box.height - ch - 8));
        nodes.card.style.left = left + 'px';
        nodes.card.style.top = top + 'px';
    }

    /**
     * pin the card of a mark ('@self', a group key) or of a peer ("<type>:<id>": its group, the peer in full);
     * null closes it
     */
    function select(key) {
        if (key && key.indexOf(':') > 0 && key.indexOf('g:') !== 0) {
            focusPeer = key;
            key = groupOfPeer(key);
        } else if (key !== selected) {
            focusPeer = null;
        }
        selected = key && marks[key] ? key : null;
        const peer = focusPeer && data.peers.find((p) => p.key === focusPeer);
        const hash = peer && peer.type === 'ipsec' ? '#tunnel=' + encodeURIComponent(peer.tunnel || peer.name) : '';
        if (window.location.hash !== hash) {
            history.replaceState(null, '', window.location.pathname + window.location.search + hash);
        }
        nodes.aside.querySelectorAll('.vpnmap-item').forEach((item) => item.classList.toggle('is-selected',
            item.dataset.key === (focusPeer && selected ? focusPeer : selected)));
        layout();
        if (selected) {
            const ll = marks[selected].marker.getLatLng();
            if (!lmap.getBounds().pad(-0.05).contains(ll)) {
                lmap.panTo(ll);
            }
            showCard(selected, true);
        } else {
            hovered = null;
            focusPeer = null;
            nodes.card.hidden = true;
        }
    }

    /* ---------------------------------------------------------------------------------- side list */

    function itemFor(peer) {
        const where = placement(peer);
        const where2 = (peer.address || peer.remote_gateway || '-') + (where === 'country' ? ' · ' +
            (peer.geo && peer.geo.kind === 'city' ? peer.geo.city + ', ' + peer.geo.country_code : (peer.country || peer.country_code)) : '');
        const item = el('button', {type: 'button', class: 'vpnmap-item', 'data-osp-read': '1',
            on: {click: () => select(selected && focusPeer === peer.key ? null : peer.key)}}, [
            el('span', {class: 'vpnmap-item-icon'}, el('span', {class: 'vpnmap-dot vpnmap-dot--' + peer.status})),
            el('span', {class: 'vpnmap-item-main'}, [
                el('span', {class: 'vpnmap-item-name'}, [el('span', {text: peer.name}),
                    el('span', {class: 'vpnmap-item-type vpnmap-item-type--' + peer.type, text: typeLabel(peer.type)})]),
                el('span', {class: 'vpnmap-item-sub', title: where2}, [where === 'country' ? flag(peer.country_code) : null, el('span', {text: where2})])
            ]),
            el('span', {class: 'vpnmap-item-traffic', title: t.incoming + ' / ' + t.outgoing})
        ]);
        item.dataset.key = peer.key;
        updateItem(item, peer);
        return item;
    }

    function updateItem(item, peer) {
        const dot = item.querySelector('.vpnmap-dot');
        dot.className = 'vpnmap-dot vpnmap-dot--' + peer.status;
        dot.title = statusLabel(peer.status);
        item.querySelector('.vpnmap-item-traffic').textContent =
            peer.bytes_in || peer.bytes_out ? List.fmtBytes(peer.bytes_in) + ' / ' + List.fmtBytes(peer.bytes_out) : '';
    }

    let asideSig = '';
    function renderAside() {
        const shown = visiblePeers();
        const groups2 = {country: [], local: [], unknown: []};
        shown.forEach((peer) => groups2[placement(peer)].push(peer));
        const s = data.self;
        const sig = JSON.stringify([s.source, s.country_code, s.latitude, s.longitude, s.hostname,
            shown.map((p) => [p.key, p.name, placement(p), p.address, p.country_code])]);
        if (sig === asideSig) {
            /* same structure: states and counters in place */
            shown.forEach((peer) => {
                const item = nodes.aside.querySelector('.vpnmap-item[data-key="' + CSS.escape(peer.key) + '"]');
                if (item) {
                    updateItem(item, peer);
                }
            });
            return;
        }
        asideSig = sig;
        const scroll = nodes.aside.scrollTop;
        clear(nodes.aside);
        const selfItem = el('button', {type: 'button', class: 'vpnmap-item vpnmap-item--self', 'data-osp-read': '1',
            on: {click: () => select(selected === '@self' ? null : '@self')}}, [
            el('span', {class: 'vpnmap-item-icon'}, el('span', {class: 'vpnmap-device vpnmap-device--small'})),
            el('span', {class: 'vpnmap-item-main'}, [
                el('span', {class: 'vpnmap-item-name', text: s.hostname || t.thisFirewall}),
                el('span', {class: 'vpnmap-item-sub'}, s.source === 'geoip'
                    ? [flag(s.country_code), el('span', {text: OSP.fmt(t.countryAuto, s.geo && s.geo.kind === 'city'
                        ? s.geo.city + ', ' + s.geo.country_code : (s.country || s.country_code))})]
                    : el('span', {text: s.source === 'manual'
                        ? OSP.fmt(OSP.fmt(t.locationManual, Number(s.latitude).toFixed(4)), Number(s.longitude).toFixed(4))
                        : t.locationUnknown}))
            ])
        ]);
        selfItem.dataset.key = '@self';
        nodes.aside.appendChild(el('div', {class: 'vpnmap-group'}, [el('h4', {text: t.thisFirewall}), selfItem]));
        const section = (title, peers, hint) => {
            if (!peers.length) {
                return;
            }
            const list = el('div', {class: 'vpnmap-group'}, [el('h4', {text: title + ' (' + peers.length + ')'}),
                hint ? el('p', {class: 'vpnmap-hint', text: hint}) : null]);
            peers.slice().sort((a, b) => a.name.localeCompare(b.name)).forEach((peer) => list.appendChild(itemFor(peer)));
            nodes.aside.appendChild(list);
        };
        section(t.onMap, groups2.country);
        section(t.localNetwork, groups2.local, t.localHint);
        section(t.unknownLocation, groups2.unknown, t.unknownHint);
        if (!data.peers.length) {
            nodes.aside.appendChild(el('div', {class: 'vpnmap-group'}, [
                el('p', {class: 'vpnmap-hint', text: t.noTunnels}),
                el('a', {href: '/ui/policy_vpn', text: t.ipsecTunnels})
            ]));
        } else if (!shown.length) {
            nodes.aside.appendChild(el('p', {class: 'vpnmap-hint', text: t.allFiltered}));
        }
        nodes.aside.querySelectorAll('.vpnmap-item').forEach((item) => item.classList.toggle('is-selected',
            item.dataset.key === (focusPeer && selected ? focusPeer : selected)));
        nodes.aside.scrollTop = scroll;
    }

    function renderNotice() {
        const msgs = [];
        if (tileProblem) {
            msgs.push(t.tilesFailed);
        }
        if (!selfLatLng()) {
            msgs.push(t.selfUnknown);
        }
        if (!data.database) {
            msgs.push(t.noDatabase);
        } else if (data.database.rebuilding) {
            msgs.push(t.rebuilding);
        }
        if (!data.running && data.peers.some((p) => p.type === 'ipsec' && p.status !== 'disabled')) {
            msgs.push(t.notRunning);
        }
        nodes.notice.textContent = msgs.join(' ');
        nodes.notice.hidden = msgs.length === 0;
    }

    function renderNote() {
        const tiles = base && base.kind === 'tiles';
        const maxmind = data.peers.concat([data.self]).some((p) => p.geo && p.geo.source === 'maxmind');
        nodes.note.textContent = t.note + ' ' + (tiles ? t.noteTiles : t.noteOffline) +
            (data.database && data.database.attribution ? ' ' + OSP.fmt(t.ipData, data.database.attribution) : '') +
            (maxmind ? ' ' + t.maxmindCredit : '');
    }

    /* ---------------------------------------------------------------------------------- data */

    /** apply new data: everything in place, no refit after the first load */
    function render(changed) {
        setBase(data.map);
        highlightCountries();
        renderChips();
        renderLegend();
        renderAside();
        renderNotice();
        renderNote();
        if (!fitted) {
            fit();
        } else if (!dragging) {
            layout();
        }
        (changed || []).forEach(flash);
        if (selected !== null && !marks[selected]) {
            selected = null;
            focusPeer = null;
            nodes.card.hidden = true;
        }
        if (selected !== null) {
            showCard(selected, true);
        } else if (hovered !== null && !nodes.card.hidden) {
            showCard(hovered, false);
        }
    }

    function statusChanges(oldPeers, newPeers) {
        const before = {};
        (oldPeers || []).forEach((p) => {
            before[p.key] = p.status;
        });
        return newPeers.filter((p) => before[p.key] !== undefined && before[p.key] !== p.status).map((p) => p.key);
    }

    function loadFull() {
        return List.api.get(API + 'list', {}, true).then((res) => {
            if (!res.ok || !res.data || !Array.isArray(res.data.peers)) {
                nodes.notice.textContent = OSP.deniedMessage(res.data) || t.loadFailed;
                nodes.notice.hidden = false;
                return;
            }
            const changed = data ? statusChanges(data.peers, res.data.peers) : [];
            data = res.data;
            fullAt = Date.now();
            render(changed);
        });
    }

    function poll() {
        if (Date.now() - fullAt >= FULL_MS) {
            return loadFull();
        }
        return List.api.get(API + 'state', {}, true).then((res) => {
            if (!res.ok || !res.data || !Array.isArray(res.data.peers) || !data) {
                return null;
            }
            const now = res.data.peers;
            const byKey = {};
            data.peers.forEach((p) => {
                byKey[p.key] = p;
            });
            /* tunnels / peers added, removed or renamed, or a peer address changed: reload with the location lookups */
            const structural = now.length !== data.peers.length || now.some((p) => !byKey[p.key] ||
                byKey[p.key].name !== p.name || (p.address && p.address !== byKey[p.key].address));
            if (structural) {
                return loadFull();
            }
            const changed = statusChanges(data.peers, now);
            now.forEach((p) => Object.assign(byKey[p.key], p));
            data.running = res.data.running;
            render(changed);
            return null;
        });
    }

    function schedule() {
        clearTimeout(pollTimer);
        if (document.hidden) {
            return;
        }
        pollTimer = setTimeout(() => {
            Promise.resolve(document.hidden ? null : poll()).then(schedule, schedule);
        }, POLL_MS);
    }

    /* ---------------------------------------------------------------------------------- dialogs */

    function dialog(title, fields, record, url, key, extra, onSaved) {
        const ro = OSP.isReadOnly();
        const fs = new OSP.FieldSet(fields, {idPrefix: 'vpnmap_' + key});
        const rowsNode = el('div', {class: 'osp-rows osp-rows--compact'});
        const alertNode = el('div', {class: 'alert alert-danger osp-alert', role: 'alert', hidden: true});
        const save = () => {
            alertNode.hidden = true;
            const payload = {};
            payload[key] = {};
            fs.fields.forEach((f) => {
                payload[key][f.id] = fs.isVisible(f) ? String(fs.get(f.id) ?? '').trim().replace(/^(-?\d+),(\d+)$/, '$1.$2') : '';
            });
            List.api.post(url, payload).then((res) => {
                if (res.ok && res.data && res.data.result === 'saved') {
                    layer.close();
                    onSaved();
                    return;
                }
                if (res.data && res.data.validations) {
                    fs.showErrors(res.data.validations, key);
                }
                alertNode.textContent = OSP.deniedMessage(res.data) || (res.data && res.data.validations ? OSP.i18n.validationFailed : t.saveFailed);
                alertNode.hidden = false;
            });
        };
        const saveBtn = ro ? null : el('button', {type: 'button', class: 'btn btn-primary', on: {click: save}},
            el('span', {text: OSP.i18n.save || 'Save'}));
        const closeBtn = el('button', {type: 'button', class: 'btn btn-default', on: {click: () => layer.close()}},
            el('span', {text: ro ? (OSP.i18n.close || 'Close') : (OSP.i18n.cancel || 'Cancel')}));
        const form = el('form', {class: 'osp-form osp-form--compact', novalidate: true, on: {submit: (e) => {
            e.preventDefault();
            if (!ro) {
                save();
            }
        }}}, [alertNode, rowsNode, extra]);
        const layer = OSP.Slideout.open({
            title: title, subtitle: (data && data.self.hostname) || '', size: 'narrow',
            body: form, footer: [saveBtn, closeBtn].filter(Boolean)
        });
        fs.setRecord(record);
        fs.fields.forEach((f) => rowsNode.appendChild(fs.renderRow(f)));
        fs.updateVisibility();
        if (ro) {
            form.querySelectorAll('input, select, textarea, button').forEach((n) => { n.disabled = true; });
        }
    }

    function openLocation() {
        List.api.get(API + 'get_location', {}, true).then((res) => {
            const s = data ? data.self : null;
            const current = el('p', {class: 'vpnmap-hint'});
            if (s && s.source === 'geoip') {
                current.textContent = OSP.fmt(OSP.fmt(t.autoNow, s.country || s.country_code), s.address);
            } else if (s && s.source !== 'manual') {
                current.textContent = t.autoNone;
            }
            dialog(t.deviceLocation, [
                {id: 'mode', type: 'toggle', label: t.locationMode, default: 'auto',
                    options: [{value: 'auto', label: t.modeAuto}, {value: 'manual', label: t.modeManual}], hint: t.modeHint},
                {id: 'latitude', label: t.latitude, hint: t.latitudeHint, inputMode: 'decimal', required: true,
                    visibleWhen: {field: 'mode', is: 'manual'}},
                {id: 'longitude', label: t.longitude, hint: t.longitudeHint, inputMode: 'decimal', required: true,
                    visibleWhen: {field: 'mode', is: 'manual'}}
            ], res.ok && res.data && res.data.location ? res.data.location : {mode: 'auto'}, API + 'set_location', 'location',
            el('div', {}, [current, OSP.isReadOnly() ? null : el('p', {class: 'vpnmap-hint', text: t.dragHint})]), () => {
                undoLocation = null;
                fitted = false;
                loadFull();
            });
        });
    }

    function openSettings() {
        List.api.get(API + 'get_settings', {}, true).then((res) => {
            dialog(t.mapSettings, [
                {id: 'tiles', type: 'toggle', label: t.background, default: 'osm',
                    options: [{value: 'osm', label: t.tilesOsm}, {value: 'custom', label: t.tilesCustom}, {value: 'offline', label: t.tilesOffline}]},
                {id: 'tile_url', label: t.tileUrl, hint: t.tileUrlHint, required: true, visibleWhen: {field: 'tiles', is: 'custom'}},
                {id: 'tile_attribution', label: t.tileAttribution, hint: t.tileAttributionHint, required: true,
                    visibleWhen: {field: 'tiles', is: 'custom'}}
            ], res.ok && res.data && res.data.settings ? res.data.settings : {tiles: 'osm'}, API + 'set_settings', 'settings',
            el('div', {}, [el('p', {class: 'vpnmap-hint', text: t.tilesHint})]), () => {
                /* the tile host is part of this page's Content-Security-Policy: load the page again */
                window.location.reload();
            });
        });
    }

    /* ---------------------------------------------------------------------------------- init */

    OSP.VpnMap = {
        init: function (root, strings) {
            /* lang._() returns HTML escaped text, the strings are inserted as text */
            Object.keys(strings || {}).forEach((key) => {
                t[key] = OSP.util.decodeEntities(String(strings[key]));
            });
            world = window.OSPolicyWorldMap;
            if (!world || !root || !L) {
                return;
            }
            const m = /^#tunnel=(.+)$/.exec(window.location.hash);
            let wanted = null;
            if (m) {
                try {
                    wanted = decodeURIComponent(m[1]);
                } catch (e) {
                    wanted = null;
                }
            }
            try {
                filters = JSON.parse(sessionStorage.getItem('ospVpnMapFilters') || '{}') || {};
            } catch (e) {
                filters = {};
            }
            /* #tunnel=<IPsec tunnel name> */
            const locate = (name) => {
                /* dial-up tunnels: their first connected client (peer.tunnel) */
                const peer = data && data.peers.find((p) => p.type === 'ipsec' && (p.name === name || p.tunnel === name));
                if (peer) {
                    filters[filterKey(peer)] = true;
                    render([]);
                    select(peer.key);
                }
            };
            build(root);
            loadFull().then(() => {
                if (wanted) {
                    locate(wanted);
                }
                schedule();
            });
            window.addEventListener('hashchange', () => {
                const h = /^#tunnel=(.+)$/.exec(window.location.hash);
                if (h && data) {
                    try {
                        locate(decodeURIComponent(h[1]));
                    } catch (e) {
                        /* malformed hash */
                    }
                }
            });
            document.addEventListener('visibilitychange', () => {
                clearTimeout(pollTimer);
                if (!document.hidden && data) {
                    /* back on the tab: refresh at once, then every 5 s */
                    Promise.resolve(poll()).then(schedule, schedule);
                }
            });
        }
    };
})(window, jQuery);
