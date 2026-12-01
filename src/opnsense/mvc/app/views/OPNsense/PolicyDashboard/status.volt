{#
 # Copyright (c) 2026 Boundgate contributors
 # All rights reserved.
 #
 # Redistribution and use in source and binary forms, with or without modification,
 # are permitted provided that the following conditions are met:
 #
 # 1. Redistributions of source code must retain the above copyright notice,
 #    this list of conditions and the following disclaimer.
 #
 # 2. Redistributions in binary form must reproduce the above copyright notice,
 #    this list of conditions and the following disclaimer in the documentation
 #    and/or other materials provided with the distribution.
 #
 # THIS SOFTWARE IS PROVIDED “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES,
 # INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
 # AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 # AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
 # OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 # SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 # INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 # CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 # ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 # POSSIBILITY OF SUCH DAMAGE.
 #
 # Dashboard > Status: the stock widget framework (opnsense_widgets.js, GridStack, per user layout) with our
 # repository (/api/policy_dashboard/dashboard: our default layout) and the os-policy widgets
 # (www/js/widgets/PolicyStatus*.js). The stock widgets stay available in "Add widget".
 #}

{{ partial('OPNsense/PolicyReport/hovercard') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_dashboard.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_rings.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_rings.js') }}"></script>

<div class="pd-toolbar" id="pd-toolbar">
    <button type="button" class="btn btn-default pd-add" id="pd-add">
        <i class="fa fa-plus fa-fw" aria-hidden="true"></i> {{ lang._('Add widget') }}
    </button>
    <div class="pd-controls" id="pd-controls"></div>
</div>
<div class="grid-stack pd-grid"></div>

<script>
$(function () {
    class PolicyDashboardRepository extends Widgets.BaseRepository {
        constructor() {
            super('/api/policy_dashboard/dashboard');
        }

        async load() {
            return this._normalize(await $.ajax(`${this.baseUrl}/get_dashboard`, {type: 'GET', dataType: 'json'}));
        }

        async loadDefaults() {
            return this._normalize(await $.ajax(`${this.baseUrl}/get_defaults`, {type: 'GET', dataType: 'json'}));
        }

        async save({options = {}, widgets = [], layouts = {}} = {}) {
            const response = await $.ajax(`${this.baseUrl}/save_widgets`, {
                type: 'POST',
                dataType: 'json',
                contentType: 'application/json; charset=utf-8',
                data: JSON.stringify({options, widgets, layouts})
            });
            if (response.result !== 'saved') {
                throw new Error('Failed to save dashboard');
            }
            return response;
        }

        async restoreDefaults() {
            const response = await $.ajax(`${this.baseUrl}/restore_defaults`, {type: 'POST', dataType: 'json'});
            if (response.result !== 'saved') {
                throw new Error('Failed to restore default dashboard');
            }
            return response;
        }

        _normalize(response) {
            const dashboard = response.dashboard ?? {};
            /* stock widgets named like one of ours (CPU, Memory, Disk, Interfaces, ...) are marked in "Add widget" */
            const ours = new Set((response.modules ?? []).filter(m => m.id.startsWith('pd')).map(m => m.translations?.title));
            const classic = "{{ lang._('%s (classic)') }}";
            return {
                modules: (response.modules ?? []).map(module => {
                    const title = module.translations?.title;
                    if (!module.id.startsWith('pd') && ours.has(title)) {
                        return {...module, translations: {...module.translations, title: classic.replace('%s', title)}};
                    }
                    return {...module};
                }),
                options: dashboard.options ?? {},
                widgets: (dashboard.widgets ?? []).map(widget => ({...widget, type: widget.type ?? widget.id})),
                layouts: dashboard.layouts ?? {}
            };
        }
    }

    /* chart defaults from the theme (as the stock page does), our widgets read their own tokens */
    const css = getComputedStyle(document.body);
    const chartFontColor = css.getPropertyValue('--chart-js-font-color').trim();
    if (chartFontColor) {
        Chart.defaults.color = chartFontColor;
    }
    Chart.defaults.font.family = css.fontFamily;

    /**
     * Row layout (reference style): the widgets flow in reading order (top to bottom, left to right as placed)
     * into rows of the grid's column count; every widget of a row gets the height of the tallest one, the last
     * widget of a row that is not full is widened to the row end. Rows line up and leave no holes on any column
     * count, also for stored layouts. The stock manager sizes every widget to its own content instead (staggered
     * tops, holes under short widgets); here every resize request of a widget re-runs this layout (debounced).
     * Heights follow the content, x / y / w are stored as laid out when the user saves.
     */
    class PolicyWidgetManager extends Widgets.WidgetManager {
        /* a widget added from "Add widget" starts 4 columns wide (the framework default is its minimum width) */
        addInstance(typeId, persistedConfig = {}, options = {}) {
            const w = Math.min(4, this.grid ? this.grid.getColumn() : 4);
            return super.addInstance(typeId, {w, ...persistedConfig}, options);
        }

        resizeInstance() {
            this.scheduleRows();
        }

        resizeAll() {
            this.scheduleRows();
        }

        scheduleRows() {
            clearTimeout(this.rowsTimer);
            this.rowsTimer = setTimeout(() => this.layoutRows(), 60);
        }

        layoutRows() {
            if (!this.grid || this.interacting) {
                return;
            }
            const columns = this.grid.getColumn();
            const margin = 2 * (parseInt(this.grid.getMargin(), 10) || 0);
            const items = this.grid.getGridItems().filter(el => el.gridstackNode)
                .sort((a, b) => (a.gridstackNode.y - b.gridstackNode.y) || (a.gridstackNode.x - b.gridstackNode.x));
            /* history charts make rows of their own on 6 and 12 columns: CPU | Memory | Sessions share one row
               (a third each), Bandwidth gets a full row; the charts of a row share it equally when one is removed */
            const CHART_ROWS = [['pdcpu', 'pdmemory', 'pdsessions'], ['pdbandwidth']];
            const CHARTS = CHART_ROWS.flat();
            const queue = items.map(el => {
                const panel = el.querySelector('.widget');
                const type = panel ? panel.getAttribute('data-widget-type') : '';
                const chart = CHARTS.includes(type);
                return {
                    el,
                    type,
                    chart,
                    w: chart ? columns : Math.max(1, Math.min(el.gridstackNode.w || 1, columns)),
                    h: Math.ceil((panel ? panel.offsetHeight : 40) + margin)
                };
            });
            const rows = [];
            let row = [];
            let used = 0;
            const closeRow = () => {
                rows.push({row, used});
                row = [];
                used = 0;
            };
            while (queue.length) {
                const cell = queue[0];
                if (cell.chart && columns >= 6) {
                    if (row.length) {
                        closeRow();
                    }
                    /* this chart and the other charts of its row, in their fixed order */
                    const group = CHART_ROWS.find(g => g.includes(cell.type));
                    const members = [];
                    for (const type of group) {
                        const j = queue.findIndex(c => c.type === type);
                        if (j >= 0) {
                            members.push(queue.splice(j, 1)[0]);
                        }
                    }
                    const each = Math.floor(columns / members.length);
                    members.forEach((m, i) => {
                        m.w = i === members.length - 1 ? columns - each * (members.length - 1) : each;
                        row.push(m);
                    });
                    used = columns;
                    closeRow();
                    continue;
                }
                if (row.length && used + cell.w > columns) {
                    closeRow();
                    continue;
                }
                queue.shift();
                row.push(cell);
                used += cell.w;
            }
            if (row.length) {
                closeRow();
            }
            const layout = [];
            let y = 0;
            for (const {row: cells, used: width} of rows) {
                /* a row that is not full: widen its last widget that is not a chart (chart rows are always full) */
                const wide = [...cells].reverse().find(c => !c.chart) || cells[cells.length - 1];
                wide.w += columns - width;
                const h = Math.max(...cells.map(c => c.h));
                let x = 0;
                for (const c of cells) {
                    layout.push({el: c.el, x, y, w: c.w, h});
                    x += c.w;
                }
                y += h;
            }
            /* GridStack may push a widget that is still in its old place while others move: apply the computed
               places again until they all hold (the order was taken once, before any move) */
            const differs = ({el, x, y, w, h}) => {
                const n = el.gridstackNode;
                return n && (n.x !== x || n.y !== y || n.w !== w || n.h !== h);
            };
            if (!layout.some(differs)) {
                return;
            }
            for (let attempt = 0; attempt < 4 && layout.some(differs); attempt++) {
                this.grid.batchUpdate();
                layout.forEach(({el, x, y, w, h}) => this.grid.update(el, {x, y, w, h}));
                this.grid.batchUpdate(false);
            }
        }

        async initialize() {
            await super.initialize();
            if (!this.grid) {
                return;
            }
            /* no re-layout while the user drags or resizes a widget */
            this.grid.on('dragstart resizestart', () => {
                this.interacting = true;
            });
            this.grid.on('dragstop resizestop', () => {
                this.interacting = false;
                this.scheduleRows();
            });
            new ResizeObserver(() => this.scheduleRows()).observe(this.grid.el);
            this.scheduleRows();
        }
    }

    const widgetManager = new PolicyWidgetManager(new PolicyDashboardRepository(), {
        float: false,
        /* grid width: 12 columns (reference layout) above 1150 px, 6 down to 620 px, then 1 (own: the slate theme keeps these) */
        columnOpts: {
            own: true,
            columnMax: 12,
            breakpoints: [{w: 9999, c: 12}, {w: 1150, c: 6}, {w: 620, c: 1}]
        },
        disableDrag: true,
        disableResize: true,
        columns: 12,
        margin: 5,
        alwaysShowResizeHandle: false,
        sizeToContent: false, /* PolicyWidgetManager.layoutRows() sizes the widgets */
        resizable: {handles: 'all'}
    }, {
        'save': "{{ lang._('Save') }}",
        'ok': "{{ lang._('OK') }}",
        'restore': "{{ lang._('Reset to default layout') }}",
        'restoreconfirm': "{{ lang._('Replace your widgets with the default layout? Save afterwards to keep it.') }}",
        'addwidget': "{{ lang._('Add widget') }}",
        'add': "{{ lang._('Add') }}",
        'cancel': "{{ lang._('Cancel') }}",
        'failed': "{{ lang._('Failed to load widget') }}",
        'options': "{{ lang._('Options') }}",
        'duplicate': "{{ lang._('Duplicate widget') }}",
        'edit': "{{ lang._('Edit dashboard (move, resize, remove widgets)') }}"
    }, {controls: '#pd-controls'});
    widgetManager.initialize();

    /* reference behaviour: "Add widget" is always there; it switches to edit mode and opens the picker */
    $('#pd-add').on('click', function () {
        if (!widgetManager.editMode) {
            widgetManager.setEditMode(true);
        }
        widgetManager._showAddDialog();
    });
});
</script>
