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
 #}

{{ partial('OPNsense/Policy/autoapply_assets') }}
<link rel="stylesheet" href="{{ cache_safe('/ui/css/ospolicy.css') }}">
<link rel="stylesheet" href="{{ cache_safe('/ui/css/ospolicy_list.css') }}">
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_list.js') }}"></script>

<script>
    $( document ).ready(function() {
        /* member states of the European Union */
        const euCountries = [
            'AT', 'BE', 'BG', 'HR', 'CY', 'CZ', 'DK', 'EE', 'FI', 'FR', 'DE', 'GR', 'HU', 'IE',
            'IT', 'LV', 'LT', 'LU', 'MT', 'NL', 'PL', 'PT', 'RO', 'SK', 'SI', 'ES', 'SE'
        ];


        /* "Ref." column: where used panel of the managed address object */
        $(document).on('click', 'button[data-refs-alias]', function (e) {
            e.preventDefault();
            e.stopPropagation();
            OSPolicy.Refs.open('address', this.dataset.refsAlias, this.dataset.refsTitle);
        });

        $("#{{ formGridGeo['table_id'] }}").UIBootgrid({
            search: '/api/policy_threat/geo/search_set',
            get: '/api/policy_threat/geo/get_set/',
            set: '/api/policy_threat/geo/set_set/',
            add: '/api/policy_threat/geo/add_set/',
            del: '/api/policy_threat/geo/del_set/',
            toggle: '/api/policy_threat/geo/toggle_set/',
            options: {
                formatters: {
                    refs: function (column, row) {
                        /* where used (shared index): click opens the panel of the referencing objects */
                        const n = parseInt(row.ref, 10) || 0;
                        return `<button type="button" class="ospl-ref ${n ? '' : 'ospl-ref--zero'}" data-refs-alias="${htmlSafe(row.alias)}" data-refs-title="${htmlSafe(row.name)}">${n}</button>`;
                    },
                    countries: function (column, row) {
                        let codes = row.countries ? row.countries.split(',') : [];
                        let text = codes.slice(0, 8).join(', ');
                        if (codes.length > 8) {
                            text += ' (+' + (codes.length - 8) + ')';
                        }
                        return `<span data-toggle="tooltip" title="${String(row['%countries'] ?? '').replace(/"/g, '&quot;')}">${text}</span>`;
                    },
                    entries: function (column, row) {
                        if (row.loaded === null) {
                            return row.enabled === '1' ? "{{ lang._('apply to load') }}" : '';
                        }
                        let text = row.loaded.toLocaleString();
                        if (row.limit > 0) {
                            text += ` <small class="text-muted">(${(row.loaded * 100 / row.limit).toFixed(1)}% {{ lang._('of limit') }})</small>`;
                        }
                        if (row.planned !== null && row.planned > row.loaded) {
                            let msg = "{{ lang._('Only %loaded of %planned entries are loaded, the table-entries limit may be reached.') }}"
                                .replace('%loaded', row.loaded).replace('%planned', row.planned);
                            text += ` <i class="fa fa-exclamation-circle fa-fw text-danger" data-toggle="tooltip" title="${htmlSafe(msg)}"></i>`;
                        }
                        return text;
                    },
                    updated: function (column, row) {
                        return row.updated ? htmlSafe(new Date(row.updated).toLocaleString()) : '';
                    }
                }
            }
        });

        /* preset: add the EU member states to the selection */
        $("#set\\.countries").closest('td').append(
            $('<button type="button" class="btn btn-default btn-xs" style="margin-top: 4px;"/>')
                .text("{{ lang._('Add EU member states') }}")
                .click(function () {
                    let current = $("#set\\.countries").val() || [];
                    $("#set\\.countries").val([...new Set(current.concat(euCountries))]).selectpicker('refresh');
                })
        );

        /* without a GeoIP database every geography object stays empty */
        ajaxGet('/api/policy_threat/geo/source', {}, function (data) {
            if (!data) {
                return;
            }
            if (!data.configured) {
                $("#geoip_missing").show();
            } else if (!data.address_count) {
                $("#geoip_empty").show();
            } else {
                $("#geoip_status").text(
                    "{{ lang._('GeoIP database loaded: %count networks, %updated.') }}"
                        .replace('%count', data.address_count.toLocaleString())
                        .replace('%updated', data.timestamp ? new Date(data.timestamp).toLocaleString() : '')
                ).parent().show();
            }
        });

        /* changes are applied on save (AutoApplyTrait): toast, or a banner with "Retry" when that failed */
        OSPolicy.AutoApply.attach('#{{ formGridGeo['table_id'] }}', {
            retryUrl: '/api/policy_threat/geo/apply',
            onApplied: () => $('#{{ formGridGeo['table_id'] }}').bootgrid('reload')
        }).watch(/\/api\/policy_threat\/geo\/(add|set|del|toggle)/i);
    });
</script>

<div id="geoip_missing" class="alert alert-warning" style="display: none;">
    <strong>{{ lang._('No GeoIP database configured.') }}</strong>
    {{ lang._('Geography objects stay empty until a GeoIP source is set under') }}
    <a href="/ui/policy_updates#settings-geoip">{{ lang._('System: Firmware & Updates: Update Settings') }}</a>.
    {{ lang._('Supported sources, both include IPv4 and IPv6 networks:') }}
    <ul>
        <li>
            {{ lang._('MaxMind GeoLite2 Country (CSV, zip): needs a free MaxMind account and licence key, GeoLite2 EULA with attribution.') }}
            <code>https://download.maxmind.com/app/geoip_download?edition_id=GeoLite2-Country-CSV&amp;license_key=KEY&amp;suffix=zip</code>
        </li>
        <li>
            {{ lang._('ipinfo Lite (CSV, gzip, columns network and country_code): needs a free ipinfo token, CC BY-SA 4.0 with attribution.') }}
            <code>https://ipinfo.io/data/ipinfo_lite.csv.gz?token=TOKEN</code>
        </li>
    </ul>
    {{ lang._('The database is refreshed at the interval set with the source.') }}
</div>
<div id="geoip_empty" class="alert alert-warning" style="display: none;">
    {{ lang._('A GeoIP database URL is configured but no networks are loaded yet. Changes are applied on save, check the system log if this persists.') }}
    <a href="/ui/policy_updates#settings-geoip">{{ lang._('GeoIP settings') }}</a>
</div>
<div class="alert alert-info" style="display: none;">
    <span id="geoip_status"></span>
</div>

<div class="content-box">
    {{ partial('layout_partials/base_bootgrid_table', formGridGeo + {'command_width': '125'}) }}
</div>

{{ partial('layout_partials/base_dialog', ['fields': formDialogGeo, 'id': formGridGeo['edit_dialog_id'], 'label': lang._('Edit geography object')]) }}
