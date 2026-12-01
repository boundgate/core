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
<link rel="stylesheet" href="{{ cache_safe('/ui/css/ospolicy_form.css') }}">
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<link rel="stylesheet" href="{{ cache_safe('/ui/css/ospolicy_list.css') }}">
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_list.js') }}"></script>

<script>
    $( document ).ready(function() {
        const dialogId = "{{ formGridFeed['edit_dialog_id'] }}";
        const licenceLabels = {
            'yes': ['label-success', "{{ lang._('Commercial use allowed') }}"],
            'no': ['label-warning', "{{ lang._('Non-commercial only') }}"],
            'unknown': ['label-default', "{{ lang._('Terms unclear') }}"],
            '': ['label-info', "{{ lang._('Custom') }}"]
        };
        let catalog = {};

        /*
         * feed URLs one per row (shared multitext field) in place of the comma separated text input,
         * which stays in the form (hidden) and keeps the comma list the model stores
         */
        const urlInput = $("#feed\\.url");
        const urlList = OSPolicy.widgets.multitext({
            id: 'url', label: "{{ lang._('URL') }}", hint: 'https://', max: 8, addLabel: "{{ lang._('Add URL') }}",
            validateItem: (v) => (/^https?:\/\/[^\s,]+$/i.test(v) ? '' : "{{ lang._('Enter an http or https URL.') }}")
        }, {
            inputId: () => 'feed_url_rows',
            changed: () => urlInput.val(urlList.get().join(',')).trigger('change')
        });
        urlInput.hide().after(urlList.node);

        function formatDays(days) {
            days = parseFloat(days);
            if (isNaN(days)) {
                return '';
            } else if (days < 1) {
                return "{{ lang._('every %s hours') }}".replace('%s', Math.round(days * 24));
            }
            return "{{ lang._('every %s days') }}".replace('%s', days);
        }

        /* pf table-entries usage, shared by all tables */
        function updateUsage() {
            ajaxGet('/api/policy_threat/feeds/stats', {}, function (data) {
                if (!data || !data.limit) {
                    return;
                }
                let pct = Math.min(100, Math.round(data.used * 100 / data.limit));
                $("#table_usage_text").text(
                    "{{ lang._('%used of %limit table entries in use (%pct%)') }}"
                        .replace('%used', data.used.toLocaleString())
                        .replace('%limit', data.limit.toLocaleString())
                        .replace('%pct', pct)
                );
                $("#table_usage_bar").css('width', pct + '%')
                    .toggleClass('progress-bar-danger', pct >= 90)
                    .toggleClass('progress-bar-warning', pct >= 70 && pct < 90);
                $("#table_usage_warning").toggle(pct >= 70);
                $("#table_usage").show();
            });
        }


        /* "Ref." column: where used panel of the managed address object */
        $(document).on('click', 'button[data-refs-alias]', function (e) {
            e.preventDefault();
            e.stopPropagation();
            OSPolicy.Refs.open('address', this.dataset.refsAlias, this.dataset.refsTitle);
        });

        const grid = $("#{{ formGridFeed['table_id'] }}").UIBootgrid({
            search: '/api/policy_threat/feeds/search_feed',
            get: '/api/policy_threat/feeds/get_feed/',
            set: '/api/policy_threat/feeds/set_feed/',
            add: '/api/policy_threat/feeds/add_feed/',
            del: '/api/policy_threat/feeds/del_feed/',
            toggle: '/api/policy_threat/feeds/toggle_feed/',
            options: {
                formatters: {
                    refs: function (column, row) {
                        /* where used (shared index): click opens the panel of the referencing objects */
                        const n = parseInt(row.ref, 10) || 0;
                        return `<button type="button" class="ospl-ref ${n ? '' : 'ospl-ref--zero'}" data-refs-alias="${htmlSafe(row.alias)}" data-refs-title="${htmlSafe(row.name)}">${n}</button>`;
                    },
                    feed: function (column, row) {
                        let label = row.description || row.name; /* already escaped by the API */
                        if (row.warning) {
                            label += ` <i class="fa fa-exclamation-triangle fa-fw text-warning" data-toggle="tooltip" title="${String(row.warning).replace(/"/g, '&quot;')}"></i>`;
                        }
                        return label;
                    },
                    licence: function (column, row) {
                        let [style, text] = licenceLabels[row.commercial] ?? licenceLabels[''];
                        return `<span class="label ${style}">${text}</span>`;
                    },
                    interval: function (column, row) {
                        return formatDays(row.updatefreq);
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
                },
                onBeforeRenderDialog: function (payload) {
                    let feed = payload['frm_' + dialogId]?.feed ?? {};
                    let entry = catalog[feed.builtin] ?? null;
                    let info = $("#feed_catalog_info").empty().hide();
                    $("#feed\\.name, #feed\\.url, #feed\\.path_expression").prop('disabled', entry !== null);
                    urlList.setDisabled(entry !== null);
                    $("#feed\\.format").prop('disabled', entry !== null).selectpicker('refresh');
                    $("#row_feed\\.licence_ack").toggle(entry !== null && entry.commercial !== 'yes');
                    if (entry !== null) {
                        /* catalogue feeds always use the provider source, show it read only */
                        $("#feed\\.url").val(entry.urls.join(','));
                        $("#feed\\.format").val(entry.format).selectpicker('refresh');
                        $("#feed\\.path_expression").val(entry.path_expression);
                        let style = entry.commercial === 'yes' ? 'alert-info' : 'alert-warning';
                        info.removeClass('alert-info alert-warning').addClass(style).append(
                            $("<strong/>").text(entry.name),
                            $("<span/>").text(' (' + entry.families + ')'),
                            $("<p/>").text("{{ lang._('Licence') }}: " + entry.licence),
                            $("<a target='_blank' rel='noopener noreferrer'/>").attr('href', entry.licence_url).text(entry.licence_url)
                        );
                        if (entry.warning) {
                            info.append($("<p class='text-danger' style='margin-top: 8px;'/>").text(entry.warning));
                        }
                        info.show();
                    }
                    $("#feed\\.format").change();
                    urlList.set(String(urlInput.val() || '').split(',').map((u) => u.trim()).filter(Boolean));
                    return (new $.Deferred()).resolve();
                }
            }
        });

        /* licence and warnings of the catalogue feeds, shown in the dialog */
        $("#" + dialogId + " .modal-body").prepend('<div id="feed_catalog_info" class="alert" style="display: none;"></div>');
        ajaxGet('/api/policy_threat/feeds/catalog', {}, function (data) {
            catalog = data || {};
        });

        $("#feed\\.format").change(function () {
            $("#row_feed\\.path_expression").toggle($(this).val() === 'json');
        });

        grid.on('loaded.rs.jquery.bootgrid', updateUsage);
        /* changes are applied on save (AutoApplyTrait): toast, or a banner with "Retry" when that failed */
        OSPolicy.AutoApply.attach('#{{ formGridFeed['table_id'] }}', {
            retryUrl: '/api/policy_threat/feeds/apply',
            onApplied: () => $('#{{ formGridFeed['table_id'] }}').bootgrid('reload')
        }).watch(/\/api\/policy_threat\/feeds\/(add|set|del|toggle)/i);
    });
</script>

<div class="content-box" style="padding: 10px;">
    <p>
        {{ lang._('IP reputation feeds are downloaded on their update interval and published as address objects (pol_rep_ followed by the feed name) for the source or destination of firewall policies, e.g. a deny policy from a feed on WAN inbound traffic.') }}
        {{ lang._('Feeds which are not free for commercial use stay disabled until their licence is acknowledged.') }}
    </p>
    <div id="table_usage" style="display: none;">
        <div class="progress" style="margin-bottom: 4px;">
            <div id="table_usage_bar" class="progress-bar" role="progressbar" style="width: 0%;"></div>
        </div>
        <small id="table_usage_text"></small>
        <small id="table_usage_warning" class="text-warning" style="display: none;">
            &mdash; {{ lang._('Large feeds may not load when the limit is reached, raise "Firewall Maximum Table Entries" under Firewall: Settings: Advanced.') }}
        </small>
    </div>
</div>

<div class="content-box">
    {{ partial('layout_partials/base_bootgrid_table', formGridFeed + {'command_width': '125'}) }}
</div>

{{ partial('layout_partials/base_dialog', ['fields': formDialogFeed, 'id': formGridFeed['edit_dialog_id'], 'label': lang._('Edit threat feed')]) }}
