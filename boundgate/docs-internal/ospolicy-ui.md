# os-policy object editor (full page form + "Select Entries" picker)

Reusable UI for create/edit pages of `ApiMutableModelControllerBase` items:

| File | Purpose |
|------|---------|
| `src/opnsense/www/js/ospolicy/ospolicy_form.js` | `OSPolicy.Form` (full page editor), `OSPolicy.FieldSet`, widgets, helpers |
| `src/opnsense/www/js/ospolicy/ospolicy_picker.js` | `OSPolicy.Slideout`, `OSPolicy.Picker` (sources, presets, creators), `picker` field type |
| `src/opnsense/www/css/ospolicy.css` | layout, toggles, chips, slide-outs; theme neutral |

Reference implementation: `views/OPNsense/Policy/policy_edit.volt` + `controllers/OPNsense/Policy/PolicyEditController.php`.

## What you get

- Labels left, controls right, titled sections, sticky Save / Cancel footer, "Show advanced options".
- Field types: `text`, `number`, `textarea`, `select`, `listbox`, `toggle` (enum buttons), `switch` (BooleanField),
  `picker` (chips + slide-out), `static`, `hidden`.
- `visibleWhen: {field, is | not | empty}` or `function(values)`; add `clearWhenHidden` to submit an empty value while hidden.
- `optional: true` renders a field only if the get response has it (`localFallback: true`: render it but never submit it).
- Validation messages of add/set (`{validations: {"policy.name": "..."}}`) appear under the field; unknown keys in the top alert.
- Dirty warning on Cancel / leaving the page; Enter saves, Ctrl/Cmd+Enter saves from a textarea, Esc cancels (or closes the top slide-out).
- All data enters the DOM as text nodes / attributes (`OSPolicy.util.el`), never as HTML strings.

## Minimal page

Controller (UI), e.g. `controllers/OPNsense/Policy/ServiceEditController.php`:

```php
class ServiceEditController extends \OPNsense\Base\IndexController
{
    public function indexAction($uuid = null)
    {
        $this->view->pick('OPNsense/Policy/service_edit');
        $this->view->uuid = preg_match('/^[0-9a-f-]{36}$/', (string)$uuid) ? $uuid : '';
        $this->view->formJson = json_encode($this->getForm('dialogService'), JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    }
}
```

Add `ui/policy/service_edit*` to the page's ACL (the `*` without slash also covers `?clone=`), and a hidden menu
item (`<ServiceEdit VisibleName="Edit" url="/ui/policy/service_edit*" visibility="hidden"/>`) for breadcrumbs.

View:

```html
<link rel="stylesheet" href="{{ cache_safe('/ui/css/ospolicy.css') }}">
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ cache_safe('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script>
$(function () {
    OSPolicy.setI18n({save: "{{ lang._('Save') }}", cancel: "{{ lang._('Cancel') }}"});
    const form = new OSPolicy.Form('#editor', {
        modelKey: 'service',
        getUrl: '/api/policy/service/get_service/',
        addUrl: '/api/policy/service/add_service',
        setUrl: '/api/policy/service/set_service/',
        uuid: '{{ uuid }}',
        formXml: {{ formJson }},          /* labels, help, types from the dialog XML */
        returnUrl: '/ui/policy/service',
        pendingKey: 'ospolicy.pending.service',
        title: (f) => f.isNew ? "{{ lang._('New Service') }}" : "{{ lang._('Edit Service') }}",
        sections: [{title: "{{ lang._('Service') }}", fields: [
            {id: 'name', required: true},
            {id: 'protocol', type: 'toggle'},
            {id: 'dst_ports', visibleWhen: {field: 'protocol', is: ['TCP', 'UDP', 'TCP/UDP']}, clearWhenHidden: true},
            {id: 'icmptype', visibleWhen: {field: 'protocol', is: ['ICMP', 'ICMPv6']}, clearWhenHidden: true},
            {id: 'description'}
        ]}]
    });
    form.load();
});
</script>
<div class="content-box"><div id="editor"></div></div>
```

Without `sections`, all fields of `formXml` are rendered in XML order (`header` fields start sections).

List page: navigate instead of opening the modal, and show "Apply" after a save:

```js
commands: {
    add:  {method: () => { location.href = '/ui/policy/service_edit'; }},
    edit: {method: (e, cell) => { location.href = '/ui/policy/service_edit/' + encodeURIComponent(cell.getData().uuid); }}
}
grid.bootgrid('getTable').on('rowDblClick', (e, row) => { location.href = '/ui/policy/service_edit/' + row.getData().uuid; });
if (sessionStorage.getItem('ospolicy.pending.service') === '1') {
    sessionStorage.removeItem('ospolicy.pending.service');
    $(document).trigger('settings-changed');   /* after SimpleActionButton() is set up */
}
```

## Pickers

```js
const P = OSPolicy.Picker.presets;
{id: 'source', type: 'picker', picker: {
    sources: [P.addresses(), P.networks({endpoint: '/api/policy/central_snat/list_network_select_options'}), P.countries()],
    exclusive: ['any'], emptyValue: ['any'], labels: {any: 'all'},
    filter: (row) => OSPolicy.util.familyCompatible(row.family, form.get('ipprotocol'))
}}
```

- A source is `{id, label, icon, url, method, data, transform(resp), rows, optional, hideWhenEmpty, freeEntry, create}`;
  an endpoint returning `{rows: [{value, label, type, description, family}]}` needs no `transform`.
  Failing endpoints (404, 403) hide their tab silently (`global: false`, no error dialog).
- Presets: `addresses` (aliases, + Create host/network alias, free IP/CIDR entry), `networks`, `devices` (host discovery),
  `hostnames` (free FQDN entry), `countries` (GeoIP aliases, + Create), `services` / `services({type: 'group'})`
  (`/api/policy/service/list_all`, + Create service), `endpoint({url})`, `modelOptions` (default: the field's options
  from the get response; `picker: {interfaces: true}` adds device / addresses / status).
- `filter(row, source, ctx)` returning false hides the row (count shown); selected entries that fail it get a warning chip.
  Call `form.fieldset.widgets[id].refresh()` when the filter input changes.
- Creators: `OSPolicy.Picker.creators.alias({types})`, `.geoip()`, `.service()`, or your own
  `{title, fields, submit(values) => Promise<{row} | {validations, prefix} | {error}>}`; the new row is selected.

## Adopting per page

- **Central SNAT** (`dialogCentralSnat.xml`, key `rule`): `srcintf` / `dstintf` pickers (`interfaces: true`), `ipprotocol` as
  real toggle, `source` / `destination` / `services` pickers as above, `mode` toggle with
  `target` (`visibleWhen mode in ip,pool`), `poolopts` (`mode = pool`), `static_port` (`mode != none`) - the rules
  `central_snat.volt` now applies in JS. `passthrough: ['sequence']`.
- **Local-In**: same as the policy page without `dstintf`; destination fixed to "This Firewall" (`(self)`) or a
  picker limited to `P.networks()` rows `(self)` / `<if>ip`.
- **Services**: example above; groups use `{id: 'members', type: 'picker', picker: {sources: [P.services()]}}`.
- **Interfaces** (assignments / VLAN etc. built on MVC models): plain `FieldSet` sections; use `toggle` for small
  enums and `visibleWhen` for type specific options (e.g. IPv4 config type static / dhcp).

## Keys and stacking

`OSPolicy.layers.stack` holds open slide-outs; the top one gets Esc / Tab (focus trap) in the capture phase, so
the page form never sees keys meant for a panel. Nested panels shift the one below aside by 56px.
