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

{# os-policy list component: assets and translated strings, include once per page #}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy.css') }}">
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_form.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_picker.js') }}"></script>
<script src="{{ asset.url('/ui/js/ospolicy/ospolicy_list.js') }}"></script>
<script>
    OSPolicy.setI18n({
        save: "{{ lang._('Save') }}",
        saving: "{{ lang._('Saving...') }}",
        cancel: "{{ lang._('Cancel') }}",
        close: "{{ lang._('Close') }}",
        loading: "{{ lang._('Loading...') }}",
        required: "{{ lang._('required') }}",
        validationFailed: "{{ lang._('Please correct the highlighted fields.') }}",
        saveFailed: "{{ lang._('The changes could not be saved.') }}",
        loadFailed: "{{ lang._('The item could not be loaded.') }}",
        createNew: "{{ lang._('Create New') }}",
        edit: "{{ lang._('Edit') }}",
        clone: "{{ lang._('Clone') }}",
        delete: "{{ lang._('Delete') }}",
        search: "{{ lang._('Search') }}",
        columns: "{{ lang._('Columns') }}",
        exportCsv: "{{ lang._('Export CSV') }}",
        insertAbove: "{{ lang._('Insert above') }}",
        insertBelow: "{{ lang._('Insert below') }}",
        enable: "{{ lang._('Enable') }}",
        disable: "{{ lang._('Disable') }}",
        moveTo: "{{ lang._('Move to...') }}",
        moveTitle: "{{ lang._('Move') }}",
        moveBefore: "{{ lang._('Before') }}",
        moveAfter: "{{ lang._('After') }}",
        moveTarget: "{{ lang._('Target') }}",
        moveSelected: "{{ lang._('%s selected') }}",
        move: "{{ lang._('Move') }}",
        filterBy: "{{ lang._('Filter by “%s”') }}",
        clearFilter: "{{ lang._('Clear filter') }}",
        showLogs: "{{ lang._('Show matching logs') }}",
        unapplied: "{{ lang._('Unapplied changes') }}",
        unappliedHelp: "{{ lang._('Saved changes are not active until they are applied.') }}",
        apply: "{{ lang._('Apply') }}",
        applying: "{{ lang._('Applying...') }}",
        applyFailed: "{{ lang._('Applying the changes failed.') }}",
        deleteTitle: "{{ lang._('Delete') }}",
        deleteMessage: "{{ lang._('Delete the following %s item(s)?') }}",
        disabledItem: "{{ lang._('Disabled') }}",
        noItems: "{{ lang._('Nothing here yet.') }}",
        noMatches: "{{ lang._('No matching entries.') }}",
        not: "{{ lang._('NOT') }}",
        all: "{{ lang._('all') }}",
        resetColumns: "{{ lang._('Reset columns') }}",
        fixedColumns: "{{ lang._('Fixed columns') }}",
        activeColumns: "{{ lang._('Active columns') }}",
        inactiveColumns: "{{ lang._('Inactive columns') }}",
        moveUp: "{{ lang._('Move up') }}",
        moveDown: "{{ lang._('Move down') }}",
        dragColumn: "{{ lang._('Drag to change the column order') }}",
        searchHint: "{{ lang._('Search all columns; column:value searches one column, e.g. profile:default') }}",
        dragToReorder: "{{ lang._('Drag to reorder') }}",
        ref: "{{ lang._('Ref.') }}",
        refsTitle: "{{ lang._('Where used') }}",
        refsUsage: "{{ lang._('Usage of %s') }}",
        refsNone: "{{ lang._('Not used by any other object.') }}",
        refsCount: "{{ lang._('Used by %s object(s), click for details') }}",
        refsHeading: "{{ lang._('References (%s)') }}",
        refsUnavailable: "{{ lang._('References could not be determined.') }}",
        refsInUse: "{{ lang._('Used by %s object(s), it can not be deleted. Click for details.') }}",
        refsInUseTitle: "{{ lang._('%s is in use') }}",
        refsInUseText: "{{ lang._('Remove these references first:') }}",
        refsType: "{{ lang._('Type') }}",
        refsName: "{{ lang._('Name') }}",
        refsField: "{{ lang._('Field') }}",
        refsDisabled: "{{ lang._('disabled') }}",
        refsStock: "{{ lang._('To Sort') }}",
        refsStockTitle: "{{ lang._('Legacy configuration, shown in the To Sort menu') }}",
        refsImplicit: "{{ lang._('implicit, does not block a delete') }}",
        refsSettings: "{{ lang._('Settings') }}"
    });
</script>
