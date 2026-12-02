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

{#
 # System > Configuration > Revisions: the saved configurations of this firewall. Logic in
 # js/policy_config/revisions.js (OSPolicy.ConfigRevisions).
 #}

{{ partial('OPNsense/Policy/list_assets') }}
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_form.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/ospolicy_list.css') }}">
<link rel="stylesheet" href="{{ asset.url('/ui/css/policy_config.css') }}">
<script src="{{ asset.url('/ui/js/policy_config/revisions.js') }}"></script>

<script>
    $(document).ready(function() {
        OSPolicy.setI18n({
            deleteMessage: "{{ lang._('Delete the following %s revision(s)?') }}",
            noItems: "{{ lang._('No revisions.') }}"
        });
        OSPolicy.ConfigRevisions.init({
            revision: "{{ lang._('Revision') }}",
            date: "{{ lang._('Date') }}",
            administrator: "{{ lang._('Administrator') }}",
            description: "{{ lang._('Description') }}",
            size: "{{ lang._('Size') }}",
            runningShort: "{{ lang._('Running') }}",
            runningHelp: "{{ lang._('The configuration this firewall runs now') }}",
            running: "{{ lang._('Running configuration') }}",
            revisionLabel: "{{ lang._('Revision #%s (%s)') }}",
            delete: "{{ lang._('Delete') }}",
            deleteHelp: "{{ lang._('Delete the selected revisions') }}",
            details: "{{ lang._('Details') }}",
            detailsHelp: "{{ lang._('Changes made by the selected revision') }}",
            diff: "{{ lang._('Diff') }}",
            diffHelp: "{{ lang._('Compare two selected revisions, or one with the running configuration') }}",
            diffTitle: "{{ lang._('Configuration differences') }}",
            revert: "{{ lang._('Revert') }}",
            revertHelp: "{{ lang._('Restore the selected revision') }}",
            download: "{{ lang._('Download') }}",
            downloadHelp: "{{ lang._('Download the selected revision') }}",
            identical: "{{ lang._('The two configurations are identical.') }}",
            changedLines: "{{ lang._('%s changed line(s)') }}",
            noPrevious: "{{ lang._('This is the oldest revision kept: there is no earlier revision to compare it with.') }}",
            selectOne: "{{ lang._('Select one revision.') }}",
            selectOneOrTwo: "{{ lang._('Select one revision (compared with the running configuration) or two revisions.') }}",
            alreadyRunning: "{{ lang._('This revision is the running configuration.') }}",
            revertConfirm: "{{ lang._('Replace the running configuration with %s?') }}",
            revertNote: "{{ lang._('The current configuration stays available as a revision.') }}",
            rebootNow: "{{ lang._('Reboot now to apply it to every service') }}",
            reverted: "{{ lang._('The revision was restored. Reboot the firewall to apply it to every service.') }}",
            revertedReboot: "{{ lang._('The revision was restored. The firewall is restarting; this page reloads when it is back (about a minute).') }}",
            settingsTitle: "{{ lang._('Revision settings') }}",
            keep: "{{ lang._('Revisions kept') }}",
            keepHelp: "{{ lang._('Number of earlier configurations kept on this firewall; the oldest are removed first.') }}",
            used: "{{ lang._('Disk space used') }}",
            noRevisions: "{{ lang._('No revisions.') }}",
            ok: "{{ lang._('OK') }}",
            cancel: "{{ lang._('Cancel') }}",
            close: "{{ lang._('Close') }}",
            loading: "{{ lang._('Loading...') }}",
            requestFailed: "{{ lang._('The request failed.') }}"
        });
    });
</script>

<div class="content-box ospl-page pcr-page" id="pcr_page">
    <div id="pcr_list"></div>
</div>
