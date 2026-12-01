<?php

/*
 * Copyright (C) 2026 Boundgate contributors
 * Copyright (C) 2015-2023 Franco Fichtner <franco@opnsense.org>
 * Copyright (C) 2014 Deciso B.V.
 * Copyright (C) 2011 Scott Ullrich <sullrich@gmail.com>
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

require_once 'guiconfig.inc';

/*
 * Problem reporter: every report goes to the Boundgate issue tracker. The firewall sends nothing: the
 * report is collected and redacted here (scripts/policy_report/issue_report.py), shown for review and
 * editing, and the administrator's browser opens the prefilled issue form (or copies / downloads it).
 */

const REPORT_SCRIPT = '/usr/local/opnsense/scripts/policy_report/issue_report.py';
const ISSUE_FORM = 'https://github.com/boundgate/core/issues/new';
const ADVISORY_FORM = 'https://github.com/boundgate/core/security/advisories/new';
const URL_LIMIT = 6000;

function crash_report_files()
{
    $files = [];
    $php_errors = '/var/lib/php/tmp/PHP_errors.log';
    if (file_exists($php_errors) && !is_link($php_errors) && filesize($php_errors) > 0) {
        $files[] = $php_errors;
    }
    foreach (glob('/var/crash/*') ?: [] as $crash) {
        if (!in_array(basename($crash), ['minfree', 'bounds', 'minfree.gz', 'bounds.gz'], true)) {
            $files[] = $crash;
        }
    }
    return $files;
}

$mode = 'none';
$dismissed = false;

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['Submit'] ?? '') === 'no') {
    foreach (glob('/var/crash/*') ?: [] as $file) {
        @unlink($file);
    }
    @unlink('/var/lib/php/tmp/PHP_errors.log');
    $dismissed = true;
} elseif (isset($_GET['new']) || ($_POST['Submit'] ?? '') === 'new') {
    $mode = 'new';
} elseif (!empty(crash_report_files())) {
    $mode = 'crash';
}

$data = null;
if ($mode !== 'none') {
    $data = json_decode(
        $mode === 'new' ? shell_safe('%s --no-crash', [REPORT_SCRIPT]) : shell_safe('%s', [REPORT_SCRIPT]),
        true
    );
    if (!is_array($data)) {
        $data = ['report' => '', 'dmesg' => '', 'version' => '', 'title' => '', 'counts' => [], 'sources' => []];
    }
}

$product = product::getInstance();

include('head.inc');
?>
<body>
<?php include('fbegin.inc'); ?>
<style>
  .bg-report textarea { font-family: monospace; font-size: 12px; }
  .bg-report #bg-title, .bg-report #bg-text { width: 100%; max-width: none; }
  .bg-report details summary { display: list-item; cursor: pointer; }
  .bg-report .bg-actions .btn { margin: 0 6px 6px 0; }
  .bg-report details pre { max-height: 300px; overflow: auto; font-size: 12px; }
  .bg-report .bg-meta { color: #5C6770; }
</style>
<section class="page-content-main">
  <div class="container-fluid">
    <div class="row">
      <section class="col-xs-12">
        <div class="content-box bg-report" style="padding: 15px;">
<?php if ($mode === 'none'): ?>
          <p><strong><?= $dismissed ? gettext('The problem report was dismissed and its data deleted.') : gettext('No problems were detected.') ?></strong></p>
          <p><?= gettext('To report a problem you noticed, open a report: the system information is filled in for you.') ?></p>
          <p><a class="btn btn-primary" href="/crash_reporter.php?new=1"><i class="fa fa-flag fa-fw"></i> <?= gettext('Report a problem') ?></a></p>
<?php else: ?>
<?php
    $src = $data['sources'] ?? [];
    $found = [];
    if (!empty($src['php_errors'])) {
        $found[] = sprintf(ngettext('%d PHP error', '%d distinct PHP errors', $src['php_errors']), $src['php_errors']);
    }
    if (!empty($src['kernel'])) {
        $found[] = sprintf(ngettext('%d kernel crash', '%d kernel crashes', $src['kernel']), $src['kernel']);
    }
    $redacted = [];
    foreach (($data['counts'] ?? []) as $label => $count) {
        $redacted[] = sprintf('%d %s', $count, gettext($label));
    }
?>
          <p><strong><?= $mode === 'crash'
              ? sprintf(gettext('A problem was detected%s.'), empty($found) ? '' : ': ' . html_safe(implode(', ', $found)))
              : gettext('Report a problem') ?></strong></p>
          <p><?= gettext('The firewall sends nothing. Review and edit the report below, then open the issue form in your browser, where you sign in to GitHub and submit it. You can also copy or download the report and attach it to an issue.') ?></p>
          <div class="alert alert-warning" role="alert">
            <i class="fa fa-shield fa-fw"></i>
            <?= gettext('Do not report security vulnerabilities here.') ?>
            <a href="<?= ADVISORY_FORM ?>" target="_blank" rel="noopener noreferrer"><?= gettext('Use the private security advisory form instead.') ?></a>
          </div>
          <p class="bg-meta"><i class="fa fa-eye-slash fa-fw"></i>
            <?= empty($redacted)
                ? gettext('Redaction: nothing confidential was found.')
                : html_safe(sprintf(gettext('Redacted before display: %s.'), implode(', ', $redacted))) ?>
          </p>
          <div class="form-group">
            <label for="bg-title"><?= gettext('Title') ?></label>
            <input type="text" class="form-control" id="bg-title" maxlength="200"
                   value="<?= html_safe($data['title'] ?? '') ?>"
                   placeholder="<?= html_safe(gettext('A short summary of the problem')) ?>"/>
          </div>
          <div class="form-group">
            <label for="bg-text"><?= gettext('Report') ?></label>
            <textarea id="bg-text" rows="20" spellcheck="false"><?= html_safe($data['report'] ?? '') ?></textarea>
          </div>
<?php if (!empty($data['dmesg'])): ?>
          <details>
            <summary><?= gettext('Hardware messages (dmesg, redacted): included in the downloaded report only') ?></summary>
            <pre id="bg-dmesg"><?= html_safe($data['dmesg']) ?></pre>
          </details>
<?php endif ?>
          <div class="checkbox">
            <label><input type="checkbox" id="bg-reviewed"/> <?= gettext('I reviewed this report and removed anything confidential.') ?></label>
          </div>
          <p class="bg-meta" id="bg-length"></p>
          <form method="post" class="bg-actions">
            <button type="button" class="btn btn-primary" id="bg-open" disabled="disabled"><i class="fa fa-external-link fa-fw"></i> <?= gettext('Open GitHub issue') ?></button>
            <button type="button" class="btn btn-default" id="bg-copy"><i class="fa fa-copy fa-fw"></i> <?= gettext('Copy report') ?></button>
            <button type="button" class="btn btn-default" id="bg-download"><i class="fa fa-download fa-fw"></i> <?= gettext('Download report') ?></button>
<?php if ($mode === 'crash'): ?>
            <button type="submit" class="btn btn-default" name="Submit" value="no"><i class="fa fa-trash fa-fw"></i> <?= gettext('Dismiss') ?></button>
<?php endif ?>
          </form>
          <p class="bg-meta"><?= $mode === 'crash'
              ? gettext('Opening the issue does not delete the crash data. Dismiss deletes it once the problem is reported.')
              : gettext('Describe the problem, the steps to reproduce it and the expected result in the issue form.') ?></p>
          <script>
            (function () {
                'use strict';
                const FORM = <?= json_encode(ISSUE_FORM) ?>;
                const LIMIT = <?= (int)URL_LIMIT ?>;
                const VERSION = <?= json_encode($data['version'] ?? '') ?>;
                const FILE = <?= json_encode(strtolower($product->name()) . '-report-') ?>;
                const MARKER = <?= json_encode("\n[... truncated, see the attached report file]") ?>;
                const T = {
                    fits: <?= json_encode(gettext('Issue link: %s of %s characters.')) ?>,
                    cut: <?= json_encode(gettext('The report is longer than an issue link allows: the issue form receives a shortened copy. Download the report and attach the file to the issue.')) ?>,
                    copied: <?= json_encode(gettext('Copied')) ?>
                };
                const title = document.getElementById('bg-title');
                const text = document.getElementById('bg-text');
                const reviewed = document.getElementById('bg-reviewed');
                const open = document.getElementById('bg-open');
                const length = document.getElementById('bg-length');
                const dmesg = document.getElementById('bg-dmesg');

                function build(logs) {
                    const params = [['template', 'bug_report.yml'], ['title', '[Bug]: ' + title.value.trim()],
                        ['version', VERSION], ['logs', logs]];
                    return FORM + '?' + params.map((p) => p[0] + '=' + encodeURIComponent(p[1])).join('&');
                }

                /* the prefilled link from the edited text, shortened to the size limit if needed */
                function issueUrl() {
                    const full = text.value;
                    let url = build(full);
                    if (url.length <= LIMIT) {
                        return {url: url, cut: false};
                    }
                    let lo = 0;
                    let hi = full.length;
                    while (lo < hi) {
                        const mid = (lo + hi + 1) >> 1;
                        if (build(full.slice(0, mid) + MARKER).length <= LIMIT) {
                            lo = mid;
                        } else {
                            hi = mid - 1;
                        }
                    }
                    return {url: build(full.slice(0, lo) + MARKER), cut: true};
                }

                function refresh() {
                    const res = issueUrl();
                    length.textContent = res.cut ? T.cut : T.fits.replace('%s', res.url.length).replace('%s', LIMIT);
                    open.disabled = !reviewed.checked;
                }

                function download() {
                    let content = text.value;
                    if (dmesg) {
                        content += '\n### dmesg\n' + dmesg.textContent;
                    }
                    const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/\..*$/, '').replace('T', '-');
                    const a = document.createElement('a');
                    a.href = URL.createObjectURL(new Blob([content], {type: 'text/plain'}));
                    a.download = FILE + stamp + '.txt';
                    document.body.appendChild(a);
                    a.click();
                    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
                }

                [title, text].forEach((node) => node.addEventListener('input', refresh));
                reviewed.addEventListener('change', refresh);
                open.addEventListener('click', () => {
                    if (reviewed.checked) {
                        window.open(issueUrl().url, '_blank', 'noopener');
                    }
                });
                document.getElementById('bg-copy').addEventListener('click', (e) => {
                    const btn = e.currentTarget;
                    const done = () => {
                        const label = btn.innerHTML;
                        btn.textContent = T.copied;
                        setTimeout(() => { btn.innerHTML = label; }, 1500);
                    };
                    if (navigator.clipboard) {
                        navigator.clipboard.writeText(text.value).then(done);
                    } else {
                        text.select();
                        document.execCommand('copy');
                        done();
                    }
                });
                document.getElementById('bg-download').addEventListener('click', download);
                window.bgIssueUrl = issueUrl;
                refresh();
            })();
          </script>
<?php endif ?>
        </div>
      </section>
    </div>
  </div>
</section>
<?php include('foot.inc');
