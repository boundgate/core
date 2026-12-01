<?php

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

namespace OPNsense\PolicyCert;

use OPNsense\Core\Backend;
use OPNsense\Core\Config;

/**
 * Bridge between System > Certificates and the os-acme-client plugin (OPNsense\AcmeClient). The plugin stays the
 * engine (accounts, validations, acme.sh, trust store import, automations); this class only creates and reads its
 * objects through its model and runs its lecert.php script.
 *
 * Objects created here carry MARK in their description: one account per CA and e-mail address, one HTTP-01
 * validation shared by all HTTP-01 certificates, one DNS-01 validation per certificate (provider credentials) and
 * one "restart web GUI" automation.
 *
 * HTTP-01 (see also plugins.inc.d/policy_cert.inc):
 *  - the plugin's own "OPNsense web service" port forward loads `rdr-anchor "acme-client"` with `pfctl -f`, which
 *    REPLACES the whole main ruleset (filter and NAT) until its cleanup reloads the filter. The managed validation
 *    therefore has no IP addresses, no interface and no auto discovery: the plugin's prepare() then changes nothing
 *    in pf (it only logs "no IP addresses found to setup port forward"),
 *  - instead run() loads `rdr pass` rules for port 80 of the ACME interfaces into the anchor ANCHOR (referenced
 *    at the head of the translation rules) right before lecert.php runs and flushes it right after: the redirect
 *    only exists while a validation runs and only reaches the plugin's challenge responder (lighttpd on
 *    127.0.0.1:<challengePort>, document root /var/empty, only /.well-known/acme-challenge/ is served). The GUI
 *    is never reachable through it. `rdr pass` skips the filter rules, so the Local-In policy needs no rule; the
 *    Local-In page lists it as the implicit row "ACME-HTTP-01" (LocalInCompiler).
 *
 * Renewals are owned by the update scheduler of System > Updates (provider PolicyUpdates\Providers\Acme, item
 * "acme"): ensureBase() switches the plugin's own auto renewal off and removes its cron job, renewDue() renews the
 * certificates that entered their renewal window (renew_days before expiry), so the redirect can be armed for them.
 * @package OPNsense\PolicyCert
 */
class Acme
{
    public const MARK = 'Managed by System > Certificates';
    public const ANCHOR = 'ospolicy_acme';
    public const STATE_FILE = '/var/db/ospolicy/acme-state.json';
    public const LOCK_FILE = '/var/run/ospolicy_acme.lock';
    /* the plugin's own log, and the system log (used until syslog picked up the plugin's filter) */
    public const ACME_LOGS = ['/var/log/acmeclient/latest.log', '/var/log/system/latest.log'];
    public const LECERT = '/usr/local/opnsense/scripts/OPNsense/AcmeClient/lecert.php';
    public const PLUGIN_MODEL = '/usr/local/opnsense/mvc/app/models/OPNsense/AcmeClient/AcmeClient.xml';
    public const PLUGIN_FORM = '/usr/local/opnsense/mvc/app/controllers/OPNsense/AcmeClient/forms/dialogValidation.xml';
    /* a run (validation, possibly DNS propagation waits) never keeps the redirect longer than this */
    public const RUN_TIMEOUT = 1500;
    /* failed scheduled renewals are retried after this (CA failed validation limits) */
    public const RETRY_AFTER = 43200;
    public const KEY_TYPES = ['key_ec256', 'key_ec384', 'key_2048', 'key_3072', 'key_4096'];

    /* ------------------------------------------------------------------------------------------ basics */

    public static function installed(): bool
    {
        return class_exists('\OPNsense\AcmeClient\AcmeClient');
    }

    /** @return \OPNsense\AcmeClient\AcmeClient */
    public static function plugin()
    {
        return new \OPNsense\AcmeClient\AcmeClient();
    }

    public static function caLabel(string $ca): string
    {
        return [
            'letsencrypt' => gettext('Let\'s Encrypt'),
            'letsencrypt_test' => gettext('Let\'s Encrypt staging'),
        ][$ca] ?? $ca;
    }

    /** @return string[] interface keys that answer HTTP-01 challenges */
    public static function interfaces(?PolicyCert $s = null): array
    {
        $s = $s ?? new PolicyCert();
        return array_values(array_filter(explode(',', (string)$s->acme->interfaces)));
    }

    /** @return array interface key => [device, description] of the configured interfaces */
    public static function interfaceMap(): array
    {
        $map = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() ?? [] as $key => $node) {
            if ((string)($node->if ?? '') === 'lo0' || (string)($node->type ?? '') === 'group') {
                continue;
            }
            $map[(string)$key] = [(string)($node->if ?? ''), (string)($node->descr ?? '') ?: strtoupper((string)$key)];
        }
        return $map;
    }

    /* --------------------------------------------------------------------------------- managed objects */

    private static function managed($node): bool
    {
        return strpos((string)$node->description, self::MARK) !== false;
    }

    /**
     * Make sure the plugin is set up the way this page uses it (plugin enabled for its challenge responder, its
     * own auto renewal off), the managed HTTP-01 validation is safe, and an account for the CA / e-mail exists.
     * Changes the models in memory only, the caller validates and saves.
     * @return array account (uuid or ''), http (uuid), gui_action (uuid), cron_removed (bool)
     */
    public static function ensureBase($m, PolicyCert $s): array
    {
        $result = ['account' => '', 'http' => '', 'gui_action' => '', 'cron_removed' => false];
        $m->settings->enabled = '1';
        /* System > Updates renews the certificates (it arms the HTTP-01 redirect), not the plugin's cron job */
        $m->settings->autoRenewal = '0';
        $cron = (string)$m->settings->UpdateCron;
        if ($cron !== '' && class_exists('\OPNsense\Cron\Cron')) {
            $mdlCron = new \OPNsense\Cron\Cron();
            if ($mdlCron->jobs->job->del($cron)) {
                $mdlCron->serializeToConfig(false, true);
                $result['cron_removed'] = true;
            }
            $m->settings->UpdateCron = '';
        }

        foreach ($m->validations->validation->iterateItems() as $uuid => $val) {
            if (self::managed($val) && (string)$val->method === 'http01') {
                $result['http'] = $uuid;
                break;
            }
        }
        $val = $result['http'] !== '' ? $m->getNodeByReference('validations.validation.' . $result['http']) : $m->validations->validation->Add();
        $val->enabled = '1';
        $val->name = 'HTTP-01 (ACME interface)';
        $val->description = self::MARK . ': port 80 of the ACME interface, redirected only while a validation runs';
        $val->method = 'http01';
        $val->http_service = 'opnsense';
        /* no addresses: the plugin must not load its own port forward (it replaces the main ruleset), see above */
        $val->http_opn_autodiscovery = '0';
        $val->http_opn_interface = '';
        $val->http_opn_ipaddresses = '';
        $result['http'] = $val->getAttribute('uuid');

        /* the e-mail address is optional (contact for the CA); one account per CA and address */
        $email = (string)$s->acme->email;
        $ca = (string)$s->acme->ca;
        foreach ($m->accounts->account->iterateItems() as $uuid => $acct) {
            if (self::managed($acct) && (string)$acct->ca === $ca && strcasecmp((string)$acct->email, $email) === 0) {
                $result['account'] = $uuid;
                $acct->enabled = '1';
                break;
            }
        }
        if ($result['account'] === '') {
            $acct = $m->accounts->account->Add();
            $acct->enabled = '1';
            $acct->name = substr(self::caLabel($ca) . ($email !== '' ? ' ' . $email : ''), 0, 255);
            $acct->description = self::MARK;
            $acct->email = $email;
            $acct->ca = $ca;
            $result['account'] = $acct->getAttribute('uuid');
        }

        foreach ($m->actions->action->iterateItems() as $uuid => $action) {
            if (self::managed($action) && (string)$action->type === 'configd_restart_gui') {
                $result['gui_action'] = $uuid;
                break;
            }
        }
        if ($result['gui_action'] === '') {
            $action = $m->actions->action->Add();
            $action->enabled = '1';
            $action->name = 'Restart web GUI';
            $action->description = self::MARK . ': reload the GUI certificate after a renewal';
            $action->type = 'configd_restart_gui';
            $result['gui_action'] = $action->getAttribute('uuid');
        }
        return $result;
    }

    /**
     * @param \Phalcon\Messages\Messages|iterable $messages model validation messages
     * @param array $prefixes node reference prefix => key in the result
     * @param array $fields field name => key in the result (default: the field name)
     * @return array key => message of the messages below the prefixes
     */
    public static function messagesFor($messages, array $prefixes, array $fields = []): array
    {
        $out = [];
        foreach ($messages as $msg) {
            $ref = (string)$msg->getField();
            foreach ($prefixes as $prefix => $key) {
                if (strpos($ref, $prefix) === 0) {
                    $field = substr($ref, strrpos($ref, '.') + 1);
                    $out[$fields[$field] ?? ($key !== '' ? $key : $field)] = (string)$msg->getMessage();
                }
            }
        }
        return $out;
    }

    /* ------------------------------------------------------------------------------------- providers */

    /**
     * DNS-01 providers of the plugin with their credential fields, read from the plugin's model and form.
     * @return array list of [id, label, fields => [[id, label, type (text|password|select|switch|textarea|header|info),
     *               help, options => [[value, label]]]]]
     */
    public static function providers(): array
    {
        static $cache = null;
        if ($cache !== null) {
            return $cache;
        }
        $cache = [];
        $model = @simplexml_load_file(self::PLUGIN_MODEL);
        $form = @simplexml_load_file(self::PLUGIN_FORM);
        if ($model === false || $form === false) {
            return $cache;
        }
        $val = $model->xpath('//validations/validation')[0] ?? null;
        if ($val === null) {
            return $cache;
        }
        $labels = [];
        foreach ($val->dns_service->OptionValues->children() as $id => $label) {
            $labels[(string)$id] = (string)$label;
        }
        $fields = [];
        $current = null;
        foreach ($form->field as $field) {
            $type = (string)$field->type;
            $style = (string)$field->style;
            if ($type === 'header') {
                $current = preg_match('/\btable_dns_([a-z0-9_]+)\b/', $style, $m) ? 'dns_' . $m[1] : null;
                if ($current !== null && isset($fields[$current])) {
                    $fields[$current][] = ['id' => '', 'label' => (string)$field->label, 'type' => 'header'];
                } elseif ($current !== null) {
                    $fields[$current] = []; /* the first header names the provider */
                }
                continue;
            }
            $id = preg_replace('/^validation\./', '', (string)$field->id);
            if ($current === null || ($id !== '' && strpos($id, 'dns_') !== 0) || in_array($id, ['dns_service', 'dns_sleep'], true)) {
                continue;
            }
            $entry = [
                'id' => $id,
                'label' => (string)$field->label,
                'type' => ['password' => 'password', 'checkbox' => 'switch', 'dropdown' => 'select', 'textbox' => 'textarea',
                    'info' => 'info'][$type] ?? 'text',
                'help' => trim(strip_tags(str_replace(['<br/>', '<br>'], ' ', (string)$field->help))),
            ];
            if ($entry['type'] === 'select' && isset($val->$id->OptionValues)) {
                $entry['options'] = [];
                foreach ($val->$id->OptionValues->children() as $value => $label) {
                    $entry['options'][] = ['value' => (string)$value, 'label' => (string)$label];
                }
            }
            if ($entry['type'] === 'info') {
                $entry['help'] = $entry['help'] !== '' ? $entry['help'] : trim(strip_tags((string)$field->label));
            }
            if ($id === '' && $entry['type'] !== 'info') {
                continue;
            }
            $fields[$current][] = $entry;
        }
        foreach ($labels as $id => $label) {
            $cache[] = ['id' => $id, 'label' => $label, 'fields' => $fields[$id] ?? []];
        }
        usort($cache, fn($a, $b) => strcasecmp($a['label'], $b['label']));
        return $cache;
    }

    /** @return array provider id => field ids that hold secrets */
    private static function secretFields(string $provider): array
    {
        foreach (self::providers() as $p) {
            if ($p['id'] === $provider) {
                return array_column(array_filter($p['fields'], fn($f) => $f['type'] === 'password'), 'id');
            }
        }
        return [];
    }

    private static function providerFields(string $provider): ?array
    {
        foreach (self::providers() as $p) {
            if ($p['id'] === $provider) {
                return array_values(array_filter($p['fields'], fn($f) => ($f['id'] ?? '') !== ''));
            }
        }
        return null;
    }

    /* ---------------------------------------------------------------------------------- trust store */

    public static function x509(string $b64): ?array
    {
        $pem = base64_decode($b64);
        $x = $pem ? @openssl_x509_parse($pem) : false;
        if (!$x) {
            return null;
        }
        $sans = [];
        foreach (explode(',', (string)($x['extensions']['subjectAltName'] ?? '')) as $item) {
            $item = trim($item);
            if (stripos($item, 'DNS:') === 0 || stripos($item, 'IP Address:') === 0) {
                $sans[] = trim(substr($item, strpos($item, ':') + 1));
            }
        }
        $dn = function ($parts) {
            $out = [];
            foreach ((array)$parts as $k => $v) {
                foreach ((array)$v as $one) {
                    $out[] = $k . '=' . $one;
                }
            }
            return implode(', ', $out);
        };
        $key = '';
        $pub = @openssl_pkey_get_public($pem);
        if ($pub) {
            $det = openssl_pkey_get_details($pub);
            if (($det['type'] ?? -1) === OPENSSL_KEYTYPE_EC) {
                $key = 'EC ' . ($det['bits'] ?? '');
            } elseif (($det['type'] ?? -1) === OPENSSL_KEYTYPE_RSA) {
                $key = 'RSA ' . ($det['bits'] ?? '');
            }
        }
        $subjectCn = is_array($x['subject']['CN'] ?? null) ? implode(', ', $x['subject']['CN']) : (string)($x['subject']['CN'] ?? '');
        $issuerCn = is_array($x['issuer']['CN'] ?? null) ? implode(', ', $x['issuer']['CN']) : (string)($x['issuer']['CN'] ?? '');
        $issuerO = is_array($x['issuer']['O'] ?? null) ? implode(', ', $x['issuer']['O']) : (string)($x['issuer']['O'] ?? '');
        return [
            'cn' => $subjectCn,
            'subject' => $dn($x['subject'] ?? []),
            'issuer' => $issuerCn !== '' ? $issuerCn : $issuerO,
            'issuer_o' => $issuerO,
            'issuer_dn' => $dn($x['issuer'] ?? []),
            'self_signed' => ($x['subject'] ?? null) == ($x['issuer'] ?? null),
            'sans' => $sans,
            'from' => (int)($x['validFrom_time_t'] ?? 0),
            'to' => (int)($x['validTo_time_t'] ?? 0),
            'serial' => (string)($x['serialNumberHex'] ?? ''),
            'key' => $key,
            'fingerprint' => (string)(@openssl_x509_fingerprint($pem, 'sha256') ?: ''),
            'is_ca' => stripos((string)($x['extensions']['basicConstraints'] ?? ''), 'CA:TRUE') !== false,
            'purpose' => (string)($x['extensions']['extendedKeyUsage'] ?? ''),
            'version' => (int)($x['version'] ?? 2) + 1,
            'subject_parts' => $x['subject'] ?? [],
            'issuer_parts' => $x['issuer'] ?? [],
        ];
    }

    /**
     * Services that use trust store entries.
     * @return array refid => list of [id, label]
     */
    public static function usage(): array
    {
        $cfg = Config::getInstance()->object();
        $use = [];
        $add = function ($refid, $id, $label) use (&$use) {
            foreach (array_filter(array_map('trim', explode(',', (string)$refid))) as $ref) {
                $use[$ref][$id] = [$id, $label];
            }
        };
        $add($cfg->system->webgui->{'ssl-certref'} ?? '', 'gui', gettext('Admin GUI'));
        $dns = $cfg->OPNsense->PolicyNet->NetServices->dns ?? null;
        if ($dns !== null) {
            $add($dns->tls_cert ?? '', 'dns', gettext('DNS over TLS / HTTPS'));
        }
        $proxy = $cfg->OPNsense->PolicyProxy ?? null;
        if ($proxy !== null) {
            $add($proxy->general->ca ?? '', 'inspection', gettext('SSL inspection CA'));
            foreach ($proxy->profiles->profile ?? [] as $profile) {
                $add($profile->ca ?? '', 'inspection', gettext('SSL inspection CA'));
            }
        }
        foreach ($cfg->xpath('//OPNsense/OpenVPN/Instances/Instance') ?: [] as $inst) {
            $add($inst->cert ?? '', 'vpn', gettext('OpenVPN'));
            $add($inst->ca ?? '', 'vpn', gettext('OpenVPN'));
        }
        foreach ($cfg->xpath('//openvpn/openvpn-server') ?: [] as $srv) {
            $add($srv->certref ?? '', 'vpn', gettext('OpenVPN'));
            $add($srv->caref ?? '', 'vpn', gettext('OpenVPN'));
        }
        foreach ($cfg->xpath('//OPNsense/Swanctl/locals/local') ?: [] as $local) {
            $add($local->certs ?? '', 'ipsec', gettext('IPsec'));
        }
        foreach ($cfg->xpath('//ipsec/phase1') ?: [] as $p1) {
            $add($p1->certref ?? '', 'ipsec', gettext('IPsec'));
            $add($p1->caref ?? '', 'ipsec', gettext('IPsec'));
        }
        foreach ($cfg->xpath('//OPNsense/captiveportal/zones/zone') ?: [] as $zone) {
            $add($zone->certificate ?? '', 'portal', gettext('Captive portal'));
        }
        return array_map('array_values', $use);
    }

    /* ---------------------------------------------------------------------------------- state file */

    public static function state(): array
    {
        $st = @json_decode((string)@file_get_contents(self::STATE_FILE), true);
        return is_array($st) ? $st : [];
    }

    public static function writeState(callable $fn): array
    {
        @mkdir(dirname(self::STATE_FILE), 0750, true);
        $fp = fopen(self::STATE_FILE . '.lock', 'c');
        flock($fp, LOCK_EX);
        $st = $fn(self::state());
        $tmp = self::STATE_FILE . '.tmp';
        file_put_contents($tmp, json_encode($st, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
        chmod($tmp, 0640);
        rename($tmp, self::STATE_FILE);
        flock($fp, LOCK_UN);
        fclose($fp);
        return $st;
    }

    /** @return array|null the run in progress (uuid, started, step, trigger), null when idle or stale */
    public static function running(?array $st = null): ?array
    {
        $st = $st ?? self::state();
        $run = $st['running'] ?? null;
        if (!is_array($run) || empty($run['pid'])) {
            return null;
        }
        /* a run holds LOCK_FILE for its whole duration: when the lock is free, nothing runs (stale entry) */
        $fp = @fopen(self::LOCK_FILE, 'r');
        if (!$fp) {
            return null;
        }
        $free = flock($fp, LOCK_SH | LOCK_NB);
        if ($free) {
            flock($fp, LOCK_UN);
        }
        fclose($fp);
        return $free ? null : $run;
    }

    /* ---------------------------------------------------------------------------------- list rows */

    /**
     * All certificates of the trust store, the CAs, and the ACME certificates that were not issued yet.
     * @return array rows, see the API (PolicyCert/Api/CertificatesController::listAction)
     */
    public static function rows(): array
    {
        $cfg = Config::getInstance()->object();
        $usage = self::usage();
        $st = self::state();
        $running = self::running($st);
        $s = new PolicyCert();
        $window = (int)(string)$s->acme->renew_days ?: 30;
        $guiPending = (string)$s->acme->gui_cert;

        /* local CAs (refid => descr) to tell internally signed certificates from imported ones */
        $cas = [];
        foreach ($cfg->ca ?? [] as $ca) {
            $cas[(string)$ca->refid] = (string)$ca->descr;
        }

        $acmeByRef = [];
        $acme = [];
        if (self::installed()) {
            $m = self::plugin();
            $vals = [];
            foreach ($m->validations->validation->iterateItems() as $uuid => $val) {
                $vals[$uuid] = $val;
            }
            $accts = [];
            foreach ($m->accounts->account->iterateItems() as $uuid => $acct) {
                $accts[$uuid] = $acct;
            }
            foreach ($m->certificates->certificate->iterateItems() as $uuid => $c) {
                $val = $vals[(string)$c->validationMethod] ?? null;
                $acct = $accts[(string)$c->account] ?? null;
                $method = $val !== null ? (string)$val->method : '';
                $provider = $method === 'dns01' ? (string)$val->dns_service : '';
                $plabel = '';
                if ($provider !== '') {
                    foreach (self::providers() as $p) {
                        if ($p['id'] === $provider) {
                            $plabel = $p['label'];
                        }
                    }
                }
                $managed = self::managed($c);
                $result = $st['results'][$uuid] ?? null;
                $info = [
                    'uuid' => $uuid,
                    'enabled' => (string)$c->enabled === '1',
                    'managed' => $managed,
                    'name' => $managed ? trim(str_replace(self::MARK, '', preg_replace('/\s*\|\s*' . preg_quote(self::MARK, '/') . '.*$/', '', (string)$c->description))) : (string)$c->description,
                    'domains' => array_values(array_filter(array_merge([(string)$c->name], explode(',', (string)$c->altNames)))),
                    'challenge' => $method,
                    'unsafe' => self::unsafeValidation($val),
                    'provider' => $provider,
                    'provider_label' => $plabel,
                    'ca' => $acct !== null ? (string)$acct->ca : '',
                    'ca_label' => $acct !== null ? self::caLabel((string)$acct->ca) : '',
                    'email' => $acct !== null ? (string)$acct->email : '',
                    'key_type' => (string)$c->keyLength,
                    'auto_renew' => (string)$c->autoRenewal === '1',
                    'status_code' => (int)(string)$c->statusCode,
                    'last_update' => (int)(string)$c->lastUpdate ?: null,
                    'running' => $running !== null && ($running['uuid'] ?? '') === $uuid ? $running : null,
                    'result' => $result,
                    'use_gui' => $guiPending === $uuid,
                    'cert_refid' => (string)$c->certRefId,
                ];
                $acme[$uuid] = $info;
                if ($info['cert_refid'] !== '') {
                    $acmeByRef[$info['cert_refid']] = $uuid;
                }
            }
        }

        $rows = [];
        $mk = function ($kind, $node) use ($usage, $cas, &$acmeByRef, $acme, $window) {
            $refid = (string)$node->refid;
            $x = self::x509((string)$node->crt);
            $acmeInfo = isset($acmeByRef[$refid]) ? $acme[$acmeByRef[$refid]] : null;
            $hasKey = (string)($node->prv ?? '') !== '';
            if ($acmeInfo !== null) {
                $source = strpos((string)($x['issuer'] ?? ''), 'STAGING') !== false || $acmeInfo['ca'] === 'letsencrypt_test' ? 'acme_staging' : 'acme';
            } elseif ($kind !== 'cert' && !$hasKey && substr((string)$node->descr, -strlen(' (ACME Client)')) === ' (ACME Client)') {
                $source = strpos((string)($x['cn'] ?? ''), 'STAGING') !== false ? 'acme_staging' : 'acme';
            } elseif ($kind !== 'cert') {
                $source = $hasKey ? 'internal_ca' : 'imported';
            } elseif ($x !== null && $x['self_signed']) {
                $source = 'self_signed';
            } elseif ((string)($node->caref ?? '') !== '' && isset($cas[(string)$node->caref])) {
                $source = 'internal';
            } else {
                $source = 'imported';
            }
            $now = time();
            $to = $x['to'] ?? 0;
            if ($x === null) {
                $state = 'invalid';
            } elseif ($to < $now) {
                $state = 'expired';
            } elseif (($x['from'] ?? 0) > $now) {
                $state = 'invalid';
            } elseif ($to - $now < ($acmeInfo !== null ? $window : 30) * 86400) {
                $state = 'expiring';
            } else {
                $state = 'valid';
            }
            return [
                'id' => $kind . ':' . $refid,
                'kind' => $kind,
                /* list group: Local CA / Remote CA (no private key) / Local Certificate / Remote Certificate (no key) */
                'group' => $kind === 'cert' ? ($hasKey ? 'local_cert' : 'remote_cert') : $kind,
                'uuid' => (string)($node['uuid'] ?? ''),
                'caref' => (string)($node->caref ?? ''),
                'ca_name' => $cas[(string)($node->caref ?? '')] ?? '',
                'comments' => TrustStore::comments($kind, $x, $acmeInfo !== null),
                'refid' => $refid,
                'name' => $acmeInfo !== null && $acmeInfo['name'] !== '' ? $acmeInfo['name'] : (string)$node->descr,
                'descr' => (string)$node->descr,
                'cn' => $x['cn'] ?? '',
                'subject' => $x['subject'] ?? '',
                'sans' => $x['sans'] ?? [],
                'issuer' => $x['issuer'] ?? '',
                'issuer_dn' => $x['issuer_dn'] ?? '',
                'from' => $x['from'] ?? null,
                'expires' => $to ?: null,
                'days_left' => $to ? (int)floor(($to - $now) / 86400) : null,
                'state' => $state,
                'source' => $source,
                'has_key' => $hasKey,
                'key' => $x['key'] ?? '',
                'serial' => $x['serial'] ?? '',
                'fingerprint' => $x['fingerprint'] ?? '',
                'used_by' => $usage[$refid] ?? [],
                'acme' => $acmeInfo,
            ];
        };
        foreach ($cfg->ca ?? [] as $ca) {
            $rows[] = $mk((string)($ca->prv ?? '') !== '' ? 'local_ca' : 'remote_ca', $ca);
        }
        foreach ($cfg->cert ?? [] as $cert) {
            if ((string)$cert->crt === '') {
                if ((string)$cert->csr !== '') {
                    $rows[] = TrustStore::csrRow($cert, $usage);
                }
                continue;
            }
            $rows[] = $mk('cert', $cert);
        }
        /* revocation lists, externally managed certificates (read only) */
        $rows = array_merge($rows, TrustStore::crlRows($cas, $usage), TrustStore::externalRows());
        /* ACME certificates without a trust store entry yet (pending, failed, disabled) */
        $refs = array_column($rows, 'refid');
        foreach ($acme as $uuid => $info) {
            if ($info['cert_refid'] !== '' && in_array($info['cert_refid'], $refs, true)) {
                continue;
            }
            $rows[] = [
                'id' => 'acme:' . $uuid,
                'kind' => 'cert',
                'group' => 'local_cert',
                'uuid' => '',
                'caref' => '',
                'ca_name' => '',
                'comments' => '',
                'refid' => '',
                'name' => $info['name'] !== '' ? $info['name'] : $info['domains'][0],
                'descr' => '',
                'cn' => $info['domains'][0] ?? '',
                'subject' => '',
                'sans' => $info['domains'],
                'issuer' => $info['ca_label'],
                'issuer_dn' => '',
                'from' => null,
                'expires' => null,
                'days_left' => null,
                'state' => $info['running'] ? 'running' : (!$info['enabled'] ? 'disabled' : (($info['result']['ok'] ?? null) === false || $info['status_code'] >= 300 ? 'failed' : 'pending')),
                'source' => $info['ca'] === 'letsencrypt_test' ? 'acme_staging' : 'acme',
                'has_key' => false,
                'key' => '',
                'serial' => '',
                'fingerprint' => '',
                'used_by' => [],
                'acme' => $info,
            ];
        }
        /* next renewal of issued ACME certificates (scheduler: renew_days before expiry) */
        foreach ($rows as &$row) {
            if ($row['acme'] !== null) {
                $row['acme']['next_renewal'] = $row['expires'] && $row['acme']['auto_renew'] && $row['acme']['enabled']
                    ? max(time(), $row['expires'] - self::window($row['from'] ?? 0, $row['expires'], $window)) : null;
                if ($row['acme']['running']) {
                    $row['state'] = 'running';
                }
            }
        }
        return $rows;
    }

    /**
     * Renewal window in seconds: renew_days before expiry, at most a third of the lifetime (short-lived
     * certificates).
     */
    public static function window(int $from, int $to, int $days): int
    {
        $win = $days * 86400;
        if ($from > 0 && $to > $from) {
            $win = min($win, (int)(($to - $from) / 3));
        }
        return $win;
    }

    /**
     * A validation that makes the plugin load its own port forward (it replaces the main ruleset, see the class
     * comment): HTTP-01 / TLS-ALPN-01 with the plugin's web service and addresses, interface or auto discovery.
     */
    public static function unsafeValidation($val): bool
    {
        if ($val === null) {
            return false;
        }
        $method = (string)$val->method;
        if ($method === 'http01' && (string)$val->http_service === 'opnsense') {
            return (string)$val->http_opn_autodiscovery === '1' || (string)$val->http_opn_interface !== '' ||
                (string)$val->http_opn_ipaddresses !== '';
        }
        if ($method === 'tlsalpn01') {
            return true;
        }
        return false;
    }

    /* ---------------------------------------------------------------------------- create / update */

    public static function validDomain(string $d, bool $wildcard): bool
    {
        if (strlen($d) > 253) {
            return false;
        }
        if (strpos($d, '*.') === 0) {
            if (!$wildcard) {
                return false;
            }
            $d = substr($d, 2);
        }
        return (bool)preg_match('/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $d) &&
            !preg_match('/^[0-9.]+$/', $d);
    }

    /**
     * Create or update an ACME certificate.
     * @param array $in name, domains (list or text), challenge (http01|dns01), provider, credentials (field => value,
     *                  empty secrets keep the stored value), dns_sleep, key_type, auto_renew, use_gui, email
     * @param string|null $uuid os-acme-client certificate uuid when updating
     * @return array result saved|failed, uuid, validations (field => message), reissue (bool: domains / challenge / key
     *               changed), cron_removed
     */
    public static function save(array $in, ?string $uuid = null): array
    {
        if (!self::installed()) {
            return ['result' => 'failed', 'validations' => ['domains' => gettext('The ACME client (os-acme-client) is not installed.')]];
        }
        $errors = [];
        $s = new PolicyCert();
        $m = self::plugin();
        $cert = null;
        if ($uuid !== null) {
            $cert = $m->getNodeByReference('certificates.certificate.' . $uuid);
            if ($cert === null) {
                return ['result' => 'failed', 'validations' => ['domains' => gettext('The certificate does not exist (anymore).')]];
            }
        }

        $challenge = (string)($in['challenge'] ?? 'http01');
        if (!in_array($challenge, ['http01', 'dns01'], true)) {
            $errors['challenge'] = gettext('Select HTTP-01 or DNS-01.');
        }
        $raw = $in['domains'] ?? [];
        $list = is_array($raw) ? $raw : preg_split('/[\s,;]+/', (string)$raw);
        $domains = [];
        foreach ($list as $d) {
            $d = strtolower(trim((string)$d));
            if ($d !== '' && !in_array($d, $domains, true)) {
                $domains[] = $d;
            }
        }
        if (empty($domains)) {
            $errors['domains'] = gettext('Enter at least one domain name.');
        } elseif (count($domains) > 100) {
            $errors['domains'] = gettext('A certificate holds at most 100 domain names.');
        } else {
            foreach ($domains as $d) {
                if (!self::validDomain($d, $challenge === 'dns01')) {
                    $errors['domains'] = strpos($d, '*') !== false && $challenge !== 'dns01'
                        ? sprintf(gettext('%s: wildcard names need the DNS-01 challenge.'), $d)
                        : sprintf(gettext('%s is not a valid domain name.'), $d);
                    break;
                }
            }
        }
        $name = trim((string)($in['name'] ?? ''));
        if ($name === '') {
            $name = $domains[0] ?? '';
        }
        if (strlen($name) > 120 || preg_match('/[\x00-\x1f|]/', $name)) {
            $errors['name'] = gettext('Use up to 120 characters, without "|".');
        }
        $email = trim((string)($in['email'] ?? ''));
        if ($email !== '') {
            if (!filter_var($email, FILTER_VALIDATE_EMAIL)) {
                $errors['email'] = gettext('Enter a valid email address.');
            } else {
                $s->acme->email = $email;
            }
        }
        $keyType = (string)($in['key_type'] ?? 'key_ec256');
        if (!in_array($keyType, self::KEY_TYPES, true)) {
            $errors['key_type'] = gettext('Select a key type.');
        }
        if ($challenge === 'http01' && empty(self::interfaces($s))) {
            $errors['challenge'] = gettext('HTTP-01 needs an ACME interface (ACME settings).');
        }
        $provider = (string)($in['provider'] ?? '');
        $pfields = $challenge === 'dns01' ? self::providerFields($provider) : [];
        if ($challenge === 'dns01' && $pfields === null) {
            $errors['provider'] = gettext('Select the DNS provider.');
        }
        $sleep = (string)($in['dns_sleep'] ?? '0');
        if ($challenge === 'dns01' && !preg_match('/^\d{1,5}$/', $sleep)) {
            $errors['dns_sleep'] = gettext('Enter a number of seconds (0: check public DNS).');
        }
        if (!empty($errors)) {
            return ['result' => 'failed', 'validations' => $errors];
        }

        $base = self::ensureBase($m, $s);
        $old = $cert !== null ? [
            'domains' => array_values(array_filter(array_merge([(string)$cert->name], explode(',', (string)$cert->altNames)))),
            'validation' => (string)$cert->validationMethod,
            'key' => (string)$cert->keyLength,
            'account' => (string)$cert->account,
        ] : null;
        $oldVal = $old !== null ? $m->getNodeByReference('validations.validation.' . $old['validation']) : null;
        $oldDns = $oldVal !== null && self::managed($oldVal) && (string)$oldVal->method === 'dns01' ? $old['validation'] : '';

        $prefixes = [];
        $valUuid = $base['http'];
        if ($challenge === 'dns01') {
            $val = $oldDns !== '' ? $m->getNodeByReference('validations.validation.' . $oldDns) : $m->validations->validation->Add();
            $valUuid = $val->getAttribute('uuid');
            $val->enabled = '1';
            $val->name = substr('DNS-01 ' . $provider . ' ' . $domains[0], 0, 255);
            $val->description = self::MARK;
            $val->method = 'dns01';
            $secrets = self::secretFields($provider);
            $creds = is_array($in['credentials'] ?? null) ? $in['credentials'] : [];
            $previousProvider = (string)$val->dns_service;
            $val->dns_service = $provider;
            $val->dns_sleep = $sleep;
            foreach ($pfields as $f) {
                $id = $f['id'];
                if (!isset($val->$id)) {
                    continue;
                }
                $value = (string)($creds[$id] ?? '');
                if (in_array($id, $secrets, true) && $value === '' && $previousProvider === $provider) {
                    continue; /* keep the stored secret */
                }
                $val->$id = $f['type'] === 'switch' ? ($value === '1' ? '1' : '0') : $value;
            }
            $prefixes['validations.validation.' . $valUuid . '.'] = '';
        }
        if ($cert === null) {
            $cert = $m->certificates->certificate->Add();
            $cert->enabled = '1';
        }
        $uuid = $cert->getAttribute('uuid');
        $cert->name = $domains[0];
        $cert->altNames = implode(',', array_slice($domains, 1));
        $cert->description = substr($name . ' | ' . self::MARK, 0, 255);
        $cert->account = $base['account'];
        $cert->validationMethod = $valUuid;
        $cert->keyLength = $keyType;
        $cert->autoRenewal = !empty($in['auto_renew']) && (string)$in['auto_renew'] !== '0' ? '1' : '0';
        /* the plugin's own interval (days after issue): kept in line with the window, the scheduler decides */
        $cert->renewInterval = (string)max(1, 90 - (int)(string)$s->acme->renew_days);
        $useGui = !empty($in['use_gui']) && (string)$in['use_gui'] !== '0';
        $actions = array_values(array_filter(explode(',', (string)$cert->restartActions), fn($a) => $a !== $base['gui_action']));
        if ($useGui) {
            $actions[] = $base['gui_action'];
        }
        $cert->restartActions = implode(',', $actions);
        $guiRef = (string)(Config::getInstance()->object()->system->webgui->{'ssl-certref'} ?? '');
        $inUse = (string)$cert->certRefId !== '' && (string)$cert->certRefId === $guiRef;
        $switchNow = false;
        if ($useGui && !$inUse) {
            /* switched by run() once issued, or right away by the caller when it is issued already */
            $s->acme->gui_cert = $uuid;
            $switchNow = (string)$cert->certRefId !== '';
        } elseif ((string)$s->acme->gui_cert === $uuid) {
            $s->acme->gui_cert = '';
        }
        $prefixes['certificates.certificate.' . $uuid . '.'] = '';
        $prefixes['accounts.account.' . $base['account'] . '.'] = 'email';

        $errors = self::messagesFor($m->performValidation(), $prefixes, [
            'name' => 'domains', 'altNames' => 'domains', 'keyLength' => 'key_type', 'account' => 'email',
            'validationMethod' => 'challenge', 'dns_service' => 'provider',
        ]);
        foreach ($s->performValidation() as $msg) {
            $errors[substr((string)$msg->getField(), strrpos((string)$msg->getField(), '.') + 1)] = (string)$msg->getMessage();
        }
        if (!empty($errors)) {
            return ['result' => 'failed', 'validations' => $errors];
        }
        /* the previous managed DNS-01 validation is not needed when the challenge changed to HTTP-01 */
        if ($oldDns !== '' && $oldDns !== $valUuid) {
            $m->validations->validation->del($oldDns);
        }
        $m->serializeToConfig(false, true);
        $s->serializeToConfig(false, true);
        Config::getInstance()->save();
        $backend = new Backend();
        if ($base['cron_removed']) {
            $backend->configdRun('cron restart');
        }
        /* the plugin's challenge responder (127.0.0.1 only) follows settings.enabled */
        $backend->configdRun('template reload OPNsense/AcmeClient');
        $backend->configdRun('acmeclient http-restart');
        $reissue = $old === null || $old['domains'] !== $domains || $old['validation'] !== $valUuid || $old['key'] !== $keyType ||
            $old['account'] !== $base['account'];
        return ['result' => 'saved', 'uuid' => $uuid, 'reissue' => $reissue, 'switch_gui' => $switchNow && !$reissue];
    }

    /**
     * Values for the edit dialog (secrets are never returned).
     */
    public static function get(string $uuid): ?array
    {
        if (!self::installed()) {
            return null;
        }
        $m = self::plugin();
        $c = $m->getNodeByReference('certificates.certificate.' . $uuid);
        if ($c === null) {
            return null;
        }
        $val = $m->getNodeByReference('validations.validation.' . (string)$c->validationMethod);
        $method = $val !== null ? (string)$val->method : 'http01';
        $provider = $method === 'dns01' ? (string)$val->dns_service : '';
        $creds = [];
        $secretSet = [];
        if ($provider !== '') {
            $secrets = self::secretFields($provider);
            foreach (self::providerFields($provider) ?? [] as $f) {
                $id = $f['id'];
                $value = isset($val->$id) ? (string)$val->$id : '';
                if (in_array($id, $secrets, true)) {
                    $secretSet[$id] = $value !== '';
                    $value = '';
                }
                $creds[$id] = $value;
            }
        }
        $s = new PolicyCert();
        $desc = (string)$c->description;
        $name = self::managed($c) ? trim(preg_replace('/\s*\|\s*' . preg_quote(self::MARK, '/') . '.*$/', '', $desc)) : $desc;
        return [
            'uuid' => $uuid,
            'managed' => self::managed($c),
            'name' => $name,
            'domains' => array_values(array_filter(array_merge([(string)$c->name], explode(',', (string)$c->altNames)))),
            'challenge' => in_array($method, ['http01', 'dns01'], true) ? $method : 'http01',
            'unsafe' => self::unsafeValidation($val),
            'provider' => $provider,
            'credentials' => $creds,
            'secret_set' => $secretSet,
            'dns_sleep' => $val !== null && $method === 'dns01' ? (string)$val->dns_sleep : '0',
            'key_type' => (string)$c->keyLength,
            'auto_renew' => (string)$c->autoRenewal,
            'use_gui' => (string)$s->acme->gui_cert === $uuid || ((string)$c->certRefId !== '' &&
                (string)(Config::getInstance()->object()->system->webgui->{'ssl-certref'} ?? '') === (string)$c->certRefId) ? '1' : '0',
            'gui_in_use' => (string)$c->certRefId !== '' &&
                (string)(Config::getInstance()->object()->system->webgui->{'ssl-certref'} ?? '') === (string)$c->certRefId,
            'cert_refid' => (string)$c->certRefId,
        ];
    }

    /**
     * Delete an ACME certificate: the plugin's files and object, its managed DNS-01 validation and the trust store
     * copy (unless a service still uses it, then nothing is deleted).
     * @return array result deleted|failed, message
     */
    public static function delete(string $uuid): array
    {
        if (!self::installed()) {
            return ['result' => 'failed', 'message' => gettext('The ACME client is not installed.')];
        }
        $m = self::plugin();
        $c = $m->getNodeByReference('certificates.certificate.' . $uuid);
        if ($c === null) {
            return ['result' => 'failed', 'message' => gettext('The certificate does not exist (anymore).')];
        }
        $refid = (string)$c->certRefId;
        if ($refid !== '' && class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index: GUI, DNS service, inspection profiles, VPN, users, issued certificates */
            $refs = \OPNsense\Policy\References::labels(\OPNsense\Policy\References::find('cert', $refid));
            if (!empty($refs)) {
                return ['result' => 'failed', 'references' => $refs, 'message' => sprintf(
                    gettext('The certificate is in use (%s). Select another certificate there first.'),
                    implode('; ', $refs)
                )];
            }
        }
        $used = $refid !== '' ? (self::usage()[$refid] ?? []) : [];
        if (!empty($used)) {
            return ['result' => 'failed', 'message' => sprintf(gettext('The certificate is in use (%s). Select another certificate there first.'),
                implode(', ', array_column($used, 1)))];
        }
        $run = self::running();
        if ($run !== null && ($run['uuid'] ?? '') === $uuid) {
            return ['result' => 'failed', 'message' => gettext('A request for this certificate is running, try again when it finished.')];
        }
        $backend = new Backend();
        /* acme.sh state and the plugin's files of the certificate (needs the object, so before deleting it) */
        $backend->configdpRun('acmeclient remove-cert', [$uuid]);

        Config::getInstance()->forceReload();
        $m = self::plugin();
        $c = $m->getNodeByReference('certificates.certificate.' . $uuid);
        if ($c !== null) {
            $valUuid = (string)$c->validationMethod;
            $val = $m->getNodeByReference('validations.validation.' . $valUuid);
            $m->certificates->certificate->del($uuid);
            if ($val !== null && self::managed($val) && (string)$val->method === 'dns01') {
                $m->validations->validation->del($valUuid);
            }
            $m->serializeToConfig(false, true);
        }
        $s = new PolicyCert();
        if ((string)$s->acme->gui_cert === $uuid) {
            $s->acme->gui_cert = '';
            $s->serializeToConfig(false, true);
        }
        if ($refid !== '' && class_exists('\OPNsense\Trust\Cert')) {
            $trust = new \OPNsense\Trust\Cert();
            foreach ($trust->cert->iterateItems() as $tuuid => $tc) {
                if ((string)$tc->refid === $refid) {
                    $trust->cert->del($tuuid);
                    $trust->serializeToConfig(false, true);
                    break;
                }
            }
        }
        Config::getInstance()->save();
        self::writeState(function ($st) use ($uuid) {
            unset($st['results'][$uuid]);
            return $st;
        });
        return ['result' => 'deleted'];
    }

    /** settings for the page (ACME settings slide-out) */
    public static function settings(): array
    {
        $s = new PolicyCert();
        $map = self::interfaceMap();
        $port = '43580';
        if (self::installed()) {
            $port = (string)self::plugin()->settings->challengePort;
        }
        return [
            'installed' => self::installed(),
            'interfaces' => self::interfaces($s),
            'interface_options' => array_map(fn($k, $v) => ['value' => $k, 'label' => $v[1]], array_keys($map), $map),
            'email' => (string)$s->acme->email,
            'ca' => (string)$s->acme->ca,
            'renew_days' => (string)$s->acme->renew_days,
            'key_type' => (string)$s->acme->key_type,
            'challenge_port' => $port,
        ];
    }

    /**
     * Fill the ACME settings model from posted values (interfaces, email, ca, renew_days, key_type) and validate.
     * @return array [PolicyCert model, errors field => message]
     */
    private static function settingsModel(array $post): array
    {
        $s = new PolicyCert();
        $errors = [];
        if (array_key_exists('interfaces', $post)) {
            $ifs = $post['interfaces'];
            $ifs = is_array($ifs) ? $ifs : explode(',', (string)$ifs);
            $ifs = array_values(array_filter(array_map('trim', $ifs), 'strlen'));
            $map = self::interfaceMap();
            foreach ($ifs as $if) {
                if (!isset($map[$if])) {
                    $errors['interfaces'] = gettext('Select configured interfaces.');
                }
            }
            $s->acme->interfaces = implode(',', $ifs);
        }
        foreach (['email', 'ca', 'renew_days', 'key_type'] as $f) {
            if (isset($post[$f])) {
                $s->acme->$f = trim((string)$post[$f]);
            }
        }
        foreach ($s->performValidation() as $msg) {
            $errors[substr((string)$msg->getField(), strrpos((string)$msg->getField(), '.') + 1)] = (string)$msg->getMessage();
        }
        return [$s, $errors];
    }

    /** @return array errors field => message of posted ACME settings (nothing is written) */
    public static function validateSettings(array $post): array
    {
        return self::settingsModel($post)[1];
    }

    /**
     * Save the ACME settings (System > Settings, section ACME / Let's Encrypt) and apply them to the ACME client:
     * accounts / validation of the managed objects, challenge responder, plugin cron.
     * @return array ['result' => 'saved'] or ['result' => 'failed', 'validations' => [field => message]]
     */
    public static function saveSettings(array $post): array
    {
        Config::getInstance()->lock();
        [$s, $errors] = self::settingsModel($post);
        if (!empty($errors)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $errors];
        }
        $cronRemoved = false;
        if (self::installed()) {
            $m = self::plugin();
            $base = self::ensureBase($m, $s);
            $cronRemoved = $base['cron_removed'];
            $m->serializeToConfig(false, true);
        }
        $s->serializeToConfig(false, true);
        Config::getInstance()->save();
        $backend = new Backend();
        if ($cronRemoved) {
            $backend->configdRun('cron restart');
        }
        if (self::installed()) {
            $backend->configdRun('template reload OPNsense/AcmeClient');
            $backend->configdRun('acmeclient http-restart');
        }
        return ['result' => 'saved'];
    }

    /* ---------------------------------------------------------------------------- runs (root only) */

    /** @return string pf rules of the HTTP-01 redirect for the ACME interfaces */
    public static function redirectRules(): string
    {
        $port = (int)(string)self::plugin()->settings->challengePort;
        $map = self::interfaceMap();
        /* the challenge responder only listens on ::1 when IPv6 is allowed (its template) */
        $v6 = (string)(Config::getInstance()->object()->system->ipv6allow ?? '') === '1';
        $lines = [];
        foreach (self::interfaces() as $ifkey) {
            $dev = $map[$ifkey][0] ?? '';
            if ($dev === '' || !preg_match('/^[a-z0-9_.]+$/i', $dev)) {
                continue;
            }
            $lines[] = sprintf('rdr pass on %s inet proto tcp from any to (%s) port 80 -> 127.0.0.1 port %d', $dev, $dev, $port);
            if ($v6) {
                $lines[] = sprintf('rdr pass on %s inet6 proto tcp from any to (%s) port 80 -> ::1 port %d', $dev, $dev, $port);
            }
        }
        return implode("\n", $lines) . (empty($lines) ? '' : "\n");
    }

    /** load the HTTP-01 redirect; @return string|null error */
    public static function arm(): ?string
    {
        $rules = self::redirectRules();
        if ($rules === '') {
            return gettext('No ACME interface is configured for HTTP-01.');
        }
        /* the anchor must be referenced by the main ruleset (registered by plugins.inc.d/policy_cert.inc) */
        exec('/sbin/pfctl -sn 2>/dev/null', $out);
        if (!preg_grep('/^rdr-anchor "' . self::ANCHOR . '"/', $out)) {
            (new Backend())->configdRun('filter reload');
            $out = [];
            exec('/sbin/pfctl -sn 2>/dev/null', $out);
            if (!preg_grep('/^rdr-anchor "' . self::ANCHOR . '"/', $out)) {
                return gettext('The firewall ruleset does not reference the ACME redirect yet (filter reload failed).');
            }
        }
        $file = '/tmp/' . self::ANCHOR . '.pf';
        file_put_contents($file, $rules);
        chmod($file, 0600);
        exec(sprintf('/sbin/pfctl -a %s -f %s 2>&1', escapeshellarg(self::ANCHOR), escapeshellarg($file)), $err, $rc);
        @unlink($file);
        if ($rc !== 0) {
            return 'pfctl: ' . implode(' ', array_slice($err, 0, 3));
        }
        syslog(LOG_NOTICE, 'policy_cert: HTTP-01 redirect armed: ' . trim(str_replace("\n", '; ', $rules)));
        return null;
    }

    public static function disarm(): void
    {
        exec(sprintf('/sbin/pfctl -a %s -F all 2>/dev/null', escapeshellarg(self::ANCHOR)));
        /* also drop the connections the redirect created (only those to the challenge responder, by state id) */
        $port = self::installed() ? (int)(string)self::plugin()->settings->challengePort : 0;
        $killed = 0;
        if ($port > 0) {
            exec('/sbin/pfctl -ss -vv 2>/dev/null', $out);
            $match = false;
            foreach ($out as $line) {
                if (preg_match('/^\S+ tcp /', $line)) {
                    $match = preg_match('/ (127\.0\.0\.1|::1|\[::1\])[:.\[]' . $port . '\]? \(/', $line) === 1;
                } elseif ($match && preg_match('/\bid: ([0-9a-f]+) creatorid: ([0-9a-f]+)/', $line, $m)) {
                    exec(sprintf('/sbin/pfctl -k id -k %s 2>/dev/null', escapeshellarg($m[1] . '/' . $m[2])));
                    $killed++;
                    $match = false;
                }
            }
        }
        syslog(LOG_NOTICE, "policy_cert: HTTP-01 redirect removed ({$killed} redirected connection(s) closed)");
    }

    /** @return bool redirect rules are loaded */
    public static function armed(): bool
    {
        exec(sprintf('/sbin/pfctl -a %s -sn 2>/dev/null', escapeshellarg(self::ANCHOR)), $out);
        return !empty(array_filter($out, fn($l) => strpos($l, 'rdr') === 0));
    }

    /**
     * readable reason of a failed run from the acme.sh / plugin log lines of that run
     * @param string[] $lines log lines
     */
    public static function errorFromLog(array $lines): string
    {
        $details = [];
        foreach ($lines as $line) {
            if (preg_match_all('/"detail"\s*:\s*"((?:[^"\\\\]|\\\\.)*)"/', $line, $mm)) {
                foreach ($mm[1] as $d) {
                    $d = stripcslashes($d);
                    if (!in_array($d, $details, true)) {
                        $details[] = $d;
                    }
                }
            }
        }
        if (!empty($details)) {
            return implode(' ', array_slice($details, -3));
        }
        $errors = [];
        foreach ($lines as $line) {
            $msg = preg_replace('/^.*?(acme\.sh|AcmeClient)(\[\d+\])?:\s*/', '', $line);
            if (preg_match('/no IP addresses found to setup port forward|shell command returned exit code|The shell command|domain validation failed \(|validation for certificate failed|Please add .--debug|How-to-debug/i', $msg)) {
                continue;
            }
            if (preg_match('/error|fail|invalid|timeout|refused|unauthorized|not found|NXDOMAIN|rate limit/i', $msg)) {
                $msg = preg_replace('/^\[[^\]]*\]\s*/', '', trim($msg));
                if (!in_array($msg, $errors, true)) {
                    $errors[] = $msg;
                }
            }
        }
        return implode(' ', array_slice($errors, -3));
    }

    /**
     * Issue / renew one certificate: arm the HTTP-01 redirect when needed, run the plugin's lecert.php, remove the
     * redirect, record the result, switch the GUI to it when that was asked for.
     * @param bool $force request even if not due (manual "Renew now", new certificates)
     * @param string $trigger manual | scheduled
     * @return array status ok|error|skipped|busy, message
     */
    public static function run(string $uuid, bool $force, string $trigger = 'manual'): array
    {
        if (!self::installed()) {
            return ['status' => 'error', 'message' => 'os-acme-client is not installed'];
        }
        $lock = fopen(self::LOCK_FILE, 'c');
        if (!$lock || !flock($lock, LOCK_EX | LOCK_NB)) {
            return ['status' => 'busy', 'message' => gettext('Another certificate request is running.')];
        }
        Config::getInstance()->forceReload();
        $m = self::plugin();
        $c = $m->getNodeByReference('certificates.certificate.' . $uuid);
        if ($c === null) {
            flock($lock, LOCK_UN);
            return ['status' => 'error', 'message' => gettext('The certificate does not exist (anymore).')];
        }
        $val = $m->getNodeByReference('validations.validation.' . (string)$c->validationMethod);
        $started = time();
        $record = function (array $result) use ($uuid, $started, $trigger) {
            self::writeState(function ($st) use ($uuid, $started, $trigger, $result) {
                $st['running'] = null;
                $st['results'][$uuid] = array_merge([
                    'time' => time(),
                    'started' => $started,
                    'trigger' => $trigger,
                ], $result, ['ok' => $result['status'] === 'ok']);
                return $st;
            });
            return $result;
        };
        if (self::unsafeValidation($val)) {
            flock($lock, LOCK_UN);
            return $record(['status' => 'error', 'message' => gettext('This certificate uses a validation with the ACME client\'s automatic port forward, which reloads the whole firewall ruleset. Edit the certificate here and select HTTP-01 (ACME interface) or DNS-01.')]);
        }
        $http = $val !== null && (string)$val->method === 'http01';
        self::writeState(function ($st) use ($uuid, $started, $trigger, $http) {
            $st['running'] = ['uuid' => $uuid, 'pid' => getmypid(), 'started' => $started, 'trigger' => $trigger,
                'step' => $http ? 'redirect' : 'validate'];
            return $st;
        });
        $logStart = [];
        clearstatcache();
        foreach (self::ACME_LOGS as $log) {
            $logStart[$log] = @filesize($log) ?: 0;
        }
        $before = ['status' => (int)(string)$c->statusCode, 'last' => (int)(string)$c->lastUpdate];
        $result = null;
        try {
            if ($http) {
                $backend = new Backend();
                $backend->configdRun('acmeclient http-start');
                $err = self::arm();
                if ($err !== null) {
                    $result = ['status' => 'error', 'message' => $err];
                }
            }
            if ($result === null) {
                self::writeState(function ($st) {
                    if (is_array($st['running'] ?? null)) {
                        $st['running']['step'] = 'validate';
                    }
                    return $st;
                });
                $cmd = sprintf('/usr/bin/timeout %d %s --mode issue --cert %s%s 2>&1', self::RUN_TIMEOUT, escapeshellarg(self::LECERT),
                    escapeshellarg($uuid), $force ? ' --force' : '');
                exec($cmd, $out, $rc);
                if ($rc === 124) {
                    $result = ['status' => 'error', 'message' => sprintf(gettext('The request did not finish within %d minutes.'), self::RUN_TIMEOUT / 60)];
                }
            }
        } finally {
            if ($http) {
                self::disarm();
            }
        }
        /* syslog writes asynchronously */
        usleep(800000);
        $lines = [];
        clearstatcache();
        foreach (self::ACME_LOGS as $log) {
            $fh = @fopen($log, 'r');
            if (!$fh) {
                continue;
            }
            if ((@filesize($log) ?: 0) >= $logStart[$log]) {
                fseek($fh, $logStart[$log]);
            }
            while (($line = fgets($fh)) !== false) {
                if (preg_match('/acme\.sh|AcmeClient/', $line)) {
                    $lines[] = rtrim(preg_replace('/^<\d+>\d+ (\S+) \S+ (\S+) \S+ - \[meta[^\]]*\] /', '$1 $2: ', $line));
                }
            }
            fclose($fh);
        }
        Config::getInstance()->forceReload();
        $m = self::plugin();
        $c = $m->getNodeByReference('certificates.certificate.' . $uuid);
        if ($result === null) {
            $status = $c !== null ? (int)(string)$c->statusCode : 0;
            $last = $c !== null ? (int)(string)$c->lastUpdate : 0;
            $skipped = preg_grep('/not due yet|issue\/renewal not required|renewal skipped/i', $lines);
            if ($status === 200 && $last >= $started) {
                $result = ['status' => 'ok', 'message' => gettext('Certificate issued and imported into the trust store.')];
            } elseif (!empty($skipped) && $status === $before['status']) {
                $result = ['status' => 'skipped', 'message' => gettext('Not due for renewal yet.')];
            } else {
                $reason = self::errorFromLog($lines);
                $result = ['status' => 'error', 'message' => $reason !== '' ? $reason : gettext('The request failed, see the ACME log.')];
            }
        }
        $result['log'] = array_slice(array_values(array_filter($lines, fn($l) => preg_match('/acme\.sh|AcmeClient/', $l))), -60);
        if ($result['status'] === 'ok' && $c !== null) {
            $s = new PolicyCert();
            if ((string)$s->acme->gui_cert === $uuid && (string)$c->certRefId !== '') {
                $gui = self::switchGui((string)$c->certRefId);
                $result['gui'] = $gui;
                if ($gui['status'] === 'ok') {
                    /* a one time switch: later renewals only reload the GUI (automation), never switch it back */
                    Config::getInstance()->forceReload();
                    $s = new PolicyCert();
                    $s->acme->gui_cert = '';
                    $s->serializeToConfig(false, true);
                    Config::getInstance()->save();
                    $result['message'] .= ' ' . gettext('The admin GUI uses it now.');
                } else {
                    $result['message'] .= ' ' . $gui['message'];
                }
            }
        }
        $record($result);
        flock($lock, LOCK_UN);
        return $result;
    }

    /**
     * Scheduled renewals (System > Updates): every enabled certificate with auto renewal whose renewal window
     * started. Certificates never issued are not requested here, failed ones are retried after RETRY_AFTER.
     * @return array status ok|error|skipped, message, renewed, failed
     */
    public static function renewDue(): array
    {
        if (!self::installed()) {
            return ['status' => 'skipped', 'message' => 'not installed'];
        }
        $st = self::state();
        $due = [];
        foreach (self::rows() as $row) {
            $a = $row['acme'];
            if ($a === null || !$a['enabled'] || !$a['auto_renew'] || empty($row['expires'])) {
                continue;
            }
            $start = $row['expires'] - self::window((int)$row['from'], (int)$row['expires'], (int)(string)(new PolicyCert())->acme->renew_days);
            $last = $st['results'][$a['uuid']] ?? null;
            if (time() >= $start && !($last && empty($last['ok']) && time() - (int)$last['time'] < self::RETRY_AFTER)) {
                $due[] = $a;
            }
        }
        $renewed = [];
        $failed = [];
        foreach ($due as $a) {
            $res = self::run($a['uuid'], true, 'scheduled');
            if ($res['status'] === 'ok') {
                $renewed[] = $a['domains'][0];
            } elseif ($res['status'] !== 'skipped') {
                $failed[] = $a['domains'][0] . ': ' . $res['message'];
            }
        }
        if (!empty($failed)) {
            return ['status' => 'error', 'message' => implode('; ', $failed), 'renewed' => $renewed, 'failed' => $failed];
        }
        return ['status' => 'ok', 'message' => empty($renewed) ? 'nothing due' : 'renewed: ' . implode(', ', $renewed), 'renewed' => $renewed];
    }

    /**
     * Point the web GUI at a trust store certificate and restart it (stock mechanism: webgui.ssl-certref and
     * "webgui restart"). Only a valid certificate with its private key is used; when the GUI does not listen
     * again afterwards the previous certificate is restored.
     * @return array status ok|error, message
     */
    public static function switchGui(string $refid): array
    {
        $cfgObj = Config::getInstance()->object();
        $node = null;
        foreach ($cfgObj->cert ?? [] as $cert) {
            if ((string)$cert->refid === $refid) {
                $node = $cert;
                break;
            }
        }
        if ($node === null || (string)$node->crt === '' || (string)$node->prv === '') {
            return ['status' => 'error', 'message' => gettext('The certificate or its private key is missing, the admin GUI keeps its certificate.')];
        }
        $crt = base64_decode((string)$node->crt);
        $prv = base64_decode((string)$node->prv);
        $x = @openssl_x509_parse($crt);
        if (!$x || (int)$x['validFrom_time_t'] > time() || (int)$x['validTo_time_t'] < time() + 3600 || !@openssl_x509_check_private_key($crt, $prv)) {
            return ['status' => 'error', 'message' => gettext('The certificate is not valid (expired, not yet valid or key mismatch), the admin GUI keeps its certificate.')];
        }
        $previous = (string)($cfgObj->system->webgui->{'ssl-certref'} ?? '');
        if ($previous === $refid) {
            (new Backend())->configdRun('webgui restart 2', true);
            return ['status' => 'ok', 'message' => ''];
        }
        if ((string)($cfgObj->system->webgui->protocol ?? '') !== 'https') {
            return ['status' => 'error', 'message' => gettext('The admin GUI does not use HTTPS.')];
        }
        $cfgObj->system->webgui->{'ssl-certref'} = $refid;
        Config::getInstance()->save();
        syslog(LOG_NOTICE, "policy_cert: admin GUI certificate changed from {$previous} to {$refid}");
        $ok = self::restartGuiAndCheck();
        if (!$ok && $previous !== '') {
            Config::getInstance()->forceReload();
            $cfgObj = Config::getInstance()->object();
            $cfgObj->system->webgui->{'ssl-certref'} = $previous;
            Config::getInstance()->save();
            syslog(LOG_ERR, "policy_cert: admin GUI did not come back with {$refid}, restored {$previous}");
            self::restartGuiAndCheck();
            return ['status' => 'error', 'message' => gettext('The admin GUI did not start with the new certificate, the previous one was restored.')];
        }
        return ['status' => 'ok', 'message' => ''];
    }

    private static function restartGuiAndCheck(): bool
    {
        $port = (string)(Config::getInstance()->object()->system->webgui->port ?? '') ?: '443';
        /* stock restart (2 s delay so a GUI request that asked for it can still answer) */
        (new Backend())->configdRun('webgui restart 2', true);
        sleep(4);
        for ($i = 0; $i < 20; $i++) {
            $out = [];
            exec('/usr/bin/sockstat -4 -6 -l -P tcp -p ' . escapeshellarg($port) . ' 2>/dev/null', $out);
            if (preg_grep('/lighttpd/', $out)) {
                return true;
            }
            sleep(1);
        }
        return false;
    }
}
