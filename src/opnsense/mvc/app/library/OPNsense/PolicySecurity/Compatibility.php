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

namespace OPNsense\PolicySecurity;

/**
 * The security profile compatibility matrix: profile type x inspection mode (flow / proxy) x policy action
 * (accept / deny) -> allowed | limited | hidden, with the reason shown to the user.
 *
 * One source of truth for the policy editor (show / hide / grey out, via the JSON API) and for the policy
 * model validation (validateSelection()), so the API can never store a combination the GUI would hide.
 *
 *   allowed  offered without restriction
 *   limited  offered, the reason explains what this mode can not do (e.g. flow-based web filter: host names only)
 *   hidden   not offered in this mode / for this action, the reason says why (shown as help, never as an option)
 *
 * On top of the matrix every type needs its engine components (Engines): a type that is not hidden but whose
 * components are missing is offered greyed out with an install hint ("available": false).
 *
 * Pure logic: everything that depends on the box (installed engines, existing profiles) is passed in, see
 * Profiles::context() for the live values.
 * @package OPNsense\PolicySecurity
 */
class Compatibility
{
    public const MODES = ['flow', 'proxy'];
    public const ACTIONS = ['accept', 'deny'];

    public const ALLOWED = 'allowed';
    public const LIMITED = 'limited';
    public const HIDDEN = 'hidden';

    /**
     * Profile types in menu order (reference firewall: AntiVirus, Web Filter, DNS Filter, Application Control,
     * Intrusion Prevention, File Filter, SSL/SSH Inspection).
     *
     * Per type: label, field (suggested policy model field), page (GUI list of the profiles; resolveAll() /
     * describe() return '' while the page is not installed, see Engines::uiPage()) and per mode
     * state / reason / requires (engine components, see Engines). "variants" refine single profiles of a
     * type by the "variant" key the engine reports per profile (SSL/SSH: none, certificate or deep inspection),
     * a variant entry overrides state / reason / requires of the type for that profile. "with_ssl" refines a
     * type by the variant of the SSL/SSH inspection profile selected in the same policy (IPS in proxy mode:
     * deep inspection lets it see the decrypted traffic), see withSsl().
     * @return array
     */
    public static function types()
    {
        return [
            'antivirus' => [
                'label' => gettext('AntiVirus'),
                'field' => 'av_profile',
                'page' => '/ui/policy_proxy/antivirus',
                'modes' => [
                    'flow' => [
                        'state' => self::LIMITED,
                        'reason' => gettext('Flow-based: files of plain HTTP, FTP, SMTP and SMB transfers are blocked ' .
                            'by their SHA-256 hash (known malware list) as the last packet passes (FTP: only when the ' .
                            'data connection closes, the file has arrived); HTTPS is not ' .
                            'decrypted and passes unscanned, POP3 and IMAP are not inspected. The optional virus ' .
                            'scan runs after the transfer: it logs a detection (it can not block that transfer) and adds the ' .
                            'file\'s hash to the shared malware list, so the next transfer of the same file is blocked; ' .
                            'with "hold files until scanned" plain HTTP files are held until the scan is done and ' .
                            'blocked on the first transfer (adds a delay to every held file).'),
                        /* av_flow: reported by the IPS module (PolicyIps filerules.py) */
                        'requires' => ['ips', 'av_flow'],
                    ],
                    'proxy' => [
                        'state' => self::ALLOWED,
                        'reason' => gettext('Proxy-based: HTTP and HTTPS (with a deep inspection SSL/SSH profile) are ' .
                            'scanned by the proxy with the virus signatures and the shared malware hash list; FTP, ' .
                            'SMTP and SMB files are checked by their SHA-256 hash (malware hash list) by the IPS file ' .
                            'rules of the policy (FTP: the hash is only known when the data connection closes, the ' .
                            'file has arrived; logged and reset). POP3 and IMAP are not supported, encrypted variants ' .
                            '(FTPS, SMTPS, SMB encryption) are not inspected.'),
                        'requires' => ['proxy', 'antivirus'],
                    ],
                ],
            ],
            'webfilter' => [
                'label' => gettext('Web Filter'),
                'field' => 'webfilter_profile',
                'page' => '/ui/policy_proxy/webfilter',
                'modes' => [
                    'flow' => [
                        'state' => self::LIMITED,
                        'reason' => gettext('Flow-based: HTTPS is filtered by server name only (no paths) and ' .
                            'blocked with a connection reset, no block page; plain HTTP gets full URLs and a block ' .
                            'page. Warning and Authenticate categories are blocked, quotas do not apply, QUIC is ' .
                            'blocked (browsers fall back to TLS).'),
                        /* webfilter_flow: reported by the IPS module (PolicyIps webfilter.py) */
                        'requires' => ['ips', 'webfilter', 'webfilter_flow'],
                    ],
                    'proxy' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['proxy', 'webfilter'],
                    ],
                ],
            ],
            'dnsfilter' => [
                'label' => gettext('DNS Filter'),
                'field' => 'dnsfilter_profile',
                'page' => '/ui/policy_dns/profile',
                'modes' => [
                    'flow' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['dns'],
                    ],
                    'proxy' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['dns'],
                    ],
                ],
            ],
            'appcontrol' => [
                'label' => gettext('Application Control'),
                'field' => 'appcontrol_profile',
                'page' => '/ui/policy_appcontrol/profiles',
                'modes' => [
                    'flow' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['appcontrol', 'ips'],
                    ],
                    'proxy' => [
                        /*
                         * every HTTP transaction of the listener (decrypted HTTPS with deep inspection, plain HTTP) is
                         * replayed through the policy's inspection instance (inspection hop), the proxy's own
                         * connections and the non-web traffic are inspected as in flow mode
                         */
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['appcontrol', 'ips'],
                    ],
                ],
                'with_ssl' => [
                    'deep' => [
                        'proxy' => [
                            'state' => self::ALLOWED,
                            'reason' => gettext('Application Control also inspects the decrypted web traffic, a ' .
                                'blocked web application gets a block page.'),
                            'requires' => ['appcontrol', 'ips'],
                        ],
                    ],
                ],
            ],
            /* Geo Blocking (module PolicyGeo): pf country tables in front of the policy's own rules */
            'geoip' => [
                'label' => gettext('Geo Blocking'),
                'field' => 'geoip_profile',
                'page' => '/ui/policy_geo/profile',
                'modes' => [
                    'flow' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['geoip'],
                    ],
                    'proxy' => [
                        'state' => self::LIMITED,
                        'reason' => gettext('Proxy-based: web traffic redirected to the proxy is checked by its source ' .
                            'only, the destination check applies to the other services of the policy.'),
                        'requires' => ['geoip'],
                    ],
                ],
            ],
            'ips' => [
                'label' => gettext('IPS'),
                'field' => 'ips_profile',
                'page' => '/ui/policy_ips/ips',
                'modes' => [
                    'flow' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['ips'],
                    ],
                    'proxy' => [
                        /* same coverage as flow mode; with deep inspection it also sees the decrypted traffic */
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['ips'],
                    ],
                ],
                /* the state in proxy mode depends on the variant of the selected SSL/SSH inspection profile */
                'with_ssl' => [
                    'deep' => [
                        'proxy' => [
                            'state' => self::ALLOWED,
                            'reason' => gettext('IPS inspects the decrypted web traffic and the proxy\'s connections.'),
                            'requires' => ['ips'],
                        ],
                    ],
                ],
            ],
            'filefilter' => [
                'label' => gettext('File Filter'),
                'field' => 'filefilter_profile',
                'page' => '/ui/policy_proxy/filefilter',
                'modes' => [
                    'flow' => [
                        'state' => self::LIMITED,
                        'reason' => gettext('Flow-based: file types of plain HTTP, FTP, SMTP and SMB transfers ' .
                            '(identified by content); HTTPS is not decrypted and passes unfiltered. A blocked plain ' .
                            'HTTP download gets a block page when possible, otherwise the connection is reset.'),
                        'requires' => ['ips', 'filefilter', 'filefilter_flow'],
                    ],
                    'proxy' => [
                        'state' => self::ALLOWED,
                        'reason' => gettext('Proxy-based: HTTP and HTTPS downloads and uploads (HTTPS with a deep ' .
                            'inspection SSL/SSH profile) are filtered by the proxy with a block page; FTP, SMTP and SMB ' .
                            'rules are enforced by the IPS file rules of the policy (blocked transfers are reset). ' .
                            'POP3 and IMAP are not supported, encrypted variants (FTPS, SMTPS, SMB encryption) are not ' .
                            'inspected.'),
                        'requires' => ['proxy', 'filefilter'],
                    ],
                ],
            ],
            'ssl' => [
                'label' => gettext('SSL/SSH Inspection'),
                'field' => 'ssl_profile',
                'page' => '/ui/policy_proxy/ssl',
                'modes' => [
                    'flow' => [
                        'state' => self::LIMITED,
                        'reason' => gettext('Flow-based: certificate inspection only (server name and ' .
                            'certificate checks, no decryption). Deep inspection needs proxy-based inspection.'),
                        'requires' => ['ips'],
                    ],
                    'proxy' => [
                        'state' => self::ALLOWED,
                        'reason' => '',
                        'requires' => ['proxy'],
                    ],
                ],
                'variants' => [
                    'none' => [
                        'flow' => ['state' => self::ALLOWED, 'reason' => '', 'requires' => ['ips']],
                        'proxy' => ['state' => self::ALLOWED, 'reason' => '', 'requires' => ['proxy']],
                    ],
                    'certificate' => [
                        'flow' => ['state' => self::ALLOWED, 'reason' => '', 'requires' => ['ips']],
                        'proxy' => ['state' => self::ALLOWED, 'reason' => '', 'requires' => ['proxy']],
                    ],
                    'deep' => [
                        'flow' => [
                            'state' => self::HIDDEN,
                            'reason' => gettext('Deep inspection decrypts traffic and needs proxy-based inspection.'),
                            'requires' => [],
                        ],
                        'proxy' => ['state' => self::ALLOWED, 'reason' => '', 'requires' => ['proxy']],
                    ],
                ],
            ],
        ];
    }

    /**
     * Texts that belong to a mode / action rather than to a type.
     * @return array
     */
    public static function notes()
    {
        return [
            'deny' => gettext('Security profiles apply to accepted traffic only, a deny policy drops it before ' .
                'inspection.'),
            'flow' => gettext('Flow-based inspection checks packets as they pass, without proxying the ' .
                'connection. It is faster and uses less memory.'),
            'proxy' => gettext('Proxy-based inspection terminates web connections on the firewall to inspect ' .
                'their content, which enables the virus scan, full URL filtering, deep inspection and block pages.'),
            'proxy_nonweb' => gettext('Non-web services in a proxy-based policy fall back to flow-based ' .
                'inspection: IPS, Application Control and DNS Filter apply, AntiVirus, Web Filter and File ' .
                'Filter only apply to HTTP and HTTPS.'),
            'dns_overlap' => gettext('DNS Filter applies by the source addresses of the policy. When ' .
                'policies with different DNS filter profiles share a source, the strictest profile applies.'),
            'ips_shared' => gettext('All IPS profiles use the same signature set, a profile selects which ' .
                'traffic is inspected and how matches are handled.'),
        ];
    }

    /**
     * @param string $mode
     * @return bool
     */
    public static function isMode($mode)
    {
        return in_array($mode, self::MODES, true);
    }

    /**
     * @param string $action
     * @return bool
     */
    public static function isAction($action)
    {
        return in_array($action, self::ACTIONS, true);
    }

    /**
     * Raw matrix cell of a type (optionally refined by a profile variant), without engine availability.
     * @param string $type profile type
     * @param string $mode flow | proxy
     * @param string $action accept | deny
     * @param string|null $variant profile variant (e.g. "deep") or null for the type itself
     * @return array ['state', 'reason', 'requires' => [components]], hidden for unknown input
     */
    public static function cell($type, $mode, $action, $variant = null)
    {
        $types = self::types();
        if (!isset($types[$type])) {
            return ['state' => self::HIDDEN, 'reason' => gettext('Unknown security profile type.'), 'requires' => []];
        }
        if (!self::isMode($mode)) {
            return ['state' => self::HIDDEN, 'reason' => gettext('Unknown inspection mode.'), 'requires' => []];
        }
        if ($action === 'deny') {
            return ['state' => self::HIDDEN, 'reason' => self::notes()['deny'], 'requires' => []];
        }
        if (!self::isAction($action)) {
            return ['state' => self::HIDDEN, 'reason' => gettext('Unknown policy action.'), 'requires' => []];
        }
        $cell = $types[$type]['modes'][$mode];
        if ($variant !== null && $variant !== '' && isset($types[$type]['variants'][$variant][$mode])) {
            $cell = $types[$type]['variants'][$variant][$mode];
        }
        return $cell;
    }

    /**
     * Matrix cell combined with the engine components: adds "available" (offered and selectable) and,
     * when a required component is missing, its reason and install hint.
     * @param string $type
     * @param string $mode
     * @param string $action
     * @param array $engines component => ['available' => bool, 'reason' => string, 'install' => string]
     * @param string|null $variant
     * @return array ['state', 'reason', 'requires', 'available', 'unavailable_reason', 'install', 'planned']
     */
    public static function resolve($type, $mode, $action, array $engines, $variant = null)
    {
        $cell = self::cell($type, $mode, $action, $variant);
        $result = $cell + ['available' => false, 'unavailable_reason' => '', 'install' => '', 'planned' => false];
        if ($cell['state'] === self::HIDDEN) {
            return $result;
        }
        $result['available'] = true;
        foreach ($cell['requires'] as $component) {
            $status = $engines[$component] ?? null;
            if (empty($status['available'])) {
                $result['available'] = false;
                $result['unavailable_reason'] = !empty($status['reason']) ? $status['reason'] :
                    gettext('A required component is not installed.');
                $result['install'] = $status['install'] ?? '';
                $result['planned'] = !empty($status['planned']);
                break;
            }
        }
        return $result;
    }

    /**
     * Matrix for one mode / action, every type resolved against the engines (JSON for the policy editor).
     * @param string $mode
     * @param string $action
     * @param array $engines see resolve()
     * @return array type => resolve() + label, field, page ('' = no page installed), variants => [variant => resolve()]
     */
    public static function resolveAll($mode, $action, array $engines)
    {
        $result = [];
        foreach (self::types() as $type => $def) {
            $entry = ['label' => $def['label'], 'field' => $def['field'], 'page' => Engines::uiPage($def['page'])] +
                self::resolve($type, $mode, $action, $engines);
            foreach (array_keys($def['variants'] ?? []) as $variant) {
                $entry['variants'][$variant] = self::resolve($type, $mode, $action, $engines, $variant);
            }
            foreach ($def['with_ssl'] ?? [] as $variant => $cells) {
                if (isset($cells[$mode])) {
                    $entry['with_ssl'][$variant] = self::withSsl($type, $mode, $action, $engines, $variant);
                }
            }
            $result[$type] = $entry;
        }
        return $result;
    }

    /**
     * Matrix cell of a type refined by the variant of the selected SSL/SSH inspection profile ("with_ssl"),
     * combined with the engine components like resolve(); the plain cell when the variant does not refine it.
     * @return array see resolve()
     */
    public static function withSsl($type, $mode, $action, array $engines, $sslVariant)
    {
        $result = self::resolve($type, $mode, $action, $engines);
        $cell = self::types()[$type]['with_ssl'][(string)$sslVariant][$mode] ?? null;
        if ($cell === null || $result['state'] === self::HIDDEN) {
            return $result;
        }
        return array_merge($result, ['state' => $cell['state'], 'reason' => $cell['reason']]);
    }

    /**
     * Find a profile by uuid in a provider list.
     * @param array $rows normalized profile rows (Profiles::normalize())
     * @param string $uuid
     * @return array|null
     */
    private static function findProfile(array $rows, $uuid)
    {
        foreach ($rows as $row) {
            if (isset($row['uuid']) && (string)$row['uuid'] === (string)$uuid) {
                return $row;
            }
        }
        return null;
    }

    /**
     * Validate the security profiles of a policy, for the policy model (performValidation) and the API.
     *
     * @param string $mode flow | proxy (the policy's inspection mode)
     * @param string $action accept | deny (the policy's action)
     * @param array $selections type => profile uuid ('' or null = none), e.g. ['ips' => '...', 'ssl' => '...']
     * @param array $engines component status, see Engines::status()
     * @param array|null $profiles type => [normalized rows] or null to skip the existence check; a type that is
     *                             missing from the array (engine module not installed) can not be verified and
     *                             is reported as unavailable
     * @return array field => message; "mode" / "action" for invalid input, otherwise the profile type.
     *               Empty when the combination is valid.
     */
    public static function validateSelection($mode, $action, array $selections, array $engines, $profiles = null)
    {
        $errors = [];
        if (!self::isMode($mode)) {
            $errors['mode'] = gettext('Inspection mode must be flow-based or proxy-based.');
        }
        if (!self::isAction($action)) {
            $errors['action'] = gettext('Unknown policy action.');
        }
        if (!empty($errors)) {
            return $errors;
        }
        $types = self::types();
        foreach ($selections as $type => $uuid) {
            if ($uuid === null || $uuid === '' || $uuid === []) {
                continue;
            }
            if (!isset($types[$type])) {
                $errors[$type] = gettext('Unknown security profile type.');
                continue;
            }
            if (!is_string($uuid)) {
                $errors[$type] = gettext('Select a single profile.');
                continue;
            }
            $cell = self::resolve($type, $mode, $action, $engines);
            if ($cell['state'] === self::HIDDEN) {
                $errors[$type] = $cell['reason'];
                continue;
            }
            $variant = null;
            if (is_array($profiles)) {
                $row = isset($profiles[$type]) ? self::findProfile($profiles[$type], $uuid) : null;
                if (!isset($profiles[$type])) {
                    $errors[$type] = $cell['available'] ? gettext('This profile type is not installed.') :
                        $cell['unavailable_reason'];
                    continue;
                }
                if ($row === null) {
                    $errors[$type] = sprintf(gettext('%s profile not found.'), $types[$type]['label']);
                    continue;
                }
                if (!empty($row['modes']) && !in_array($mode, $row['modes'], true)) {
                    $errors[$type] = sprintf(
                        gettext('Profile "%s" can not be used with this inspection mode.'),
                        $row['name'] ?? $uuid
                    );
                    continue;
                }
                $variant = $row['variant'] ?? null;
                if ($variant !== null && $variant !== '') {
                    $cell = self::resolve($type, $mode, $action, $engines, $variant);
                    if ($cell['state'] === self::HIDDEN) {
                        $errors[$type] = $cell['reason'];
                        continue;
                    }
                }
                /* disabled profile or one its engine reports as not usable (greyed out in the editor) */
                if (isset($row['available']) && !$row['available']) {
                    $errors[$type] = $row['reason'] ?? gettext('This profile can not be used at the moment.');
                    continue;
                }
            }
            if (!$cell['available']) {
                $errors[$type] = $cell['unavailable_reason'];
            }
        }
        return $errors;
    }

    /**
     * Hints for a valid selection (shown in the editor, never blocking a save).
     * @param string $mode
     * @param string $action
     * @param array $selections type => uuid
     * @param array|null $profiles type => [normalized rows], used to find the SSL/SSH inspection variant
     * @return array list of messages
     */
    public static function warnings($mode, $action, array $selections, $profiles = null)
    {
        $warnings = [];
        if ($action !== 'accept' || !self::isMode($mode)) {
            return $warnings;
        }
        $selected = array_filter($selections, fn($uuid) => is_string($uuid) && $uuid !== '');
        if ($mode === 'flow' && (isset($selected['antivirus']) || isset($selected['filefilter']))) {
            $warnings[] = gettext('Flow-based inspection can not decrypt HTTPS: AntiVirus and File Filter only ' .
                'inspect plain HTTP, FTP, SMTP and SMB. Use proxy-based inspection with deep inspection for HTTPS.');
        }
        if ($mode === 'proxy' && (isset($selected['antivirus']) || isset($selected['webfilter']) ||
            isset($selected['filefilter']))) {
            $deep = false;
            if (isset($selected['ssl']) && is_array($profiles) && isset($profiles['ssl'])) {
                $row = self::findProfile($profiles['ssl'], $selected['ssl']);
                $deep = $row !== null && ($row['variant'] ?? '') === 'deep';
            }
            if (!$deep) {
                $warnings[] = gettext('Without a deep inspection SSL/SSH profile, HTTPS content is not ' .
                    'inspected: AntiVirus and File Filter check HTTP only and Web Filter sees host names only for HTTPS.');
            }
        }
        if ($mode === 'proxy' && !empty($selected)) {
            $warnings[] = self::notes()['proxy_nonweb'];
        }
        if (isset($selected['dnsfilter'])) {
            $warnings[] = self::notes()['dns_overlap'];
        }
        return $warnings;
    }

    /**
     * Static matrix for documentation / the overview page: every type x mode, plus deny.
     * @return array ['modes', 'actions', 'notes', 'types' => [type => [label, field, page, modes, variants]]]
     */
    public static function describe()
    {
        $types = [];
        foreach (self::types() as $type => $def) {
            $entry = ['label' => $def['label'], 'field' => $def['field'], 'page' => Engines::uiPage($def['page']),
                'modes' => []];
            foreach (self::MODES as $mode) {
                $entry['modes'][$mode] = $def['modes'][$mode];
            }
            $entry['modes']['deny'] = self::cell($type, 'flow', 'deny');
            if (!empty($def['variants'])) {
                $entry['variants'] = $def['variants'];
            }
            if (!empty($def['with_ssl'])) {
                $entry['with_ssl'] = $def['with_ssl'];
            }
            $types[$type] = $entry;
        }
        return [
            'modes' => self::MODES,
            'actions' => self::ACTIONS,
            'notes' => self::notes(),
            'types' => $types,
        ];
    }
}
