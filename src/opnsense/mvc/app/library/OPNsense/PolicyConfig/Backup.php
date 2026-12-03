<?php

/*
 * Copyright (C) 2026 Boundgate contributors
 * Copyright (C) 2015-2023 Franco Fichtner <franco@opnsense.org>
 * Copyright (C) 2014 Deciso B.V.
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

namespace OPNsense\PolicyConfig;

use OPNsense\Backup\BackupFactory;
use OPNsense\Backup\Local;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Core\Shell;

/**
 * System > Configuration: backup, restore and revisions on top of the stock mechanics (the same steps as the
 * stock backup page and the configuration history API): OPNsense\Backup\Local for the encryption, the legacy
 * write_config() / convert_config() for restores, Config::restoreBackup() for whole files and revisions,
 * /conf/backup for the revision files and the installed OPNsense\Backup providers for remote backups.
 */
class Backup
{
    private const BACKUP_DIR = '/conf/backup';

    /* console settings kept by "Keep the console settings" (stock list) */
    private const CONSOLE_FIELDS = [
        'usevirtualterminal', 'primaryconsole', 'secondaryconsole', 'serialspeed', 'serialusb', 'disableconsolemenu',
    ];

    /**
     * legacy configuration functions with a fresh global $config
     */
    private static function legacy(): void
    {
        global $config;
        require_once('config.inc');
        require_once('util.inc');
        require_once('interfaces.inc');
        require_once('console.inc');
        require_once('filter.inc');
        require_once('rrd.inc');
        require_once('system.inc');
        $config = parse_config();
    }

    /**
     * restore areas: section set => description (stock list: device sections plus every HA sync section)
     * @return array
     */
    public static function areas(): array
    {
        self::legacy();
        $areas = [
            'bridges' => gettext('Bridge Devices'),
            'gifs' => gettext('GIF Devices'),
            'interfaces' => gettext('Interfaces'),
            'laggs' => gettext('LAGG Devices'),
            'ppps' => gettext('Point-to-Point Devices'),
            'rrddata' => gettext('RRD Data'),
            'vlans' => gettext('VLAN Devices'),
            'wireless' => gettext('Wireless Devices'),
        ];
        foreach (plugins_xmlrpc_sync() as $area) {
            if (!empty($area['section'])) {
                $areas[$area['section']] = $area['description'];
            }
        }
        natcasesort($areas);
        return $areas;
    }

    /**
     * the running configuration as a file
     * @param bool $rrd include the RRD graph data
     * @param string|null $password encrypt with this password
     * @return array|null [filename, content], null when the encryption failed
     */
    public static function export(bool $rrd, ?string $password): ?array
    {
        $cnf = Config::getInstance()->object();
        $host = (string)$cnf->system->hostname . '.' . (string)$cnf->system->domain;
        $data = file_get_contents('/conf/config.xml');
        if ($rrd) {
            self::legacy();
            $data = str_replace('</opnsense>', rrd_export() . '</opnsense>', $data);
        }
        if ($password !== null && $password !== '') {
            $data = (new Local())->encrypt($data, $password);
            if (empty($data)) {
                return null;
            }
        }
        return ['config-' . $host . '-' . date('YmdHis') . '.xml', $data];
    }

    /**
     * @param string $data uploaded file
     * @return bool the file is an encrypted backup
     */
    public static function isEncrypted(string $data): bool
    {
        return strpos($data, '---- BEGIN config.xml ----') !== false;
    }

    /**
     * @param string $data uploaded (decrypted) file
     * @return bool looks like a configuration file
     */
    public static function looksValid(string $data): bool
    {
        $xml = @simplexml_load_string($data, 'SimpleXMLElement', LIBXML_NOERROR | LIBXML_ERR_NONE);
        return $xml !== false && $xml->getName() === 'opnsense';
    }

    /**
     * Restore a configuration file, as the stock backup page does.
     * @param string $data configuration (decrypted)
     * @param array $areas section sets to restore, empty: the whole file
     * @param bool $keepConsole keep the console settings of this firewall (whole file only)
     * @param bool $flushHistory remove the local revisions afterwards
     * @return array [errors[], interfaceMismatch]
     */
    public static function restore(string $data, array $areas, bool $keepConsole, bool $flushHistory): array
    {
        global $config;
        self::legacy();
        $errors = [];

        if (!empty($areas)) {
            $known = self::areas();
            $ret = self::restoreSections($areas, $data);
            if ($ret === false) {
                $errors[] = gettext('The selected configuration file could not be parsed.');
            } elseif (count($ret)) {
                $names = array_map(fn($a) => $known[$a] ?? $a, $ret);
                $errors[] = sprintf(
                    gettext('The file does not contain these areas, nothing was restored: %s.'),
                    implode(', ', $names)
                );
            } elseif (!empty($config['rrddata'])) {
                rrd_import();
                unset($config['rrddata']);
                write_config();
                convert_config();
            }
        } else {
            $csettings = [];
            foreach (self::CONSOLE_FIELDS as $field) {
                $csettings[$field] = $config['system'][$field] ?? null;
            }
            $tmp = tempnam('/var/lib/php/tmp', 'policyconfig-');
            file_put_contents($tmp, $data);
            $ok = Config::getInstance()->restoreBackup($tmp);
            @unlink($tmp);
            if (!$ok) {
                $errors[] = gettext('The configuration could not be restored.');
            } else {
                $config = parse_config();
                $flush = false;
                if ($keepConsole) {
                    foreach ($csettings as $field => $value) {
                        if ($value === null) {
                            unset($config['system'][$field]);
                        } else {
                            $config['system'][$field] = $value;
                        }
                    }
                    $flush = true;
                }
                if (!empty($config['rrddata'])) {
                    rrd_import();
                    unset($config['rrddata']);
                    $flush = true;
                }
                if ($flush) {
                    write_config();
                    convert_config();
                }
            }
        }

        $mismatch = false;
        if (empty($errors)) {
            $mismatch = is_interface_mismatch(false);
            if ($flushHistory) {
                (new Backend())->configdRun('system flush config_history');
                write_config('System restore flushed local history');
            }
        }
        return [$errors, $mismatch];
    }

    /**
     * Restore section sets of a configuration file (the stock backup page's restore_config_section()).
     * @param array $section_sets section sets ("a,b.c")
     * @param string $new_contents configuration
     * @return array|false the sets that were not found, false when the file can not be parsed
     */
    private static function restoreSections(array $section_sets, string $new_contents)
    {
        global $config;

        $tmpxml = tempnam('/var/lib/php/tmp', 'policyconfig-');
        $xml = null;
        try {
            file_put_contents($tmpxml, $new_contents);
            $xml = load_config_from_file($tmpxml);
        } catch (\Exception $e) {
            $xml = null;
        }
        @unlink($tmpxml);
        if (!is_array($xml)) {
            return false;
        }

        $restored = [];
        $failed = [];
        foreach ($section_sets as $section_set) {
            $sections = explode(',', $section_set);
            $found = [];

            /* the sections of the set the file has */
            foreach ($sections as $section) {
                $new = &$xml;
                $path = explode('.', $section);
                $target = array_pop($path);
                foreach ($path as $node) {
                    if (!isset($new[$node])) {
                        continue 2;
                    }
                    $new = &$new[$node];
                }
                if (isset($new[$target])) {
                    $found[] = $section;
                }
                unset($new);
            }

            /* none: keep the current configuration, the import fails */
            if (!count($found)) {
                $failed[] = $section_set;
                continue;
            }

            /* sections of the set the file lacks are removed (forces a migration) */
            foreach (array_diff($sections, $found) as $section) {
                $old = &$config;
                $path = explode('.', $section);
                $target = array_pop($path);
                foreach ($path as $node) {
                    if (!isset($old[$node])) {
                        continue 2;
                    }
                    $old = &$old[$node];
                }
                if (isset($old[$target])) {
                    unset($old[$target]);
                    $restored[] = $section;
                }
                unset($old);
            }

            /* import the sections found */
            foreach ($found as $section) {
                $old = &$config;
                $new = &$xml;
                $path = explode('.', $section);
                $target = array_pop($path);
                foreach ($path as $node) {
                    if (!isset($new[$node])) {
                        continue 2;
                    }
                    $new = &$new[$node];
                    if (!isset($old[$node])) {
                        $old[$node] = [];
                    }
                    $old = &$old[$node];
                }
                if (isset($new[$target])) {
                    $old[$target] = $new[$target];
                    $restored[] = $section;
                }
                unset($old, $new);
            }
        }

        if (count($restored) && !count($failed)) {
            write_config(sprintf('Restored sections (%s) of config file', implode(',', $restored)));
            convert_config();
        }
        return $failed;
    }

    /* ------------------------------------------------------------------------------------------------------ */
    /* revisions                                                                                              */
    /* ------------------------------------------------------------------------------------------------------ */

    /**
     * @return array revisions, newest first: [id, time, username, description, size, version, current]
     */
    public static function revisions(): array
    {
        $current = @simplexml_load_file('/conf/config.xml', 'SimpleXMLElement', LIBXML_NOERROR | LIBXML_ERR_NONE);
        $currentTime = $current !== false && isset($current->revision) ? (string)$current->revision->time : '';
        $currentHash = @md5_file('/conf/config.xml');
        $items = [];
        $currentSeen = false;
        foreach (Config::getInstance()->getBackups(true) as $filename => $info) {
            $isCurrent = false;
            if (!$currentSeen && (string)($info['time'] ?? '') === $currentTime && @md5_file($filename) === $currentHash) {
                $isCurrent = $currentSeen = true;
            }
            $items[] = [
                'id' => basename($filename),
                'time' => (string)($info['time'] ?? ''),
                'time_iso' => !empty($info['time']) ? date('c', (int)$info['time']) : '',
                'username' => (string)($info['username'] ?? ''),
                'description' => (string)($info['description'] ?? ''),
                'size' => (int)($info['filesize'] ?? 0),
                'version' => (string)($info['version'] ?? ''),
                'current' => $isCurrent,
            ];
        }
        return $items;
    }

    /**
     * @param string $id revision file name, or "current" for the running configuration
     * @return string|null path of the file
     */
    public static function revisionFile(string $id): ?string
    {
        if ($id === 'current') {
            return '/conf/config.xml';
        }
        if (!preg_match('/^config-[0-9]+(\.[0-9]+)?\.xml$/', $id)) {
            return null;
        }
        $file = self::BACKUP_DIR . '/' . $id;
        return is_file($file) ? $file : null;
    }

    /**
     * unified diff from $old to $new
     * @return array lines
     */
    public static function diff(string $old, string $new): array
    {
        $out = Shell::shell_safe('/usr/bin/diff -u %s %s', [$old, $new], true);
        return is_array($out) ? $out : [];
    }

    /**
     * The whole configuration was replaced (restore of a whole file, revision revert): its Local-In becomes the
     * confirmed one, so the confirmed policies of the former configuration can not lock out the management
     * access it grants, and stock rules not taken over yet are taken over (scripts/policy/config_restored.sh).
     * Before a reboot only the Local-In part runs (the first boot does the takeover), else all of it in the
     * background.
     * @param bool $reboot the system restarts right away
     */
    public static function restored(bool $reboot): void
    {
        if ($reboot) {
            (new Backend())->configdRun('policy config.restored reboot');
        } else {
            (new Backend())->configdRun('policy config.restored apply', true);
        }
    }

    /**
     * revert to a revision (the running configuration is replaced; services follow on the next apply or reboot)
     * @return bool
     */
    public static function revert(string $file): bool
    {
        $cnf = Config::getInstance();
        if (!$cnf->restoreBackup($file)) {
            return false;
        }
        $cnf->save();
        return true;
    }

    /* ------------------------------------------------------------------------------------------------------ */
    /* remote backup providers (plugins such as os-git-backup or os-nextcloud-backup)                         */
    /* ------------------------------------------------------------------------------------------------------ */

    /**
     * @return array providers: id => [name, fields[]]
     */
    public static function providers(): array
    {
        $result = [];
        foreach ((new BackupFactory())->listProviders() as $id => $provider) {
            $fields = [];
            foreach ($provider['handle']->getConfigurationFields() as $field) {
                $type = $field['type'] ?? 'text';
                $value = $field['value'] ?? '';
                if (in_array($type, ['password', 'passwordarea']) && $value !== '' && $value !== null) {
                    /* secrets never leave the firewall: an empty field keeps the stored value */
                    $value = '';
                    $field['stored'] = true;
                }
                $fields[] = [
                    'name' => (string)$field['name'],
                    'type' => $type,
                    'label' => (string)($field['label'] ?? $field['name']),
                    'help' => strip_tags((string)($field['help'] ?? '')),
                    'value' => is_scalar($value) ? (string)$value : '',
                    'stored' => !empty($field['stored']),
                    'options' => $field['options'] ?? null,
                ];
            }
            $result[$id] = ['name' => $provider['handle']->getName(), 'enabled' => (bool)$provider['handle']->isEnabled(), 'fields' => $fields];
        }
        return $result;
    }

    /**
     * Save a provider's settings and run a backup when it is enabled (the stock "Setup/Test" button).
     * @param string $id provider class name
     * @param array $values field name => value; files as their contents
     * @return array [errors[], files[]|null]
     */
    public static function setupProvider(string $id, array $values): array
    {
        $provider = (new BackupFactory())->getProvider($id);
        if ($provider === null) {
            return [[gettext('Unknown backup provider.')], null];
        }
        $set = [];
        foreach ($provider['handle']->getConfigurationFields() as $field) {
            $name = $field['name'];
            $type = $field['type'] ?? 'text';
            if (!array_key_exists($name, $values) || (in_array($type, ['password', 'passwordarea', 'file']) && ($values[$name] === '' || $values[$name] === null))) {
                /* not sent, or a secret / file left empty: keep the stored value */
                $set[$name] = $type === 'file' ? null : ($field['value'] ?? '');
            } else {
                $set[$name] = $values[$name];
            }
        }
        $errors = $provider['handle']->setConfiguration($set);
        if (!empty($errors)) {
            return [array_values((array)$errors), null];
        }
        $files = null;
        if ($provider['handle']->isEnabled()) {
            try {
                $files = $provider['handle']->backup();
            } catch (\Exception $e) {
                return [[$e->getMessage()], null];
            }
        }
        (new Backend())->configdRun('cron restart');
        return [[], $files === null ? null : array_values((array)$files)];
    }
}
