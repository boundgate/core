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

namespace OPNsense\PolicyThreat;

use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Firewall\Alias;
use OPNsense\Firewall\Category;

/**
 * Publishes feeds and geography objects as firewall aliases:
 *  - enabled feed: urltable (text) or urljson alias "pol_rep_<name>", refreshed by the stock alias updater
 *  - enabled geography object: geoip alias "pol_geo_<name>" (IPv4 and IPv6)
 * Disabled or deleted objects lose their alias, unless a rule or policy still references it: then the alias
 * stays, disabled (empty table), so referencing rules keep loading and simply stop matching.
 * Aliases are "managed" when they carry the prefix and the marker in the description, others are never touched.
 *
 * Names: the stock alias name check rejects a leading "__" (reserved for internal aliases), so the
 * prefixes follow the policy module (pol_fqdn_) instead.
 * @package OPNsense\PolicyThreat
 */
class ManagedAliases
{
    public const FEED_PREFIX = 'pol_rep_';
    public const GEO_PREFIX = 'pol_geo_';
    public const MARKER = '(managed automatically)';
    public const CATEGORY = 'Policy & Objects';

    /**
     * @param \OPNsense\Base\FieldTypes\BaseField $alias alias node
     * @return bool alias is owned by this module
     */
    public static function isManaged($alias): bool
    {
        $name = (string)$alias->name;
        return (str_starts_with($name, self::FEED_PREFIX) || str_starts_with($name, self::GEO_PREFIX)) &&
            str_ends_with((string)$alias->description, self::MARKER);
    }

    /**
     * @param PolicyThreat $mdl
     * @return array alias name => alias fields, for every enabled feed and geography object
     */
    public static function wanted(PolicyThreat $mdl): array
    {
        $result = [];
        foreach ($mdl->feeds->feed->iterateItems() as $feed) {
            if (empty((string)$feed->enabled)) {
                continue;
            }
            [$urls, $format, $path_expression] = FeedCatalog::source($feed);
            $result[self::FEED_PREFIX . $feed->name] = [
                'type' => $format == 'json' ? 'urljson' : 'urltable',
                'content' => implode("\n", $urls),
                'path_expression' => $format == 'json' ? $path_expression : '',
                'updatefreq' => (string)$feed->updatefreq,
                'proto' => '',
                'description' => sprintf('Threat feed %s %s', $feed->name, self::MARKER),
            ];
        }
        foreach ($mdl->geo->set->iterateItems() as $set) {
            if (empty((string)$set->enabled)) {
                continue;
            }
            $result[self::GEO_PREFIX . $set->name] = [
                'type' => 'geoip',
                'content' => str_replace(',', "\n", (string)$set->countries),
                'path_expression' => '',
                'updatefreq' => '',
                'proto' => 'IPv4,IPv6',
                'description' => sprintf('Geography %s %s', $set->name, self::MARKER),
            ];
        }
        return $result;
    }

    /**
     * Where an alias is referenced: stock rules, NAT and nested aliases (Alias::whereUsed()) plus the
     * policy module, which the stock lookup does not know.
     * @param string $name alias name
     * @param Alias $aliases alias model
     * @return array descriptions of the referencing items
     */
    public static function references(string $name, Alias $aliases): array
    {
        $result = array_values($aliases->whereUsed($name));
        $sources = [
            ['OPNsense\Policy\Policy', 'policies.policy', gettext('Firewall policy %s')],
            ['OPNsense\Policy\CentralSnat', 'rules.rule', gettext('Central SNAT rule %s')],
        ];
        foreach ($sources as [$class, $path, $label]) {
            if (!class_exists($class)) {
                continue;
            }
            foreach ((new $class())->getNodeByReference($path)->iterateItems() as $rule) {
                foreach (['source', 'destination'] as $field) {
                    if (in_array($name, explode(',', (string)$rule->$field), true)) {
                        $result[] = sprintf($label, (string)$rule->name);
                        break;
                    }
                }
            }
        }
        return array_values(array_unique($result));
    }

    /**
     * Refuse to rename an object whose alias is still referenced: the references would keep pointing
     * at the old alias, which sync() then empties, so the referencing rules would silently stop matching.
     * @param string $prefix alias name prefix
     * @param \OPNsense\Base\FieldTypes\BaseField|null $node stored object (null when new)
     * @param mixed $data posted object fields
     * @throws UserException
     */
    public static function throwRenameInUse(string $prefix, $node, $data)
    {
        $name = is_array($data) ? ($data['name'] ?? null) : null;
        if ($node !== null && $name !== null && (string)$name !== (string)$node->name) {
            self::throwInUse($prefix . $node->name);
        }
    }

    /**
     * Refuse to delete an object whose alias is still referenced, deleting it would leave dangling references
     * @param string $name alias name
     * @throws UserException
     */
    public static function throwInUse(string $name)
    {
        if (class_exists('OPNsense\\Policy\\References')) {
            /* shared where-used index (policies, rules, groups, SD-WAN, routes, stock rules) */
            \OPNsense\Policy\References::throwInUse('address', $name, gettext('Item in use'), gettext('%1$s is still used by: %2$s'));
        }
        $references = self::references($name, new Alias());
        if (!empty($references)) {
            throw new UserException(
                sprintf(gettext('%s is still used by: %s'), $name, implode(', ', $references)),
                gettext('Item in use')
            );
        }
    }

    /**
     * uuid of the "Policy & Objects" alias category, created when missing
     * @return string
     */
    private static function categoryUuid(): string
    {
        $mdl = new Category();
        foreach ($mdl->categories->category->iterateItems() as $uuid => $category) {
            if ((string)$category->name == self::CATEGORY) {
                return $uuid;
            }
        }
        $node = $mdl->categories->category->Add();
        $node->name = self::CATEGORY;
        $errors = [];
        foreach ($mdl->performValidation() as $msg) {
            $errors[] = $msg->getMessage();
        }
        if (!empty($errors)) {
            throw new UserException(implode("\n", array_unique($errors)), gettext('Managed aliases'));
        }
        $mdl->serializeToConfig();
        return $node->getAttribute('uuid');
    }

    /**
     * Bring the managed aliases in line with the model. Only serializes to the in-memory config,
     * the caller's save() persists everything in one revision.
     * @param PolicyThreat $mdl
     * @throws UserException when an alias would be invalid
     */
    public static function sync(PolicyThreat $mdl)
    {
        $wanted = self::wanted($mdl);
        $aliases = new Alias();
        $category = null;
        $changed = false;
        $obsolete = [];

        foreach ($aliases->aliases->alias->iterateItems() as $uuid => $alias) {
            $name = (string)$alias->name;
            if (!self::isManaged($alias)) {
                continue;
            } elseif (isset($wanted[$name])) {
                foreach ($wanted[$name] + ['enabled' => '1'] as $field => $value) {
                    if ((string)$alias->$field !== $value) {
                        $alias->$field = $value;
                        $changed = true;
                    }
                }
                $categories = array_filter(explode(',', (string)$alias->categories));
                $category = $category ?? self::categoryUuid();
                if (!in_array($category, $categories, true)) {
                    $categories[] = $category;
                    $alias->categories = implode(',', $categories);
                    $changed = true;
                }
                unset($wanted[$name]);
            } elseif (!empty(self::references($name, $aliases))) {
                if ((string)$alias->enabled !== '0') {
                    $alias->enabled = '0';
                    $changed = true;
                }
            } else {
                $obsolete[] = $uuid;
            }
        }

        foreach ($obsolete as $uuid) {
            $aliases->aliases->alias->del($uuid);
            $changed = true;
        }

        foreach ($wanted as $name => $fields) {
            $category = $category ?? self::categoryUuid();
            $aliases->aliases->alias->Add()->setNodes($fields + [
                'enabled' => '1',
                'name' => $name,
                'categories' => $category,
            ]);
            $changed = true;
        }

        if (!$changed) {
            return;
        }
        /*
         * Validate what we wrote, except the category relation: its option cache may predate the
         * category created in this request.
         */
        $errors = [];
        foreach ($aliases->performValidation() as $msg) {
            if (!str_ends_with($msg->getField(), '.categories')) {
                $errors[] = $msg->getMessage();
            }
        }
        if (!empty($errors)) {
            throw new UserException(implode("\n", array_unique($errors)), gettext('Managed aliases'));
        }
        $aliases->serializeToConfig(false, true);
    }

    /**
     * Load the changed aliases into pf, like Firewall: Aliases "Apply" does
     * @return string status
     * @throws UserException when the alias updater reports errors (e.g. table-entries limit reached)
     */
    public static function apply(): string
    {
        $backend = new Backend();
        $backend->configdRun('filter reload skip_alias');
        $backend->configdRun('template reload OPNsense/Filter');
        $response = json_decode($backend->configdRun('filter refresh_aliases'), true);
        $backend->configdRun('cron restart', true);
        if (!empty($response['messages'])) {
            throw new UserException(implode("\n", $response['messages']), gettext('Managed aliases'));
        }
        return 'ok';
    }

    /**
     * @return array table statistics, see scripts/policy_threat/table_stats.py
     */
    public static function tableStats(): array
    {
        $stats = json_decode((new Backend())->configdRun('policy_threat table stats'), true);
        return is_array($stats) ? $stats : ['limit' => 0, 'used' => 0, 'tables' => []];
    }

    /**
     * Add the alias name and pf table state to search result rows.
     * @param array $rows searchBase() rows (with a "name" column)
     * @param string $prefix alias name prefix
     * @return array rows
     */
    public static function addTableState(array $rows, string $prefix): array
    {
        $stats = self::tableStats();
        foreach ($rows as &$row) {
            $row['alias'] = $prefix . $row['name'];
            $table = $stats['tables'][$row['alias']] ?? [];
            $row['loaded'] = $table['loaded'] ?? null;
            $row['planned'] = $table['planned'] ?? null;
            $row['updated'] = $table['updated'] ?? null;
            $row['limit'] = $stats['limit'];
            /* where used (shared index), the Ref. column */
            $row['ref'] = class_exists('OPNsense\\Policy\\References')
                ? \OPNsense\Policy\References::count('address', $row['alias']) : null;
        }
        return $rows;
    }
}
