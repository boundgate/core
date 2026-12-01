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

namespace OPNsense\PolicyRating\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyRating\PolicyRating;
use OPNsense\PolicyRating\Ratings;

/**
 * Security Profiles > Web Category Overrides (applied on save: ratings.json, then the flow-based web filters and
 * the DNS filter lists are rebuilt in the background; the proxy reads the file within seconds)
 *
 *   search_override / get_override / add_override / set_override / del_override / toggle_override
 *       add_override takes one or more URLs (override.url, one per line) and creates one entry per URL
 *   search_category / get_category / add_category / set_category / del_category / toggle_category
 *   categories            web categories (groups, list and local categories) for the category selects
 *   lookup?url=           current rating of a domain / URL (override and list categories)
 *   usage/<category>      profiles that act on a category (Ref.)
 *   apply (POST)          export and rebuild again
 */
class OverridesController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['categories'];

    use AutoApplyTrait;

    protected static $internalModelName = 'rating';
    protected static $internalModelClass = 'OPNsense\PolicyRating\PolicyRating';

    protected function autoApplyRun(): array
    {
        return self::applyNow();
    }

    public static function applyNow(): array
    {
        try {
            Ratings::reset();
            Ratings::export();
            $out = trim((string)(new Backend())->configdRun('policy_rating apply'));
            if (stripos($out, 'error') !== false) {
                return ['applied' => false, 'apply_error' => $out];
            }
            return ['applied' => true];
        } catch (\Throwable $e) {
            return ['applied' => false, 'apply_error' => $e->getMessage()];
        }
    }

    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        return array_merge(['status' => 'ok'], self::applyNow());
    }

    /* ------------------------------------------------------------------------------------- catalogue */

    private static function webCatalog(): array
    {
        try {
            return \OPNsense\PolicyProxy\Catalog::get();
        } catch (\Throwable $e) {
            return ['groups' => [], 'categories' => []];
        }
    }

    /**
     * @return array {groups: [{id, label}], categories: [{id, label, group, local, enabled}], database}
     */
    public function categoriesAction()
    {
        $catalog = self::webCatalog();
        $groups = $catalog['groups'] ?? [];
        if (!in_array('local', array_column($groups, 'id'), true)) {
            $groups[] = ['id' => 'local', 'label' => gettext('Local Categories')];
        }
        $installed = false;
        try {
            $installed = \OPNsense\PolicyProxy\Catalog::status()['installed'] ?? false;
        } catch (\Throwable $e) {
            $installed = false;
        }
        return ['groups' => $groups, 'categories' => array_values(array_map(fn($c) => [
            'id' => $c['id'], 'label' => $c['label'], 'group' => $c['group'], 'local' => !empty($c['local']),
            'enabled' => $c['enabled'] ?? true], $catalog['categories'] ?? [])), 'database' => $installed];
    }

    private static function labelsAndGroups(): array
    {
        $catalog = self::webCatalog();
        $groups = [];
        foreach ($catalog['groups'] ?? [] as $g) {
            $groups[$g['id']] = $g['label'];
        }
        $cats = [];
        foreach ($catalog['categories'] ?? [] as $c) {
            $cats[$c['id']] = ['label' => $c['label'], 'group' => $groups[$c['group']] ?? $c['group']];
        }
        return $cats;
    }

    /* ------------------------------------------------------------------------------------- overrides */

    private function originals(): array
    {
        $data = json_decode(trim((string)(new Backend())->configdRun('policy_rating original')), true);
        return is_array($data['original'] ?? null) ? $data['original'] : [];
    }

    public function searchOverrideAction()
    {
        $result = $this->searchBase('overrides.override', null, 'url');
        $cats = self::labelsAndGroups();
        $originals = $this->originals();
        $usage = [];
        $dnsMap = Ratings::dnsMap();
        foreach ($result['rows'] as &$row) {
            $cat = (string)$row['category'];
            $row['category_label'] = $cats[$cat]['label'] ?? $cat;
            $row['category_group'] = $cats[$cat]['group'] ?? '';
            $row['local'] = str_starts_with($cat, PolicyRating::LOCAL_PREFIX);
            $norm = PolicyRating::normalizeUrl((string)$row['url']);
            $orig = $originals[$norm[0] ?? (string)$row['url']] ?? null;
            $row['original'] = $orig !== null ? array_column($orig, 'label') : null;
            if (!isset($usage[$cat])) {
                $usage[$cat] = Ratings::usage($cat, $dnsMap);
            }
            $row['refs'] = count($usage[$cat]);
            $row['usage'] = $usage[$cat];
        }
        return $result;
    }

    public function getOverrideAction($uuid = null)
    {
        return $this->getBase('override', 'overrides.override', $uuid);
    }

    /**
     * one or more URLs (one per line, or a list): one override per URL, all or nothing
     */
    public function addOverrideAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $data = $this->request->getPost('override');
        if (!is_array($data)) {
            return ['result' => 'failed'];
        }
        $raw = $data['url'] ?? '';
        $urls = array_values(array_filter(array_map('trim', is_array($raw) ? $raw : preg_split('/[\r\n]+/', (string)$raw)), 'strlen'));
        if (empty($urls)) {
            return ['result' => 'failed', 'validations' => ['override.url' => gettext('Enter a domain or URL.')]];
        }
        if (count($urls) > 500) {
            return ['result' => 'failed', 'validations' => ['override.url' => gettext('At most 500 entries at once.')]];
        }
        Config::getInstance()->lock();
        $mdl = $this->getModel();
        $seen = [];
        $errors = [];
        $uuids = [];
        foreach ($urls as $url) {
            $norm = PolicyRating::normalizeUrl($url);
            if ($norm === null) {
                $errors[] = sprintf(gettext('%s: enter a domain (example.com), an address or a URL (example.com/path).'), $url);
                continue;
            }
            if (isset($seen[$norm[0]])) {
                continue;
            }
            $seen[$norm[0]] = true;
            $node = $mdl->overrides->override->Add();
            $node->setNodes([
                'enabled' => ($data['enabled'] ?? '1') === '0' ? '0' : '1',
                'url' => $norm[0], 'category' => (string)($data['category'] ?? ''), 'comment' => (string)($data['comment'] ?? ''),
            ]);
            $uuids[] = $node->getAttribute('uuid');
        }
        $validations = [];
        foreach ($mdl->performValidation() as $msg) {
            $field = $msg->getField();
            $key = 'override.' . substr($field, strrpos($field, '.') + 1);
            if ($key === 'override.url' && preg_match('/already has an override/', (string)$msg->getMessage())) {
                /* name the duplicate */
                $node = $mdl->getNodeByReference(substr($field, 0, strrpos($field, '.')));
                $errors[] = sprintf('%s: %s', $node !== null ? (string)$node->url : '', $msg->getMessage());
                continue;
            }
            $validations[$key] = isset($validations[$key]) ? $validations[$key] : $msg->getMessage();
        }
        if (!empty($errors)) {
            $validations['override.url'] = implode(' ', array_unique($errors));
        }
        if (!empty($validations)) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => $validations];
        }
        $this->save(false, true);
        return ['result' => 'saved', 'uuid' => $uuids[0] ?? '', 'uuids' => $uuids];
    }

    public function setOverrideAction($uuid)
    {
        $post = $this->request->getPost('override');
        if (is_array($post) && isset($post['url'])) {
            $url = is_array($post['url']) ? (string)($post['url'][0] ?? '') : trim(explode("\n", (string)$post['url'])[0]);
            $norm = PolicyRating::normalizeUrl($url);
            $post['url'] = $norm !== null ? $norm[0] : $url;
            $_POST['override'] = $post;
        }
        return $this->setBase('override', 'overrides.override', $uuid);
    }

    public function delOverrideAction($uuid)
    {
        return $this->delBase('overrides.override', $uuid);
    }

    public function toggleOverrideAction($uuid, $enabled = null)
    {
        return $this->toggleBase('overrides.override', $uuid, $enabled);
    }

    /* ------------------------------------------------------------------------------------- categories */

    public function searchCategoryAction()
    {
        $result = $this->searchBase('categories.category', null, 'name');
        $counts = Ratings::overrideCounts();
        $total = [];
        foreach ($this->getModel()->overrides->override->iterateItems() as $node) {
            $total[(string)$node->category] = ($total[(string)$node->category] ?? 0) + 1;
        }
        foreach ($result['rows'] as &$row) {
            $id = PolicyRating::LOCAL_PREFIX . (int)$row['number'];
            $row['id'] = $id;
            $row['overrides'] = $total[$id] ?? 0;
            $row['overrides_enabled'] = $counts[$id] ?? 0;
            $row['usage'] = Ratings::usage($id);
            $row['refs'] = count($row['usage']);
        }
        return $result;
    }

    public function getCategoryAction($uuid = null)
    {
        return $this->getBase('category', 'categories.category', $uuid);
    }

    public function addCategoryAction()
    {
        $post = $this->request->getPost('category');
        if (is_array($post)) {
            $number = $this->getModel()->nextNumber();
            if ($number === 0) {
                return ['result' => 'failed', 'validations' => ['category.name' => sprintf(gettext('At most %d local categories.'), PolicyRating::MAX_LOCAL)]];
            }
            $post['number'] = (string)$number;
            $_POST['category'] = $post;
        }
        return $this->addBase('category', 'categories.category');
    }

    public function setCategoryAction($uuid)
    {
        $post = $this->request->getPost('category');
        $node = $this->getModel()->getNodeByReference('categories.category.' . $uuid);
        if (is_array($post) && $node !== null) {
            /* the number never changes */
            $post['number'] = (string)$node->number;
            $_POST['category'] = $post;
        }
        return $this->setBase('category', 'categories.category', $uuid);
    }

    public function delCategoryAction($uuid)
    {
        $node = $this->getModel()->getNodeByReference('categories.category.' . $uuid);
        if ($node !== null) {
            $id = PolicyRating::LOCAL_PREFIX . (int)(string)$node->number;
            $used = 0;
            foreach ($this->getModel()->overrides->override->iterateItems() as $o) {
                $used += (string)$o->category === $id ? 1 : 0;
            }
            $profiles = Ratings::usage($id);
            if ($used > 0 || !empty($profiles)) {
                throw new UserException(sprintf(
                    gettext('%s is in use (%d override(s), %d profile(s)): re-rate its overrides and set the category to Allow in the profiles first.'),
                    (string)$node->name, $used, count($profiles)
                ), gettext('Local category in use'));
            }
        }
        return $this->delBase('categories.category', $uuid);
    }

    public function toggleCategoryAction($uuid, $enabled = null)
    {
        return $this->toggleBase('categories.category', $uuid, $enabled);
    }

    /* ------------------------------------------------------------------------------------- lookup */

    public function lookupAction()
    {
        $url = trim((string)$this->request->get('url'));
        $norm = PolicyRating::normalizeUrl($url);
        if ($norm === null) {
            return ['status' => 'failed', 'message' => gettext('Enter a domain (example.com), an address or a URL (example.com/path).')];
        }
        $data = json_decode(trim((string)(new Backend())->configdpRun('policy_rating lookup', [$norm[0]])), true);
        if (!is_array($data) || ($data['status'] ?? '') !== 'ok') {
            return ['status' => 'failed', 'message' => gettext('The lookup failed.')];
        }
        $data['url'] = $norm[0];
        return $data;
    }

    public function usageAction($category = '')
    {
        if (!preg_match('/^[a-z0-9_-]{1,64}$/', (string)$category)) {
            return ['status' => 'failed'];
        }
        return ['status' => 'ok', 'usage' => Ratings::usage((string)$category)];
    }
}
