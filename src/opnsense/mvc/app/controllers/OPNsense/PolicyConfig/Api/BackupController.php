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

namespace OPNsense\PolicyConfig\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\ACL;
use OPNsense\Core\Backend;
use OPNsense\PolicyAdmin\Access;
use OPNsense\PolicyConfig\Backup;
use OPNsense\PolicyConfig\FactoryReset;

/**
 * System > Configuration > Backup & Restore (/ui/policy_config/backup)
 *
 *   get              GET   {areas: [{value, label}], providers: {id: {name, enabled, fields}}, hostname,
 *                          factory_lan}
 *   download         POST  {rrd, encrypt, password, password_confirm} => {result: ok, filename, content}
 *   restore          POST  multipart: file, password, areas (JSON list, empty: whole file), keep_console,
 *                          flush_history, reboot => {result: restored, reboot, mismatch} | {result: failed, ...}
 *   provider/<id>    POST  multipart: provider fields (files as uploads) => {result: saved, files} | errors
 *   factory_reset    POST  {mode: full|keep, hostname} => {result: reset, mode, address} | {result: failed, ...}
 *                          super_admin only; hostname must name this firewall (the confirmation of the page)
 */
class BackupController extends ApiControllerBase
{
    /**
     * JSON answer without the framework's HTML escaping (GUI clients get every array through htmlspecialchars):
     * the page inserts every value as text, configuration contents must arrive unchanged
     */
    private function rawJson(array $data)
    {
        $this->response->setContentType('application/json', 'UTF-8');
        $this->response->setContent($data, true);
        return null;
    }

    public function getAction()
    {
        $areas = [];
        foreach (Backup::areas() as $value => $label) {
            $areas[] = ['value' => (string)$value, 'label' => (string)$label];
        }
        [$lanAddr, $lanBits] = FactoryReset::factoryLan();
        return [
            'areas' => $areas,
            'providers' => Backup::providers(),
            'hostname' => FactoryReset::hostname(),
            'factory_lan' => $lanAddr . '/' . $lanBits,
        ];
    }

    public function downloadAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $encrypt = $this->request->getPost('encrypt') === '1';
        $password = (string)$this->request->getPost('password');
        if ($encrypt) {
            $validations = [];
            if ($password === '') {
                $validations['backup.password'] = gettext('Enter a password for the encryption.');
            } elseif ($password !== (string)$this->request->getPost('password_confirm')) {
                $validations['backup.password_confirm'] = gettext('The passwords do not match.');
            }
            if (!empty($validations)) {
                return ['result' => 'failed', 'validations' => $validations];
            }
        }
        $file = Backup::export($this->request->getPost('rrd') === '1', $encrypt ? $password : null);
        if ($file === null) {
            return ['result' => 'failed', 'message' => gettext('The configuration could not be encrypted.')];
        }
        return $this->rawJson(['result' => 'ok', 'filename' => $file[0], 'content' => $file[1]]);
    }

    public function restoreAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $upload = $_FILES['file'] ?? null;
        if (empty($upload) || !is_uploaded_file($upload['tmp_name'] ?? '')) {
            return ['result' => 'failed', 'validations' => ['restore.file' => gettext('Select a configuration file.')]];
        }
        $data = (string)file_get_contents($upload['tmp_name']);
        if ($data === '') {
            return ['result' => 'failed', 'validations' => ['restore.file' => gettext('The file is empty.')]];
        }
        if (Backup::isEncrypted($data)) {
            $password = (string)$this->request->getPost('password');
            if ($password === '') {
                return ['result' => 'failed', 'validations' => [
                    'restore.password' => gettext('The file is encrypted: enter its password.'),
                ]];
            }
            $data = (string)(new \OPNsense\Backup\Local())->decrypt($data, $password);
            if ($data === '') {
                return ['result' => 'failed', 'validations' => [
                    'restore.password' => gettext('The file could not be decrypted with this password.'),
                ]];
            }
        }
        if (!Backup::looksValid($data)) {
            return ['result' => 'failed', 'validations' => [
                'restore.file' => gettext('This is not a configuration file of this firewall type.'),
            ]];
        }
        $areas = json_decode((string)$this->request->getPost('areas'), true);
        $areas = is_array($areas) ? array_values(array_filter($areas, 'is_string')) : [];
        if (!empty($areas)) {
            $known = array_map('strval', array_keys(Backup::areas()));
            $unknown = array_diff($areas, $known);
            if (!empty($unknown)) {
                return ['result' => 'failed', 'validations' => ['restore.areas' => gettext('Unknown configuration area.')]];
            }
        }

        [$errors, $mismatch] = Backup::restore(
            $data,
            $areas,
            $this->request->getPost('keep_console') !== '0',
            $this->request->getPost('flush_history') === '1'
        );
        if (!empty($errors)) {
            return ['result' => 'failed', 'message' => implode(' ', $errors)];
        }
        /* missing interfaces: no reboot, the interfaces have to be assigned first (as the stock page) */
        $reboot = $this->request->getPost('reboot') === '1' && !$mismatch;
        if (empty($areas)) {
            Backup::restored($reboot);
        }
        if ($reboot) {
            (new Backend())->configdRun('system reboot', true);
        }
        return ['result' => 'restored', 'reboot' => $reboot, 'mismatch' => $mismatch];
    }

    public function providerAction($id = null)
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $providers = Backup::providers();
        if (!is_string($id) || !isset($providers[$id])) {
            return ['result' => 'failed', 'message' => gettext('Unknown backup provider.')];
        }
        $values = [];
        foreach ($providers[$id]['fields'] as $field) {
            $name = $field['name'];
            if ($field['type'] === 'file') {
                $upload = $_FILES[$name] ?? null;
                $values[$name] = !empty($upload) && is_uploaded_file($upload['tmp_name'] ?? '') ?
                    (string)file_get_contents($upload['tmp_name']) : '';
            } elseif ($this->request->hasPost($name)) {
                $values[$name] = (string)$this->request->getPost($name);
            }
        }
        [$errors, $files] = Backup::setupProvider($id, $values);
        if (!empty($errors)) {
            return ['result' => 'failed', 'message' => implode(' ', array_map('strval', $errors))];
        }
        return ['result' => 'saved', 'files' => $files];
    }

    /**
     * Factory reset (Restore tab): everything, or everything but network access. The page asks for the host name
     * of the firewall; the same check is made here, so a stray API call can not reset the firewall.
     */
    public function factoryResetAction()
    {
        if (!$this->request->isPost()) {
            return ['result' => 'failed'];
        }
        $this->throwReadOnly();
        $user = (string)$this->getUserName();
        $rec = Access::record($user);
        $super = $user === 'root' || ($rec !== null ? $rec['super'] : (new ACL())->hasPrivilege($user, 'page-all'));
        if (!$super) {
            throw new UserException(
                gettext('Only a super_admin administrator can reset the firewall to factory settings.'),
                gettext('Factory reset')
            );
        }
        $mode = (string)$this->request->getPost('mode');
        if (!in_array($mode, FactoryReset::MODES, true)) {
            return ['result' => 'failed', 'validations' => ['reset.mode' => gettext('Select what to reset.')]];
        }
        if (!FactoryReset::confirmed((string)$this->request->getPost('hostname'))) {
            return ['result' => 'failed', 'validations' => [
                'reset.hostname' => gettext('Enter the host name of this firewall to confirm.'),
            ]];
        }
        $this->getLogger('audit')->notice(sprintf(
            'factory reset (%s) started by %s from %s',
            $mode === 'full' ? 'reset everything' : 'keep network access',
            $user,
            $this->request->getClientAddress()
        ));
        if ($mode === 'full') {
            FactoryReset::full();
            [$lanAddr, $lanBits] = FactoryReset::factoryLan();
            return ['result' => 'reset', 'mode' => $mode, 'address' => $lanAddr];
        }
        $error = FactoryReset::keep();
        if ($error !== null) {
            return ['result' => 'failed', 'message' => $error];
        }
        return ['result' => 'reset', 'mode' => $mode, 'address' => ''];
    }
}
