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

namespace OPNsense\PolicyProxy\Api;

use OPNsense\Base\UserException;
use OPNsense\Core\Config;
use OPNsense\PolicyProxy\InspectionCa;
use OPNsense\PolicyProxy\SslCertChecks;

/**
 * Security Profiles: SSL/SSH Inspection (none / certificate inspection / full SSL inspection) and the inspection CA
 * @package OPNsense\PolicyProxy
 */
class SslController extends ProfileBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['ca'];

    protected static $internalModelName = 'ssl';

    protected function path(): string
    {
        return 'sslprofiles.ssl';
    }

    protected function listenerField(): string
    {
        return 'ssl';
    }

    protected function isReadOnly($node): bool
    {
        return !empty((string)$node->builtin);
    }

    protected function overlay(): array
    {
        /* copies of read-only profiles are editable */
        return ['builtin' => '0'];
    }

    /**
     * the profile plus its certificate checks ("cert_" fields, kept by the IPS module, see SslCertChecks)
     */
    public function getItemAction($uuid = null)
    {
        $result = parent::getItemAction($uuid);
        if (!empty($result[static::$internalModelName])) {
            $result[static::$internalModelName] = array_merge(
                $result[static::$internalModelName],
                SslCertChecks::record($uuid)
            );
        }
        return $result;
    }

    public function addItemAction()
    {
        return $this->saveWithChecks(null);
    }

    public function setItemAction($uuid)
    {
        return $this->saveWithChecks($uuid);
    }

    public function delItemAction($uuid)
    {
        $result = parent::delItemAction($uuid);
        if (($result['result'] ?? '') === 'deleted') {
            Config::getInstance()->lock();
            $removed = SslCertChecks::remove(explode(',', (string)$uuid));
            if (SslCertChecks::sync() || $removed) {
                Config::getInstance()->save();
            }
        }
        return $result;
    }

    /**
     * save the profile (base class), then its certificate checks; the checks are validated first
     */
    private function saveWithChecks($uuid)
    {
        $posted = is_array($_POST[static::$internalModelName] ?? null) ? $_POST[static::$internalModelName] : [];
        [$profile, $checks] = SslCertChecks::split($posted);
        $_POST[static::$internalModelName] = $profile;
        $messages = SslCertChecks::validate($checks);
        if (!empty($messages)) {
            $validations = [];
            foreach ($messages as $field => $msg) {
                $validations[static::$internalModelName . '.' . $field] = $msg;
            }
            return ['result' => 'failed', 'validations' => $validations];
        }
        $result = $uuid === null ? parent::addItemAction() : parent::setItemAction($uuid);
        if (($result['result'] ?? '') === 'saved') {
            Config::getInstance()->lock();
            if (SslCertChecks::sync($uuid ?? ($result['uuid'] ?? null), $checks)) {
                Config::getInstance()->save();
            }
        }
        return $result;
    }

    /**
     * @return array {plugin: CA info or null, options: [{value, label}] CAs with a private key}
     */
    public function caAction()
    {
        $mdl = $this->getModel();
        $plugin = InspectionCa::current($mdl);
        $options = [];
        foreach (InspectionCa::options() as $refid => $descr) {
            $options[] = ['value' => $refid, 'label' => $descr];
        }
        return [
            'plugin' => $plugin !== null ? array_merge(
                ['refid' => $plugin['refid'], 'descr' => $plugin['descr']],
                InspectionCa::info($plugin['crt'])
            ) : null,
            'options' => $options,
        ];
    }

    /**
     * create the plugin CA in the trust store (once)
     */
    public function generateCaAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        Config::getInstance()->lock();
        try {
            $ca = InspectionCa::create($this->getModel());
        } catch (\Exception $e) {
            throw new UserException($e->getMessage(), gettext('SSL/SSH Inspection'));
        }
        return ['status' => 'ok', 'refid' => $ca['refid'], 'descr' => $ca['descr']];
    }

    /**
     * CA certificate (PEM) for the clients' trust stores
     * @param string $refid CA reference, default the plugin CA
     */
    public function downloadCaAction($refid = '')
    {
        $refid = preg_match('/^[0-9a-f]{13}$/', (string)$refid) ? $refid : (string)$this->getModel()->general->ca;
        $ca = InspectionCa::byRef($refid);
        if ($ca === null) {
            $this->response->setStatusCode(404, 'Not Found');
            return ['status' => 'failed'];
        }
        $name = preg_replace('/[^A-Za-z0-9_.-]+/', '_', $ca['descr']) . '.crt';
        $this->response->setContentType('application/x-x509-ca-cert');
        $this->response->setHeader('Content-Disposition', 'attachment; filename="' . $name . '"');
        $this->response->setRawHeader('X-Content-Type-Options: nosniff');
        $this->response->setContent($ca['crt']);
        return null;
    }
}
