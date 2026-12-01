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

namespace OPNsense\PolicyCert\Api;

use OPNsense\Base\ApiControllerBase;
use OPNsense\Base\UserException;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\PolicyCert\Acme;
use OPNsense\PolicyCert\PolicyCert;
use OPNsense\PolicyCert\TrustStore;

/**
 * System > Certificates
 *   GET  list              rows (trust store certificates, CAs, pending ACME certificates), settings, running request
 *   GET  get/<uuid>        values of an ACME certificate for the edit dialog (no secrets)
 *   GET  providers         DNS-01 providers with their credential fields
 *   GET  settings          ACME settings; POST settings {acme: {interfaces, email, ca, renew_days, key_type}}
 *                          (edited in System > Settings, section ACME / Let's Encrypt)
 *   POST add               create an ACME certificate and request it ({certificate: {...}}, see Acme::save())
 *   POST set/<uuid>        update ({certificate: {...}, request: 1 to request it again})
 *   POST del/<uuid>        delete an ACME certificate
 *   POST renew/<uuid>      request / renew now (background)
 *   POST use_gui/<uuid>    admin GUI uses this certificate (now when issued, else as soon as it is)
 *   POST disarm            remove a left over HTTP-01 redirect
 * Trust store (CAs, certificates, signing requests, CRLs; creating / importing / signing / CRL editing / key
 * export use the stock API /api/trust/{ca,cert,crl,settings}):
 *   GET  details/<refid>   parsed details and openssl text dump (no private key)
 *   GET  download/<refid>/<crt|chain|csr|crl>   public PEM parts {filename, payload}
 *   GET  system_store      the operating system trust bundle, read only (not part of the list)
 *   POST set_name/<refid>  rename {name}
 *   POST remove/<refid>    delete, refused while referenced (Ref. column, shared index)
 * @package OPNsense\PolicyCert
 */
class CertificatesController extends ApiControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['providers', 'systemStore'];

    private function uuidOk($uuid): bool
    {
        return is_string($uuid) && preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/', $uuid) === 1;
    }

    private function requirePost(): void
    {
        if (!$this->request->isPost()) {
            throw new UserException(gettext('Use POST.'), gettext('Certificates'));
        }
    }

    private function status(): array
    {
        $st = Acme::state();
        $run = Acme::running($st);
        return [
            'running' => $run,
            'gui' => $st['gui'] ?? null,
        ];
    }

    public function listAction()
    {
        return array_merge([
            'rows' => Acme::rows(),
            'settings' => Acme::settings(),
            'gui_refid' => (string)(Config::getInstance()->object()->system->webgui->{'ssl-certref'} ?? ''),
        ], $this->status());
    }

    public function getAction($uuid = null)
    {
        if (!$this->uuidOk($uuid) || ($data = Acme::get($uuid)) === null) {
            return ['status' => 'error', 'message' => gettext('The certificate does not exist (anymore).')];
        }
        return ['status' => 'ok', 'certificate' => $data];
    }

    public function providersAction()
    {
        return ['providers' => Acme::installed() ? Acme::providers() : []];
    }

    public function settingsAction()
    {
        if (!$this->request->isPost()) {
            return ['acme' => Acme::settings()];
        }
        $post = $this->request->getPost('acme');
        /* the form lives in System > Settings (section ACME / Let's Encrypt); kept for API users */
        $res = Acme::saveSettings(is_array($post) ? $post : []);
        if (($res['result'] ?? '') !== 'saved') {
            return $res;
        }
        /* Local-In page: the implicit "ACME-HTTP-01" row follows the ACME interfaces */
        return ['result' => 'saved'];
    }

    private function saveCert(?string $uuid)
    {
        $this->requirePost();
        $post = $this->request->getPost('certificate');
        $res = Acme::save(is_array($post) ? $post : [], $uuid);
        if (($res['result'] ?? '') === 'saved') {
            $request = $uuid === null || (string)$this->request->getPost('request') === '1';
            if ($request) {
                (new Backend())->configdpRun('policy_cert issue', [$res['uuid']], true);
                $res['requested'] = true;
            } elseif (!empty($res['switch_gui'])) {
                (new Backend())->configdpRun('policy_cert gui', [$res['uuid']], true);
            }
        }
        return $res;
    }

    public function addAction()
    {
        return $this->saveCert(null);
    }

    public function setAction($uuid = null)
    {
        if (!$this->uuidOk($uuid)) {
            return ['result' => 'failed', 'validations' => ['domains' => gettext('The certificate does not exist (anymore).')]];
        }
        return $this->saveCert($uuid);
    }

    public function delAction($uuid = null)
    {
        $this->requirePost();
        if (!$this->uuidOk($uuid)) {
            return ['result' => 'failed', 'message' => gettext('The certificate does not exist (anymore).')];
        }
        return Acme::delete($uuid);
    }

    public function renewAction($uuid = null)
    {
        $this->requirePost();
        if (!$this->uuidOk($uuid) || Acme::get($uuid) === null) {
            return ['status' => 'error', 'message' => gettext('The certificate does not exist (anymore).')];
        }
        $run = Acme::running();
        if ($run !== null) {
            return ['status' => 'busy', 'message' => gettext('Another certificate request is running, try again when it finished.')];
        }
        (new Backend())->configdpRun('policy_cert issue', [$uuid], true);
        return ['status' => 'ok'];
    }

    public function useGuiAction($uuid = null)
    {
        $this->requirePost();
        $cert = $this->uuidOk($uuid) ? Acme::get($uuid) : null;
        if ($cert === null) {
            return ['status' => 'error', 'message' => gettext('The certificate does not exist (anymore).')];
        }
        $s = new PolicyCert();
        /* not issued yet: run() switches the GUI once it is (one time), issued: switched right away */
        $s->acme->gui_cert = $cert['cert_refid'] === '' ? $uuid : '';
        $m = Acme::plugin();
        $base = Acme::ensureBase($m, $s);
        $c = $m->getNodeByReference('certificates.certificate.' . $uuid);
        $actions = array_filter(explode(',', (string)$c->restartActions));
        if (!in_array($base['gui_action'], $actions, true)) {
            $actions[] = $base['gui_action'];
            $c->restartActions = implode(',', $actions);
        }
        $m->serializeToConfig(false, true);
        $s->serializeToConfig(false, true);
        Config::getInstance()->save();
        if ($cert['cert_refid'] === '') {
            return ['status' => 'pending', 'message' => gettext('The admin GUI switches to this certificate as soon as it is issued.')];
        }
        /* background: the GUI restarts (2 s delay), the previous certificate is restored if it does not come back */
        (new Backend())->configdpRun('policy_cert gui', [$uuid], true);
        return ['status' => 'ok', 'message' => gettext('The admin GUI restarts with this certificate, reload the page in a few seconds.')];
    }

    /* ---------------------------------------------------------------------------------- trust store */

    private function refidOk($refid): bool
    {
        return is_string($refid) && preg_match('/^[0-9a-f]{13}$/', $refid) === 1;
    }

    public function detailsAction($refid = null)
    {
        $data = $this->refidOk($refid) ? TrustStore::details($refid) : null;
        if ($data === null) {
            return ['status' => 'error', 'message' => gettext('The item does not exist (anymore).')];
        }
        return ['status' => 'ok', 'details' => $data];
    }

    /** read only: the operating system trust bundle (not part of the list) */
    public function systemStoreAction()
    {
        return ['status' => 'ok', 'rows' => TrustStore::systemStore()];
    }

    public function downloadAction($refid = null, $type = 'crt')
    {
        $type = in_array($type, ['crt', 'chain', 'csr', 'crl'], true) ? $type : 'crt';
        $data = $this->refidOk($refid) ? TrustStore::download($refid, $type) : null;
        if ($data === null) {
            return ['status' => 'error', 'message' => gettext('Nothing to download.')];
        }
        return ['status' => 'ok', 'filename' => $data[0], 'payload' => $data[1]];
    }

    public function setNameAction($refid = null)
    {
        $this->requirePost();
        if (!$this->refidOk($refid)) {
            return ['result' => 'failed', 'validations' => ['name' => gettext('The item does not exist (anymore).')]];
        }
        Config::getInstance()->lock();
        $error = TrustStore::rename($refid, (string)$this->request->getPost('name'));
        if ($error !== null) {
            Config::getInstance()->unlock();
            return ['result' => 'failed', 'validations' => ['name' => $error]];
        }
        Config::getInstance()->save();
        return ['result' => 'saved'];
    }

    public function removeAction($refid = null)
    {
        $this->requirePost();
        if (!$this->refidOk($refid)) {
            return ['result' => 'failed', 'message' => gettext('The item does not exist (anymore).')];
        }
        Config::getInstance()->lock();
        $res = TrustStore::remove($refid);
        if (($res['result'] ?? '') !== 'deleted') {
            Config::getInstance()->unlock();
            return $res;
        }
        Config::getInstance()->save();
        $backend = new Backend();
        if ($res['kind'] === 'ca') {
            $backend->configdRun('system trust configure', true);
        } elseif ($res['kind'] === 'crl') {
            $backend->configdRun('system trust crl', true);
        }
        return $res;
    }

    public function disarmAction()
    {
        $this->requirePost();
        return json_decode((string)(new Backend())->configdRun('policy_cert disarm'), true) ?: ['status' => 'error'];
    }
}
