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

namespace OPNsense\PolicyNet\Api;

use OPNsense\Base\ApiMutableModelControllerBase;
use OPNsense\Core\Backend;
use OPNsense\Core\Config;
use OPNsense\Policy\AutoApplyTrait;
use OPNsense\PolicyNet\DhcpSync;
use OPNsense\PolicyNet\DnsServer;
use OPNsense\PolicyNet\DnsSync;
use OPNsense\PolicyNet\DnsUpstream;

/**
 * DNS settings and the DNS service per interface, get / set use the dns section of the NetServices model.
 * Every saved change is applied (DHCP / DNS / devices together, see DhcpSync::apply()).
 * @package OPNsense\PolicyNet
 */
class DnsController extends ApiMutableModelControllerBase
{
    /* read only actions clients may POST (System > Administrators: other non-GET requests are writes) */
    public static $ospReadActions = ['dohAvailability', 'upstreamStatus'];

    use AutoApplyTrait;

    protected static $internalModelName = 'netservices';
    protected static $internalModelClass = 'OPNsense\PolicyNet\NetServices';

    /** the DNS filter assignments of the service list changed in this request (lists to rebuild) */
    private $dnsFilterChanged = false;

    /**
     * only expose the DNS settings, scopes are handled by the DHCP controller
     */
    protected function getModelNodes()
    {
        return ['dns' => $this->getModel()->dns->getNodes()];
    }

    /**
     * Only the dns section is applied: the inherited setter would accept the whole model including the DHCP
     * scopes, which need the separate DHCP privilege. The service list has its own actions.
     * @return array status / validation errors
     */
    public function setAction()
    {
        $result = ['result' => 'failed'];
        if ($this->request->isPost()) {
            Config::getInstance()->lock();
            $post = $this->request->getPost(static::$internalModelName);
            $dns = is_array($post) && is_array($post['dns'] ?? null) ? $post['dns'] : [];
            unset($dns['service'], $dns['interfaces']);
            $this->getModel()->dns->setNodes($dns);
            $result = $this->validate();
            if (empty($result['result'])) {
                return $this->save(false, true);
            }
        }
        return $result;
    }

    /**
     * DNS settings without the service list, flat below "settings" (DNS page editor)
     */
    public function getSettingsAction()
    {
        $nodes = $this->getModel()->dns->getNodes();
        unset($nodes['service'], $nodes['interfaces']);
        return ['settings' => $nodes];
    }

    public function setSettingsAction()
    {
        if (!$this->request->isPost() || !is_array($this->request->getPost('settings'))) {
            return ['result' => 'failed'];
        }
        Config::getInstance()->lock();
        $post = $this->request->getPost('settings');
        unset($post['service'], $post['interfaces']);
        $this->getModel()->dns->setNodes($post);
        $result = $this->validate();
        if (!empty($result['result'])) {
            Config::getInstance()->unlock();
            $validations = [];
            foreach ($result['validations'] ?? [] as $key => $msg) {
                $validations[preg_replace('/^netservices\.dns\./', 'settings.', $key)] = $msg;
            }
            return ['result' => 'failed', 'validations' => $validations];
        }
        return $this->save(false, true);
    }

    /**
     * write DHCP, DNS and devices into dnsmasq, Unbound and aliases and reconfigure them
     */
    public function applyAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $this->throwReadOnly();
        $result = DhcpSync::apply();
        if ($result['status'] == 'ok') {
            (new Backend())->configdRun('policy_net dns_upstream recheck', true);
        }
        return array_merge($result, $result['status'] == 'ok' ? ['applied' => true] :
            ['applied' => false, 'apply_error' => $result['status_msg'] ?? '']);
    }

    protected function autoApplyPattern(): string
    {
        return '/^(set|set_?settings|add_?service|set_?service|del_?service)$/i';
    }

    protected function autoApplyRun(): array
    {
        $result = DhcpSync::apply();
        if ($result['status'] != 'ok') {
            return ['applied' => false, 'apply_error' => (string)($result['status_msg'] ?? '')];
        }
        /* probe the (new) upstream servers / protocols now instead of at the next cron minute */
        (new Backend())->configdRun('policy_net dns_upstream recheck', true);
        if ($this->dnsFilterChanged) {
            /* DNS filter profile of an interface: rebuild the block lists in the background (may download) */
            (new Backend())->configdRun('policy_dns update', true);
        }
        return ['applied' => true, 'apply_warnings' => $result['warnings'] ?? []];
    }

    /**
     * keep the legacy interface list (port 53 interfaces) in step with the service list
     */
    private function syncInterfaces(): void
    {
        $mdl = $this->getModel();
        $mdl->dns->interfaces = implode(',', DnsServer::listenInterfaces(DnsServer::services($mdl)));
    }

    protected function setBaseHook($node)
    {
        $this->syncInterfaces();
        $this->dnsFilterChanged = DnsServer::syncDnsFilter($this->getModel()) || $this->dnsFilterChanged;
    }

    public function searchServiceAction()
    {
        $result = $this->searchBase(
            'dns.service',
            ['interface', 'mode', 'view', 'dns', 'dot', 'doh', 'dnsfilter_profile'],
            'interface'
        );
        $profiles = DnsServer::dnsFilterProfiles();
        foreach ($result['rows'] as &$row) {
            $profile = $profiles[$row['dnsfilter_profile'] ?? ''] ?? null;
            $row['dnsfilter_name'] = $profile !== null ? $profile['name'] : '';
            $row['dnsfilter_enabled'] = $profile !== null && $profile['enabled'] ? '1' : '0';
        }
        return $result;
    }

    public function getServiceAction($uuid = null)
    {
        return $this->getBase('service', 'dns.service', $uuid);
    }

    public function addServiceAction()
    {
        return $this->addBase('service', 'dns.service');
    }

    public function setServiceAction($uuid)
    {
        return $this->setBase('service', 'dns.service', $uuid);
    }

    public function delServiceAction($uuid)
    {
        $result = $this->delBase('dns.service', $uuid);
        if (($result['result'] ?? '') == 'deleted') {
            Config::getInstance()->lock();
            $this->syncInterfaces();
            $this->dnsFilterChanged = DnsServer::syncDnsFilter($this->getModel()) || $this->dnsFilterChanged;
            $this->save(false, true);
        }
        return $result;
    }

    /**
     * Facts for the DNS pages: system DNS servers, DoH port conflicts, DNS filter use, last apply status.
     */
    public function infoAction()
    {
        $cfg = Config::getInstance()->object();
        $servers = [];
        foreach ($cfg->system->dnsserver as $server) {
            if ((string)$server !== '') {
                $servers[] = (string)$server;
            }
        }
        $wan = [];
        foreach (glob('/var/etc/nameserver_*') ?: [] as $file) {
            foreach (preg_split('/\s+/', trim((string)@file_get_contents($file))) as $addr) {
                if ($addr !== '' && !in_array($addr, $wan, true)) {
                    $wan[] = $addr;
                }
            }
        }
        /* firewall policies with a DNS filter profile (their source addresses, on every DNS interface) */
        $filter = 0;
        foreach ($cfg->xpath('//OPNsense/PolicyDns/assignments/assignment') ?: [] as $item) {
            if ((string)$item->enabled === '1' && str_starts_with((string)$item->key, 'policy:')) {
                $filter++;
            }
        }
        $profiles = [];
        foreach (DnsServer::dnsFilterProfiles() as $uuid => $profile) {
            $profiles[] = ['uuid' => $uuid] + $profile;
        }
        usort($profiles, fn($a, $b) => strnatcasecmp($a['name'], $b['name']));
        $mdl = $this->getModel();
        return [
            'system_servers' => $servers,
            'override' => !empty((string)$cfg->system->dnsallowoverride),
            'wan_servers' => $wan,
            'local_domain' => DnsSync::localDomain($mdl),
            'dynamic_domains' => DnsServer::dynamicDomains($mdl),
            'conflicts' => DnsServer::portConflicts($mdl),
            'gui' => \OPNsense\Policy\ManagementListen::settings()['ports']['https'],
            'dot_port' => DnsServer::DOT_PORT,
            'doh_path' => DnsServer::DOH_PATH,
            'dnsfilter_assignments' => $filter,
            'dnsfilter_installed' => class_exists('OPNsense\\PolicyDns\\PolicyDns'),
            'dnsfilter_profiles' => $profiles,
            'has_cert' => !$mdl->dns->tls_cert->isEmpty(),
            'doh_port' => (string)$mdl->dns->doh_port,
            'status' => DnsServer::status(),
            'doh_clients' => DnsServer::dohAvailability($mdl),
            'upstream_doh_available' => DnsUpstream::dohAvailable(),
            'upstream_proxy_plugin' => DnsUpstream::proxyPluginInstalled(),
        ];
    }

    /**
     * DoH availability per interface for a DoH port that is not saved yet (DNS page, port field)
     */
    public function dohAvailabilityAction()
    {
        $port = (string)$this->request->get('port');
        $mdl = $this->getModel();
        return ['interfaces' => DnsServer::dohAvailability($mdl, ctype_digit($port) ? $port : null)];
    }

    /**
     * Upstream DNS status: probe results per server / protocol, the selection in use, recent events
     */
    public function upstreamStatusAction()
    {
        return DnsUpstream::status();
    }

    /**
     * Probe the upstream servers now and switch the protocol in use when needed
     */
    public function upstreamCheckAction()
    {
        if (!$this->request->isPost()) {
            return ['status' => 'failed'];
        }
        $result = json_decode((string)(new Backend())->configdRun('policy_net dns_upstream recheck'), true);
        return ['status' => ($result['status'] ?? '') == 'error' ? 'failed' : 'ok', 'result' => $result,
            'upstream' => DnsUpstream::status()];
    }
}
