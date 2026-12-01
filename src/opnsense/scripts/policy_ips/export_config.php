#!/usr/local/bin/php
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

/*
 * Export the profiles and instances of //OPNsense/PolicyIps to /usr/local/etc/policy_ips/config.json,
 * the input of configure.py. $HOME_NET defaults to the networks of all internal interfaces.
 */

require_once('config.inc');
require_once('util.inc');
require_once('interfaces.inc');
require_once('script/load_phalcon.php');

use OPNsense\PolicyIps\Engine;
use OPNsense\PolicyIps\PolicyIps;

function policy_ips_home_net()
{
    global $config;
    $nets = [];
    $details = legacy_interfaces_details();
    foreach ($config['interfaces'] ?? [] as $ifname => $ifcfg) {
        if (!is_array($ifcfg) || empty($ifcfg['enable']) || empty($ifcfg['if'])) {
            continue;
        }
        /* interfaces with an upstream gateway or a dynamic WAN type face the outside */
        $external = !empty($ifcfg['gateway']) || !empty($ifcfg['gatewayv6']) ||
            in_array($ifcfg['ipaddr'] ?? '', ['dhcp', 'pppoe', 'pptp', 'l2tp', 'ppp'], true) ||
            in_array($ifcfg['ipaddrv6'] ?? '', ['dhcp6', 'slaac', '6rd', '6to4', 'pppoe'], true);
        if ($external) {
            continue;
        }
        foreach (['ipv4', 'ipv6'] as $family) {
            foreach ($details[$ifcfg['if']][$family] ?? [] as $addr) {
                if (!empty($addr['link-local']) || empty($addr['ipaddr']) || !isset($addr['subnetbits'])) {
                    continue;
                }
                $net = $family == 'ipv4' ? gen_subnet($addr['ipaddr'], $addr['subnetbits']) :
                    gen_subnetv6($addr['ipaddr'], $addr['subnetbits']);
                if (!empty($net)) {
                    $nets[] = "{$net}/{$addr['subnetbits']}";
                }
            }
        }
    }
    return array_values(array_unique($nets));
}

/**
 * @return array host entries (/32, /128) of the firewall's own addresses, link-local excluded
 */
function policy_ips_own_addresses()
{
    $result = [];
    foreach (legacy_interfaces_details() as $ifname => $details) {
        /* loopback and the internal devices of the security engines (osp*, e.g. the inspection hop) */
        if ($ifname === 'lo0' || strpos($ifname, 'osp') === 0) {
            continue;
        }
        foreach (['ipv4' => 32, 'ipv6' => 128] as $family => $bits) {
            foreach ($details[$family] ?? [] as $addr) {
                if (!empty($addr['link-local']) || empty($addr['ipaddr'])) {
                    continue;
                }
                $result[] = "{$addr['ipaddr']}/{$bits}";
            }
        }
    }
    return array_values(array_unique($result));
}

function policy_ips_list($value)
{
    return array_values(array_filter(array_map('trim', explode(',', strtolower((string)$value))), 'strlen'));
}

$mdl = new PolicyIps();
$result = [
    'general' => ['detect_profile' => (string)$mdl->general->detect_profile],
    'home_net' => [],
    'ips' => [],
    'cert' => [],
    'app' => [],
    'webfilter' => [],
    'av' => [],
    'filefilter' => [],
    'instances' => [],
];
$home_net = array_values(array_filter(explode(',', (string)$mdl->general->home_net)));
$result['home_net'] = !empty($home_net) ? $home_net : policy_ips_home_net();
if (empty($result['home_net'])) {
    $result['home_net'] = ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'];
}

/*
 * IPS on proxied traffic (proxy-based policies): the proxy connects from the firewall's own addresses and the
 * inspection hop replays decrypted traffic from the hop client to the hop sink (PolicyProxy ProxyConfig). The
 * signatures have to see these like the clients they act for: own addresses and the hop client are protected
 * networks, the hop sink stands for the outside server.
 */
foreach (policy_ips_own_addresses() as $addr) {
    $result['home_net'][] = $addr;
}
if (class_exists('OPNsense\\PolicyProxy\\ProxyConfig')) {
    $result['home_net'][] = \OPNsense\PolicyProxy\ProxyConfig::HOP_CLIENT . '/32';
    $sink = \OPNsense\PolicyProxy\ProxyConfig::HOP_SINK;
    foreach ($result['home_net'] as $net) {
        if (strpos($net, '!') !== 0 && strpos($net, ':') === false && ip_in_subnet($sink, $net)) {
            $result['home_net'][] = '!' . $sink;
            break;
        }
    }
}
$result['home_net'] = array_values(array_unique($result['home_net']));

foreach ($mdl->profiles->profile->iterateItems() as $uuid => $node) {
    $result['ips'][$uuid] = [
        'name' => (string)$node->name,
        'filters' => PolicyIps::parseFilters((string)$node->filters),
        'overrides' => (object)PolicyIps::parseOverrides((string)$node->overrides),
        'botnet' => (string)$node->botnet,
        'fail_mode' => (string)$node->fail_mode,
    ];
}
foreach ($mdl->certprofiles->profile->iterateItems() as $uuid => $node) {
    $result['cert'][$uuid] = [
        'name' => (string)$node->name,
        'sni_block' => policy_ips_list($node->sni_block),
        'sni_monitor' => policy_ips_list($node->sni_monitor),
        'sni_exempt' => policy_ips_list($node->sni_exempt),
        'expired' => (string)$node->expired,
        'bad_cert' => (string)$node->bad_cert,
        'legacy_tls' => (string)$node->legacy_tls,
        'no_sni' => (string)$node->no_sni,
        'quic' => (string)$node->quic,
        'fail_mode' => (string)$node->fail_mode,
    ];
}
/* Application Control profiles (module PolicyAppControl), the signatures are generated by its appctl.py */
if (class_exists('OPNsense\\PolicyAppControl\\PolicyAppControl')) {
    foreach ((new \OPNsense\PolicyAppControl\PolicyAppControl())->profiles->profile->iterateItems() as $uuid => $node) {
        $result['app'][$uuid] = [
            'name' => (string)$node->name,
            'categories' => (string)$node->categories,
            'overrides' => (string)$node->overrides,
            'filters' => json_decode((string)$node->filters, true) ?: [],
            'allow_dns' => (string)$node->allow_dns,
            'quic' => (string)$node->quic,
            'default_ports' => (string)$node->default_ports,
            'log_allowed' => (string)$node->log_allowed,
        ];
    }
}
/* web filter profiles (module PolicyProxy) of flow-based policies, enforced by webfilter.py in the instance */
$wf_used = [];
foreach ($mdl->instances->instance->iterateItems() as $node) {
    if ((string)$node->webfilter !== '') {
        $wf_used[(string)$node->webfilter] = true;
    }
}
if (!empty($wf_used) && class_exists('OPNsense\\PolicyProxy\\PolicyProxy')) {
    $proxy = new \OPNsense\PolicyProxy\PolicyProxy();
    foreach ($proxy->webfilters->webfilter->iterateItems() as $uuid => $wf) {
        if (empty($wf_used[$uuid])) {
            continue;
        }
        $result['webfilter'][$uuid] = [
            'uuid' => $uuid,
            'name' => (string)$wf->name,
            'block' => \OPNsense\PolicyProxy\Catalog::split((string)$wf->block_categories),
            'monitor' => \OPNsense\PolicyProxy\Catalog::split((string)$wf->monitor_categories),
            /* no page can be shown in flow mode: Warning and Authenticate are enforced as block */
            'warning' => \OPNsense\PolicyProxy\Catalog::split((string)$wf->warning_categories),
            'authenticate' => \OPNsense\PolicyProxy\Catalog::split((string)$wf->auth_categories),
            'urls' => \OPNsense\PolicyProxy\PolicyProxy::parseUrlFilter((string)$wf->url_filter),
            'log_all' => (string)$wf->log_all === '1',
        ];
    }
}
/* AntiVirus and File Filter profiles (module PolicyProxy) of flow-based policies: filerules.py in the instance */
$av_used = [];
$ff_used = [];
foreach ($mdl->instances->instance->iterateItems() as $node) {
    if ((string)$node->av !== '') {
        $av_used[(string)$node->av] = true;
    }
    if ((string)$node->filefilter !== '') {
        $ff_used[(string)$node->filefilter] = true;
    }
}
if ((!empty($av_used) || !empty($ff_used)) && class_exists('OPNsense\\PolicyProxy\\PolicyProxy')) {
    $proxy = $proxy ?? new \OPNsense\PolicyProxy\PolicyProxy();
    $max_size = (int)(string)$proxy->general->av_max_size;
    /* the virus scanner of the proxy module (clamd, loopback), only used while its engine is enabled */
    $scanner = !empty((string)$proxy->general->av_engine);
    foreach ($proxy->antiviruses->antivirus->iterateItems() as $uuid => $av) {
        if (empty($av_used[$uuid])) {
            continue;
        }
        $on = (string)$av->enabled === '1';
        $result['av'][$uuid] = [
            'uuid' => $uuid,
            'name' => (string)$av->name,
            /* a disabled profile keeps its instance, without signatures */
            'http' => $on && (string)$av->http === '1',
            'ftp' => $on && (string)$av->ftp === '1',
            'smtp' => $on && (string)$av->smtp === '1',
            'cifs' => $on && (string)$av->cifs === '1',
            'email_exe' => $on && (string)$av->email_exe === '1',
            'mobile' => (string)$av->mobile === '1',
            'scan' => $on && $scanner && (string)$av->flow_scan === '1',
            /* hold the completing packet of plain HTTP files until the scan is done (flow_scan needed) */
            'hold' => $on && $scanner && (string)$av->flow_scan === '1' && (string)$av->flow_hold === '1',
            'hold_max' => min((int)(string)$av->flow_hold_max ?: 5, $max_size > 0 ? $max_size : 10),
            'max_size' => $max_size > 0 ? $max_size : 10,
            'clamd' => '127.0.0.1:' . \OPNsense\PolicyProxy\ProxyConfig::CLAMD_PORT,
        ];
    }
    foreach ($proxy->filefilters->filefilter->iterateItems() as $uuid => $ff) {
        if (empty($ff_used[$uuid])) {
            continue;
        }
        $result['filefilter'][$uuid] = [
            'uuid' => $uuid,
            'name' => (string)$ff->name,
            'rules' => \OPNsense\PolicyProxy\PolicyProxy::parseFileRules((string)$ff->rules),
        ];
    }
}
foreach ($mdl->instances->instance->iterateItems() as $uuid => $node) {
    $result['instances'][] = [
        'uuid' => $uuid,
        'port' => (int)(string)$node->port,
        'ips' => (string)$node->ips,
        'cert' => (string)$node->cert,
        'app' => (string)$node->app,
        'webfilter' => (string)$node->webfilter,
        'av' => (string)$node->av,
        'filefilter' => (string)$node->filefilter,
        /* "nonweb": file signatures of a proxy-based policy, FTP / SMTP / SMB only */
        'files_scope' => (string)$node->files_scope,
        'owner' => (string)$node->owner,
        'fail_mode' => Engine::failMode($mdl, (string)$node->ips, (string)$node->cert),
    ];
}

@mkdir(Engine::CONF_DIR, 0750, true);
$tmp = Engine::CONF_DIR . '/config.json.tmp';
file_put_contents($tmp, json_encode($result, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
chmod($tmp, 0600);
rename($tmp, Engine::CONF_DIR . '/config.json');
echo "OK\n";
