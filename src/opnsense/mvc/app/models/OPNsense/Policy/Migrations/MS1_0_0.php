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

namespace OPNsense\Policy\Migrations;

use OPNsense\Base\BaseModelMigration;

/**
 * Seed the predefined service objects and service groups.
 * Existing objects with the same name are left untouched, so user edits survive.
 */
class MS1_0_0 extends BaseModelMigration
{
    /* name => [category, protocol, dst_ports, icmptype, description] */
    private const SERVICES = [
        'ALL' => ['General', 'IP', '', '', 'Any protocol, any port'],
        'ALL_TCP' => ['General', 'TCP', '1-65535', '', 'Any TCP port'],
        'ALL_UDP' => ['General', 'UDP', '1-65535', '', 'Any UDP port'],
        'ALL_ICMP' => ['General', 'ICMP', '', '', 'Any ICMP type'],
        'PING' => ['Network Services', 'ICMP', '', 'echoreq', 'ICMP echo request'],
        'DNS' => ['Network Services', 'TCP/UDP', '53', '', 'Domain Name System'],
        'NTP' => ['Network Services', 'UDP', '123', '', 'Network Time Protocol'],
        'DHCP' => ['Network Services', 'UDP', '67-68', '', 'Dynamic Host Configuration Protocol'],
        'SNMP' => ['Network Services', 'UDP', '161-162', '', 'Simple Network Management Protocol'],
        'SYSLOG' => ['Network Services', 'UDP', '514', '', 'Syslog'],
        'HTTP' => ['Web Access', 'TCP', '80', '', 'Hypertext Transfer Protocol'],
        'HTTPS' => ['Web Access', 'TCP', '443', '', 'HTTP over TLS'],
        'QUIC' => ['Web Access', 'UDP', '443', '', 'QUIC / HTTP/3'],
        'SMTP' => ['Email', 'TCP', '25', '', 'Simple Mail Transfer Protocol'],
        'SMTPS' => ['Email', 'TCP', '465', '', 'SMTP over TLS'],
        'SUBMISSION' => ['Email', 'TCP', '587', '', 'Mail submission'],
        'IMAPS' => ['Email', 'TCP', '993', '', 'IMAP over TLS'],
        'POP3S' => ['Email', 'TCP', '995', '', 'POP3 over TLS'],
        'SSH' => ['Remote Access', 'TCP', '22', '', 'Secure Shell'],
        'TELNET' => ['Remote Access', 'TCP', '23', '', 'Telnet'],
        'RDP' => ['Remote Access', 'TCP', '3389', '', 'Remote Desktop Protocol'],
        'FTP' => ['File Access', 'TCP', '21', '', 'File Transfer Protocol'],
        'SMB' => ['File Access', 'TCP', '445', '', 'Server Message Block'],
        'LDAP' => ['Authentication', 'TCP', '389', '', 'Lightweight Directory Access Protocol'],
        'LDAPS' => ['Authentication', 'TCP', '636', '', 'LDAP over TLS'],
        'MYSQL' => ['Database', 'TCP', '3306', '', 'MySQL'],
        'MSSQL' => ['Database', 'TCP', '1433', '', 'Microsoft SQL Server'],
        'PGSQL' => ['Database', 'TCP', '5432', '', 'PostgreSQL'],
        'IKE' => ['Tunneling', 'UDP', '500,4500', '', 'IPsec key exchange and NAT traversal'],
        'OPENVPN' => ['Tunneling', 'UDP', '1194', '', 'OpenVPN'],
        'WIREGUARD' => ['Tunneling', 'UDP', '51820', '', 'WireGuard'],
    ];

    /* name => [members, description] */
    private const GROUPS = [
        'Web Access' => [['HTTP', 'HTTPS', 'QUIC'], 'Web browsing'],
    ];

    public function run($model)
    {
        $uuids = [];
        foreach ($model->services->service->iterateItems() as $uuid => $service) {
            $uuids[(string)$service->name] = $uuid;
        }
        foreach (self::SERVICES as $name => [$category, $protocol, $dst_ports, $icmptype, $description]) {
            if (isset($uuids[$name])) {
                continue;
            }
            $node = $model->services->service->Add();
            $node->setNodes([
                'name' => $name,
                'category' => $category,
                'protocol' => $protocol,
                'dst_ports' => $dst_ports,
                'icmptype' => $icmptype,
                'description' => $description,
            ]);
            $uuids[$name] = $node->getAttribute('uuid');
        }

        $group_names = [];
        foreach ($model->groups->group->iterateItems() as $group) {
            $group_names[] = (string)$group->name;
        }
        foreach (self::GROUPS as $name => [$members, $description]) {
            if (in_array($name, $group_names, true) || isset($uuids[$name])) {
                continue;
            }
            $member_uuids = [];
            foreach ($members as $member) {
                if (isset($uuids[$member])) {
                    $member_uuids[] = $uuids[$member];
                }
            }
            $node = $model->groups->group->Add();
            /*
             * Relation options are cached per class. When a model referencing services (Policy, CentralSnat)
             * was loaded first in this process, that cache predates the services added above and validation
             * would reject the members, so reload it from this model.
             */
            $node->members->getCachedData(get_class($model), 'services.service', true);
            $node->setNodes([
                'name' => $name,
                'members' => implode(',', $member_uuids),
                'description' => $description,
            ]);
        }
    }
}
