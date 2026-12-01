<?php

/*
 * Unit tests of the tolerant IP input (OPNsense\Policy\IpInput) and the field types using it, run on the firewall:
 *   php ip_input_test.php [-v]          exit code = number of failed assertions
 * Field tests build models in memory only (nothing is saved). The same cases are checked client side by
 * ip_input_test.js (OSPolicy.ip).
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\Policy\IpInput as I;

$verbose = in_array('-v', $argv, true);
$failed = 0;
$passed = 0;
function check($name, $got, $want)
{
    global $failed, $passed, $verbose;
    if ($got === $want) {
        $passed++;
        if ($verbose) {
            echo "ok: {$name}\n";
        }
    } else {
        $failed++;
        echo "FAIL: {$name}\n  got:  " . var_export($got, true) . "\n  want: " . var_export($want, true) . "\n";
    }
}

/* masks */
check('mask /24', I::maskToPrefix('255.255.255.0'), 24);
check('mask /0', I::maskToPrefix('0.0.0.0'), 0);
check('mask /32', I::maskToPrefix('255.255.255.255'), 32);
check('mask /17', I::maskToPrefix('255.255.128.0'), 17);
check('mask non contiguous', I::maskToPrefix('255.0.255.0'), null);
check('mask wildcard', I::maskToPrefix('0.0.0.255'), null);
check('prefix box 24', I::prefixLength('24'), 24);
check('prefix box /24', I::prefixLength('/24'), 24);
check('prefix box dotted', I::prefixLength('255.255.252.0'), 22);
check('prefix box 33', I::prefixLength('33'), null);
check('prefix box v6 64', I::prefixLength('64', 6), 64);

/* network (address objects, policy addresses, trusted hosts) */
check('v4 cidr', I::normalize('10.99.0.0/16'), '10.99.0.0/16');
check('v4 dotted space', I::normalize('10.99.0.0 255.255.0.0'), '10.99.0.0/16');
check('v4 dotted slash', I::normalize('10.99.0.0/255.255.0.0'), '10.99.0.0/16');
check('v4 dotted extra blanks', I::normalize('  10.99.0.0   255.255.0.0 '), '10.99.0.0/16');
check('v4 any', I::normalize('0.0.0.0 0.0.0.0'), '0.0.0.0/0');
check('v4 any cidr', I::normalize('0.0.0.0/0'), '0.0.0.0/0');
check('v4 host bits cleared', I::normalize('192.0.2.5/24'), '192.0.2.0/24');
check('v4 host bits dotted', I::normalize('192.0.2.5 255.255.255.0'), '192.0.2.0/24');
check('v4 host stays', I::normalize('192.0.2.5'), '192.0.2.5');
check('v4 host /32', I::normalize('192.0.2.5 255.255.255.255'), '192.0.2.5/32');
check('v4 negated', I::normalize('!10.0.0.0 255.0.0.0'), '!10.0.0.0/8');
check('v4 non contiguous kept', I::normalize('10.0.0.0 255.0.255.0'), '10.0.0.0 255.0.255.0');
check('v4 non contiguous error', I::error('10.0.0.0 255.0.255.0') !== null, true);
check('v4 wildcard slash left alone', I::normalize('10.0.0.0/0.0.255.255'), '10.0.0.0/0.0.255.255');
check('v4 wildcard slash no error', I::error('10.0.0.0/0.0.255.255'), null);
check('v4 /33 error', I::error('10.0.0.0/33') !== null, true);
check('v4 bad mask word', I::normalize('10.0.0.1 lan'), '10.0.0.1 lan');
check('v4 range', I::normalize('10.0.0.1 - 10.0.0.9'), '10.0.0.1-10.0.0.9');
check('v4 range no error', I::error('10.0.0.1-10.0.0.9'), null);
check('name untouched', I::normalize('LAN_net'), 'LAN_net');
check('fqdn untouched', I::normalize('www.example.com'), 'www.example.com');
check('any untouched', I::normalize('any'), 'any');
check('leading zero untouched', I::normalize('010.0.0.1'), '010.0.0.1');

/* IPv6 */
check('v6 upper full', I::normalize('2001:0DB8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
check('v6 /64 host bits', I::normalize('2001:DB8:0:0::5/64'), '2001:db8::/64');
check('v6 /0', I::normalize('::/0'), '::/0');
check('v6 /128', I::normalize('2001:db8::1/128'), '2001:db8::1/128');
check('v6 /48', I::normalize('2001:db8:abcd:12::/48'), '2001:db8:abcd::/48');
check('v6 host', I::normalize('2001:DB8::1'), '2001:db8::1');
check('v6 /129 error', I::error('2001:db8::/129') !== null, true);
check('v6 dotted mask error', I::error('2001:db8:: 255.255.0.0') !== null, true);
check('v6 range', I::normalize('2001:DB8::1-2001:db8::0009'), '2001:db8::1-2001:db8::9');
check('v6 scoped untouched', I::normalize('fe80::1%vtnet0'), 'fe80::1%vtnet0');
check('v6 mapped', I::normalize('::FFFF:192.0.2.1'), '::ffff:192.0.2.1');

/* cidr (static route destination) */
check('cidr host v4', I::normalize('10.1.2.3', 'cidr'), '10.1.2.3/32');
check('cidr host v6', I::normalize('2001:db8::1', 'cidr'), '2001:db8::1/128');
check('cidr dotted host bits', I::normalize('10.98.1.5 255.255.0.0', 'cidr'), '10.98.0.0/16');
check('cidr default', I::normalize('0.0.0.0 0.0.0.0', 'cidr'), '0.0.0.0/0');

/* prefix (interface address, host bits kept) */
check('prefix dotted', I::normalize('192.0.2.1 255.255.255.0', 'prefix'), '192.0.2.1/24');
check('prefix slash dotted', I::normalize('192.0.2.1/255.255.255.0', 'prefix'), '192.0.2.1/24');
check('prefix keeps host', I::normalize('192.0.2.1/24', 'prefix'), '192.0.2.1/24');
check('prefix v6', I::normalize('2001:DB8::1/64', 'prefix'), '2001:db8::1/64');
check('prefix missing error', I::error('192.0.2.1', 'prefix') !== null, true);

/* address (virtual IPs: address, range or network, host bits kept) */
check('address plain ok', I::error('2001:db8::64', 'address'), null);
check('address plain stays', I::normalize('203.0.113.4', 'address'), '203.0.113.4');
check('address network keeps host bits', I::normalize('2001:db8:1::5/64', 'address'), '2001:db8:1::5/64');
check('address dotted mask', I::normalize('203.0.113.4 255.255.255.255', 'address'), '203.0.113.4/32');
check('split prefix', I::splitPrefix('192.0.2.1 255.255.255.0'), ['192.0.2.1', 24]);

/* host (gateway, DNS, NTP) */
check('host plain', I::normalize('192.0.2.1', 'host'), '192.0.2.1');
check('host no error', I::error('192.0.2.1', 'host'), null);
check('host mask error', I::error('192.0.2.1/32', 'host') !== null, true);
check('host dotted mask error', I::error('192.0.2.1 255.255.255.0', 'host') !== null, true);
check('host with mask left as typed', I::normalize('192.0.2.1 255.255.255.0', 'host'), '192.0.2.1 255.255.255.0');
check('host hostname no error', I::error('pool.ntp.org', 'host'), null);

/* lists */
check('list', I::normalizeList('10.0.0.0 255.0.0.0, 2001:DB8::/32,lan,,192.0.2.7/24'), '10.0.0.0/8,2001:db8::/32,lan,192.0.2.0/24');
check('list newline', I::normalizeList("10.0.0.0 255.0.0.0\n10.1.0.0/16", "\n"), "10.0.0.0/8\n10.1.0.0/16");

/* field types (in memory) */
$mdl = new \OPNsense\Policy\Policy();
$p = $mdl->policies->policy->Add();
$p->source = '10.99.0.0 255.255.0.0,192.0.2.5/24,LAN_net';
check('PolicyNetworkField source', (string)$p->source, '10.99.0.0/16,192.0.2.0/24,LAN_net');
$p->destination = '2001:DB8::5/64,www.example.com,10.0.0.0/255.0.0.0';
check('PolicyIpField destination', (string)$p->destination, '2001:db8::/64,www.example.com,10.0.0.0/8');

$route = (new \OPNsense\PolicyRoute\PolicyRoute())->routes->route->Add();
$route->destination = '10.98.1.5 255.255.0.0';
check('route destination cidr', (string)$route->destination, '10.98.0.0/16');
$route->gateway = '192.0.2.1 255.255.255.0';
check('route gateway with mask refused', I::error((string)$route->gateway, 'host') !== null, true);

$admin = (new \OPNsense\PolicyAdmin\PolicyAdmin())->admins->admin->Add();
$admin->trusted_hosts = '10.0.0.0 255.0.0.0,2001:DB8::/32';
check('trusted hosts', (string)$admin->trusted_hosts, '10.0.0.0/8,2001:db8::/32');

$snmp = (new \OPNsense\PolicySnmp\PolicySnmp())->communities->community->Add();
$snmp->hosts = '10.0.0.0 255.0.0.0 query,192.0.2.10 trap';
check('snmp tagged hosts', (string)$snmp->hosts, '10.0.0.0/8 query,192.0.2.10 trap');

$form = new \OPNsense\PolicyNet\InterfaceForm();
$form->ipv4_address = '192.168.50.1 255.255.255.0';
check('interface address NetworkField', (string)$form->ipv4_address, '192.168.50.1/24');

$pool = (new \OPNsense\Policy\IpPool())->pools->pool->Add();
$pool->startip = '2001:DB8::0010';
check('pool start canonical', (string)$pool->startip, '2001:db8::10');

echo "{$passed} passed, {$failed} failed\n";
exit($failed);
