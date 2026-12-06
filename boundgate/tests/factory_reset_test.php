<?php

/*
 * Unit tests of "reset but keep network access" (OPNsense\PolicyConfig\FactoryReset::keptConfig()): the new
 * configuration built from the factory configuration and a synthetic current configuration.
 *   php factory_reset_test.php        on the firewall, or in the development tree (factory configuration and
 *                                     library from ../../core/src)
 * Exit code = number of failed assertions. Nothing on the firewall is read or changed apart from the factory
 * configuration file.
 */

$tree = __DIR__ . '/../../core/src';
if (is_file($tree . '/opnsense/mvc/app/library/OPNsense/PolicyConfig/FactoryReset.php')) {
    require_once $tree . '/opnsense/mvc/app/library/OPNsense/PolicyConfig/FactoryReset.php';
    $sample = file_get_contents($tree . '/etc/config.xml.sample');
} else {
    require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';
    $sample = file_get_contents(is_readable('/usr/local/etc/config.xml.sample') ? '/usr/local/etc/config.xml.sample' : '/usr/local/etc/config.xml');
}

use OPNsense\PolicyConfig\FactoryReset;

$failed = 0;
$passed = 0;
function check($name, $cond, $detail = '')
{
    global $failed, $passed;
    if ($cond) {
        $passed++;
    } else {
        $failed++;
        echo "FAIL: {$name}" . ($detail !== '' ? "\n  " . $detail : '') . "\n";
    }
}

$current = <<<'XML'
<?xml version="1.0"?>
<opnsense>
  <theme>slate</theme>
  <system>
    <hostname>fw-branch</hostname>
    <domain>example.net</domain>
    <timezone>Europe/Berlin</timezone>
    <dnsserver>192.0.2.53</dnsserver>
    <dns1gw>WAN_GW</dns1gw>
    <serialspeed>115200</serialspeed>
    <nextuid>2003</nextuid>
    <nextgid>2001</nextgid>
    <group><name>admins</name><gid>1999</gid><member>0</member><member>2000</member><member>2001</member><priv>page-all</priv></group>
    <group><name>shelladmins</name><gid>2000</gid><member>2000,2002</member></group>
    <group><name>staff</name><gid>2001</gid><member>2002</member></group>
    <user><name>root</name><uid>0</uid><password>$2y$10$roothash</password></user>
    <user><name>admin1</name><uid>2000</uid><password>$2y$10$admin1hash</password></user>
    <user><name>remote1</name><uid>2001</uid><password>random</password></user>
    <user><name>vpnuser</name><uid>2002</uid><password>$2y$10$vpnhash</password></user>
    <webgui><protocol>https</protocol><port>8443</port><ssl-certref>c1</ssl-certref><authmode>Local Database,LDAP1</authmode><interfaces>lan,opt2</interfaces></webgui>
    <ssh><enabled>enabled</enabled><port>2222</port><group>admins</group></ssh>
    <authserver><name>LDAP1</name><type>ldap</type></authserver>
  </system>
  <interfaces>
    <wan><enable>1</enable><if>vtnet1</if><ipaddr>203.0.113.2</ipaddr><subnet>28</subnet><gateway>WAN_GW</gateway></wan>
    <lan><enable>1</enable><if>vtnet0</if><ipaddr>198.51.100.1</ipaddr><subnet>24</subnet></lan>
    <opt1><enable>1</enable><if>vlan0.10</if><ipaddr>192.0.2.129</ipaddr><subnet>26</subnet></opt1>
    <opt2><enable>1</enable><if>wg0</if></opt2>
    <opt3><enable>1</enable><if>ovpns1</if></opt3>
    <openvpn><if>openvpn</if><virtual>1</virtual></openvpn>
  </interfaces>
  <vlans><vlan><if>vtnet0</if><tag>10</tag><vlanif>vlan0.10</vlanif></vlan></vlans>
  <virtualip>
    <vip><interface>lan</interface><mode>ipalias</mode><subnet>198.51.100.2</subnet><subnet_bits>24</subnet_bits></vip>
    <vip><interface>opt2</interface><mode>ipalias</mode><subnet>10.9.9.1</subnet><subnet_bits>32</subnet_bits></vip>
  </virtualip>
  <staticroutes version="1.0.0">
    <route uuid="aaaaaaaa-0000-4000-8000-000000000001"><network>10.10.0.0/16</network><gateway>WAN_GW</gateway></route>
    <route uuid="aaaaaaaa-0000-4000-8000-000000000002"><network>10.20.0.0/16</network><gateway>WAN_GW</gateway></route>
    <route uuid="aaaaaaaa-0000-4000-8000-000000000003"><network>10.30.0.0/16</network><gateway>WG_GW</gateway></route>
  </staticroutes>
  <cert><refid>c1</refid><descr>GUI</descr><caref>ca1</caref></cert>
  <cert><refid>c2</refid><descr>VPN server</descr><caref>ca2</caref></cert>
  <ca><refid>ca1</refid><descr>Intermediate</descr><caref>ca0</caref></ca>
  <ca><refid>ca0</refid><descr>Root</descr></ca>
  <ca><refid>ca2</refid><descr>VPN CA</descr></ca>
  <dnsmasq><enable>1</enable><dhcp_ranges><interface>lan</interface><start_addr>198.51.100.50</start_addr><end_addr>198.51.100.90</end_addr></dhcp_ranges></dnsmasq>
  <OPNsense>
    <Gateways version="1.0.0">
      <gateway_item uuid="bbbbbbbb-0000-4000-8000-000000000001"><name>WAN_GW</name><interface>wan</interface><gateway>203.0.113.1</gateway><defaultgw>1</defaultgw></gateway_item>
      <gateway_item uuid="bbbbbbbb-0000-4000-8000-000000000002"><name>WG_GW</name><interface>opt2</interface><gateway>10.9.9.2</gateway></gateway_item>
    </Gateways>
    <Firewall>
      <Alias version="1.0.1">
        <geoip><url/></geoip>
        <aliases>
          <alias uuid="cccccccc-0000-4000-8000-000000000001"><name>mgmt</name><type>network</type><content>admin_nets
203.0.113.200</content></alias>
          <alias uuid="cccccccc-0000-4000-8000-000000000002"><name>admin_nets</name><type>network</type><content>192.0.2.0/28</content></alias>
          <alias uuid="cccccccc-0000-4000-8000-000000000003"><name>pol_rep_feed</name><type>urltable</type><content>https://feed.example/list.txt</content></alias>
          <alias uuid="cccccccc-0000-4000-8000-000000000004"><name>servers</name><type>host</type><content>198.51.100.10</content></alias>
          <alias uuid="cccccccc-0000-4000-8000-000000000005"><name>branch_net</name><type>network</type><content>10.40.0.0/16</content></alias>
        </aliases>
      </Alias>
      <Filter><rules><rule uuid="dddddddd-0000-4000-8000-000000000001"><description>stock rule</description></rule></rules></Filter>
    </Firewall>
    <Policy>
      <Policy version="1.0.3">
        <general><enabled>1</enabled></general>
        <policies><policy uuid="eeeeeeee-0000-4000-8000-000000000001"><name>LAN to WAN</name><source>servers</source></policy></policies>
      </Policy>
      <LocalIn version="1.0.2">
        <general><enabled>1</enabled><geo_profile>geo1</geo_profile><scan_exceptions>mgmt,pol_rep_feed</scan_exceptions></general>
        <policies>
          <policy uuid="ffffffff-0000-4000-8000-000000000001"><name>admin only from mgmt</name><interface>any</interface><source>mgmt</source><source_not>1</source_not><destination>(self)</destination><action>deny</action><geoip_profile>geo1</geoip_profile></policy>
          <policy uuid="ffffffff-0000-4000-8000-000000000002"><name>feeds</name><interface>any</interface><source>pol_rep_feed</source><destination>(self)</destination><action>deny</action></policy>
          <policy uuid="ffffffff-0000-4000-8000-000000000003"><name>tunnel admin</name><interface>opt2</interface><source>any</source><destination>(self)</destination><action>accept</action></policy>
          <policy uuid="ffffffff-0000-4000-8000-000000000004"><name>two interfaces</name><interface>lan,opt3</interface><source>any</source><destination>(self)</destination><action>accept</action></policy>
        </policies>
      </LocalIn>
      <Lockout version="1.0.0"><whitelist>mgmt,203.0.113.250</whitelist></Lockout>
      <Service version="1.0.0"><services><service uuid="12345678-0000-4000-8000-000000000001"><name>GUI-8443</name></service></services></Service>
      <AddressMeta version="1.0.1"><addresses>
        <address uuid="12345678-0000-4000-8000-000000000011"><alias>cccccccc-0000-4000-8000-000000000001</alias><display_name>Management</display_name></address>
        <address uuid="12345678-0000-4000-8000-000000000012"><alias>cccccccc-0000-4000-8000-000000000004</alias><display_name>Servers</display_name></address>
      </addresses></AddressMeta>
      <CentralSnat version="1.0.0"><rules><rule uuid="12345678-0000-4000-8000-000000000021"/></rules></CentralSnat>
    </Policy>
    <PolicyNet>
      <Interfaces version="1.0.8">
        <interface uuid="12345678-0000-4000-8000-000000000031"><ifkey>lan</ifkey><role>lan</role><admin_access>https,ssh,ping</admin_access></interface>
        <interface uuid="12345678-0000-4000-8000-000000000032"><ifkey>wan</ifkey><role>wan</role><admin_access>https</admin_access></interface>
        <interface uuid="12345678-0000-4000-8000-000000000033"><ifkey>opt2</ifkey><role>undefined</role></interface>
      </Interfaces>
      <Zones version="1.0.0"><zones><zone uuid="12345678-0000-4000-8000-000000000041"><name>inside</name><members>lan,opt1,opt2</members></zone></zones></Zones>
      <NetServices version="1.0.0"><dhcp><range>lan</range></dhcp></NetServices>
    </PolicyNet>
    <PolicyAdmin version="1.0.0">
      <profiles><profile uuid="12345678-0000-4000-8000-000000000051"><name>super_admin</name></profile></profiles>
      <admins>
        <admin uuid="12345678-0000-4000-8000-000000000061"><username>root</username><type>local</type></admin>
        <admin uuid="12345678-0000-4000-8000-000000000062"><username>admin1</username><type>local</type><trusted_hosts>192.0.2.0/28</trusted_hosts></admin>
        <admin uuid="12345678-0000-4000-8000-000000000063"><username>remote1</username><type>remote</type></admin>
      </admins>
    </PolicyAdmin>
    <PolicyRoute version="1.0.0">
      <general><managed>1</managed></general>
      <routes>
        <route uuid="12345678-0000-4000-8000-000000000071"><dst_type>subnet</dst_type><destination>10.10.0.0/16</destination><interface>wan</interface><stock_routes>aaaaaaaa-0000-4000-8000-000000000001</stock_routes></route>
        <route uuid="12345678-0000-4000-8000-000000000072"><dst_type>subnet</dst_type><destination>10.20.0.0/16</destination><interface>sdwan:internet</interface><stock_routes>aaaaaaaa-0000-4000-8000-000000000002</stock_routes></route>
        <route uuid="12345678-0000-4000-8000-000000000073"><dst_type>address</dst_type><dst_address>branch_net</dst_address><interface>wan</interface></route>
        <route uuid="12345678-0000-4000-8000-000000000074"><dst_type>subnet</dst_type><destination>10.30.0.0/16</destination><interface>opt2</interface></route>
      </routes>
      <policy_routes><policy_route uuid="12345678-0000-4000-8000-000000000081"/></policy_routes>
    </PolicyRoute>
    <PolicySdwan version="1.0.0"><zones><zone><name>internet</name></zone></zones></PolicySdwan>
    <PolicyUser version="1.0.0"><users><user><name>vpnuser</name></user></users></PolicyUser>
  </OPNsense>
</opnsense>
XML;

$out = FactoryReset::keptConfig($current, $sample);
check('built', $out !== null);
if ($out === null) {
    exit(1);
}
$x = new DOMXPath((function ($s) {
    $d = new DOMDocument();
    $d->loadXML($s);
    return $d;
})($out));
$texts = fn($q) => array_map(fn($n) => trim($n->textContent), iterator_to_array($x->query($q)));
$one = fn($q) => $texts($q)[0] ?? null;
$count = fn($q) => $x->query($q)->length;

/* factory parts */
check('no setup wizard', $count('/opnsense/trigger_initial_wizard') === 0);
check('factory time zone', $one('/opnsense/system/timezone') === 'Etc/UTC', (string)$one('/opnsense/system/timezone'));
check('no firewall policies', $count('/opnsense/OPNsense/Policy/Policy/policies/policy') === 0);
check('policy engine on', $one('/opnsense/OPNsense/Policy/Policy/general/enabled') === '1');
check('no central SNAT', $count('/opnsense/OPNsense/Policy/CentralSnat') === 0);
check('no stock rules', $count('/opnsense/OPNsense/Firewall/Filter/rules/rule') === 0);
check('no SD-WAN', $count('/opnsense/OPNsense/PolicySdwan') === 0);
check('no firewall users', $count('/opnsense/OPNsense/PolicyUser') === 0);
check('no network services', $count('/opnsense/OPNsense/PolicyNet/NetServices') === 0);
check('no auth servers', $count('/opnsense/system/authserver') === 0);
check('factory LAN DHCP range dropped (other LAN network)', !in_array('192.0.2.100', $texts('/opnsense/dnsmasq/dhcp_ranges/start_addr'), true));
check('factory IPv6 DHCP range kept', in_array('::1000', $texts('/opnsense/dnsmasq/dhcp_ranges/start_addr'), true));
check('current DHCP range not kept', !in_array('198.51.100.50', $texts('/opnsense/dnsmasq/dhcp_ranges/start_addr'), true));

/* interfaces */
check('interfaces kept', $texts('/opnsense/interfaces/*/if') === ['vtnet1', 'vtnet0', 'vlan0.10'], implode(',', $texts('/opnsense/interfaces/*/if')));
check('LAN address kept', $one('/opnsense/interfaces/lan/ipaddr') === '198.51.100.1');
check('VLAN kept', $one('/opnsense/vlans/vlan/vlanif') === 'vlan0.10');
check('VIP on LAN kept, on tunnel dropped', $texts('/opnsense/virtualip/vip/subnet') === ['198.51.100.2']);
check('interface settings without tunnel', $texts('/opnsense/OPNsense/PolicyNet/Interfaces/interface/ifkey') === ['lan', 'wan']);
check('admin access kept', $one('/opnsense/OPNsense/PolicyNet/Interfaces/interface[ifkey="lan"]/admin_access') === 'https,ssh,ping');
check('zone members without tunnel', $one('/opnsense/OPNsense/PolicyNet/Zones/zones/zone/members') === 'lan,opt1');

/* routing */
check('gateway kept, tunnel gateway dropped', $texts('/opnsense/OPNsense/Gateways/gateway_item/name') === ['WAN_GW']);
check('static routes', $texts('/opnsense/staticroutes/route/network') === ['10.10.0.0/16'], implode(',', $texts('/opnsense/staticroutes/route/network')));
check('route page entries', $texts('/opnsense/OPNsense/PolicyRoute/routes/route/interface') === ['wan', 'wan']);
check('no policy routes', $count('/opnsense/OPNsense/PolicyRoute/policy_routes') === 0);
check('DNS server kept', $one('/opnsense/system/dnsserver') === '192.0.2.53' && $one('/opnsense/system/dns1gw') === 'WAN_GW');

/* system and administrators */
check('host name kept', $one('/opnsense/system/hostname') === 'fw-branch' && $one('/opnsense/system/domain') === 'example.net');
check('console kept', $one('/opnsense/system/serialspeed') === '115200');
check('GUI port kept', $one('/opnsense/system/webgui/port') === '8443');
check('GUI local database', $count('/opnsense/system/webgui/authmode') === 0);
check('GUI listen interfaces without tunnel', $one('/opnsense/system/webgui/interfaces') === 'lan');
check('SSH kept', $one('/opnsense/system/ssh/port') === '2222');
check('local administrators kept', $texts('/opnsense/system/user/name') === ['root', 'admin1'], implode(',', $texts('/opnsense/system/user/name')));
check('root password kept', $one('/opnsense/system/user[name="root"]/password') === '$2y$10$roothash');
check('admin groups only', $texts('/opnsense/system/group/name') === ['admins', 'shelladmins']);
check('admins members', $texts('/opnsense/system/group[name="admins"]/member') === ['0', '2000']);
check('shelladmins members', $texts('/opnsense/system/group[name="shelladmins"]/member') === ['2000']);
check('admin records', $texts('/opnsense/OPNsense/PolicyAdmin/admins/admin/username') === ['root', 'admin1']);
check('trusted hosts kept', $one('/opnsense/OPNsense/PolicyAdmin/admins/admin[username="admin1"]/trusted_hosts') === '192.0.2.0/28');
check('next uid kept', $one('/opnsense/system/nextuid') === '2003');

/* Local-In and the objects it uses */
check('Local-In policies', $texts('/opnsense/OPNsense/Policy/LocalIn/policies/policy/name') === ['admin only from mgmt', 'two interfaces'],
    implode(',', $texts('/opnsense/OPNsense/Policy/LocalIn/policies/policy/name')));
check('Local-In interface without tunnel', $one('/opnsense/OPNsense/Policy/LocalIn/policies/policy[name="two interfaces"]/interface') === 'lan');
check('Local-In geo profile cleared', $one('/opnsense/OPNsense/Policy/LocalIn/general/geo_profile') === ''
    && $one('/opnsense/OPNsense/Policy/LocalIn/policies/policy[name="admin only from mgmt"]/geoip_profile') === '');
check('scan exceptions without feed', $one('/opnsense/OPNsense/Policy/LocalIn/general/scan_exceptions') === 'mgmt');
check('lockout exceptions kept', $one('/opnsense/OPNsense/Policy/Lockout/whitelist') === 'mgmt,203.0.113.250');
check('service objects kept', $one('/opnsense/OPNsense/Policy/Service/services/service/name') === 'GUI-8443');
$aliases = $texts('/opnsense/OPNsense/Firewall/Alias/aliases/alias/name');
sort($aliases);
check('aliases used (nested, routes), no feed', $aliases === ['admin_nets', 'branch_net', 'mgmt'], implode(',', $aliases));
check('address meta of kept aliases', $texts('/opnsense/OPNsense/Policy/AddressMeta/addresses/address/display_name') === ['Management']);

/* certificates */
check('GUI certificate kept', $texts('/opnsense/cert/refid') === ['c1']);
check('its authorities kept', $texts('/opnsense/ca/refid') === ['ca1', 'ca0']);

/* model versions of the kept sections stay */
check('Local-In version', $x->query('/opnsense/OPNsense/Policy/LocalIn')->item(0)->getAttribute('version') === '1.0.2');

/* unreadable input */
check('invalid current', FactoryReset::keptConfig('<broken', $sample) === null);

echo "factory_reset_test: {$passed} passed, {$failed} failed\n";
exit($failed);
