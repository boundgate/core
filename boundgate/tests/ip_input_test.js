/*
 * Client side twin of ip_input_test.php: OSPolicy.ip (www/js/ospolicy/ospolicy_form.js). Run by
 * run_js_tests.js in Node, or evaluated in a GUI page that loads ospolicy_form.js.
 * The expression's value is "N passed, M failed" plus the failures.
 */
(function () {
    const ip = window.OSPolicy.ip;
    const fails = [];
    let passed = 0;
    const eq = (name, got, want) => {
        if (JSON.stringify(got) === JSON.stringify(want)) {
            passed++;
        } else {
            fails.push(name + ': got ' + JSON.stringify(got) + ' want ' + JSON.stringify(want));
        }
    };
    const n = (v, k) => ip.normalize(v, k === undefined ? 'network' : k);

    eq('mask /24', ip.maskToPrefix('255.255.255.0'), 24);
    eq('mask /0', ip.maskToPrefix('0.0.0.0'), 0);
    eq('mask /32', ip.maskToPrefix('255.255.255.255'), 32);
    eq('mask /17', ip.maskToPrefix('255.255.128.0'), 17);
    eq('mask non contiguous', ip.maskToPrefix('255.0.255.0'), null);
    eq('prefix box dotted', ip.prefixLength('255.255.252.0', 4), 22);
    eq('prefix box /24', ip.prefixLength('/24', 4), 24);
    eq('prefix box 33', ip.prefixLength('33', 4), null);

    eq('v4 cidr', n('10.99.0.0/16'), '10.99.0.0/16');
    eq('v4 dotted space', n('10.99.0.0 255.255.0.0'), '10.99.0.0/16');
    eq('v4 dotted slash', n('10.99.0.0/255.255.0.0'), '10.99.0.0/16');
    eq('v4 any', n('0.0.0.0 0.0.0.0'), '0.0.0.0/0');
    eq('v4 host bits cleared', n('192.0.2.5/24'), '192.0.2.0/24');
    eq('v4 host stays', n('192.0.2.5'), '192.0.2.5');
    eq('v4 negated', n('!10.0.0.0 255.0.0.0'), '!10.0.0.0/8');
    eq('v4 non contiguous kept', n('10.0.0.0 255.0.255.0'), '10.0.0.0 255.0.255.0');
    eq('v4 non contiguous error', ip.error('10.0.0.0 255.0.255.0', 'network') !== '', true);
    eq('v4 wildcard slash left alone', n('10.0.0.0/0.0.255.255'), '10.0.0.0/0.0.255.255');
    eq('v4 /33 error', ip.error('10.0.0.0/33', 'network') !== '', true);
    eq('v4 range', n('10.0.0.1 - 10.0.0.9'), '10.0.0.1-10.0.0.9');
    eq('name untouched', n('LAN_net'), 'LAN_net');
    eq('fqdn untouched', n('www.example.com'), 'www.example.com');

    eq('v6 upper full', n('2001:0DB8:0000:0000:0000:0000:0000:0001'), '2001:db8::1');
    eq('v6 /64 host bits', n('2001:DB8:0:0::5/64'), '2001:db8::/64');
    eq('v6 /0', n('::/0'), '::/0');
    eq('v6 /128', n('2001:db8::1/128'), '2001:db8::1/128');
    eq('v6 /48', n('2001:db8:abcd:12::/48'), '2001:db8:abcd::/48');
    eq('v6 /129 error', ip.error('2001:db8::/129', 'network') !== '', true);
    eq('v6 range', n('2001:DB8::1-2001:db8::0009'), '2001:db8::1-2001:db8::9');
    eq('v6 mapped', n('::FFFF:192.0.2.1'), '::ffff:192.0.2.1');

    eq('cidr host v4', n('10.1.2.3', 'cidr'), '10.1.2.3/32');
    eq('cidr host v6', n('2001:db8::1', 'cidr'), '2001:db8::1/128');
    eq('cidr dotted host bits', n('10.98.1.5 255.255.0.0', 'cidr'), '10.98.0.0/16');

    eq('prefix dotted', n('192.0.2.1 255.255.255.0', 'prefix'), '192.0.2.1/24');
    eq('prefix keeps host', n('192.0.2.1/24', 'prefix'), '192.0.2.1/24');
    eq('prefix missing error', ip.error('192.0.2.1', 'prefix') !== '', true);
    eq('address plain ok', ip.error('2001:db8::64', 'address'), '');
    eq('address plain stays', n('203.0.113.4', 'address'), '203.0.113.4');
    eq('address network keeps host bits', n('2001:db8:1::5/64', 'address'), '2001:db8:1::5/64');

    eq('host mask error', ip.error('192.0.2.1/32', 'host') !== '', true);
    eq('host dotted mask error', ip.error('192.0.2.1 255.255.255.0', 'host') !== '', true);
    eq('host with mask left as typed', n('192.0.2.1 255.255.255.0', 'host'), '192.0.2.1 255.255.255.0');
    eq('host plain ok', ip.error('192.0.2.1', 'host'), '');
    eq('host hostname ok', ip.error('pool.ntp.org', 'host'), '');

    eq('generic dotted only', n('10.0.0.5 255.0.0.0', 'generic'), '10.0.0.5/8');
    eq('generic leaves cidr', n('10.0.0.5/8', 'generic'), '10.0.0.5/8');
    eq('generic leaves v6 case', n('2001:DB8::1', 'generic'), '2001:DB8::1');

    eq('paste split', ip.split('10.0.0.0 255.0.0.0 10.1.0.0/16, 2001:db8::/32\n192.0.2.1 192.0.2.2'),
        ['10.0.0.0 255.0.0.0', '10.1.0.0/16', '2001:db8::/32', '192.0.2.1', '192.0.2.2']);

    return passed + ' passed, ' + fails.length + ' failed' + (fails.length ? ': ' + fails.join('; ') : '');
})()
