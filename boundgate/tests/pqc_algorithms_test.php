<?php

/*
 * Unit tests of the IPsec proposal builder with the post-quantum additional key exchange
 * (OPNsense\PolicyVpn\Algorithms, RFC 9370 / strongSwan "ke1_"), run on the firewall:
 *   php pqc_algorithms_test.php        exit code = number of failed assertions
 * Pure string inputs, nothing on the firewall is read or changed.
 */

require_once '/usr/local/opnsense/mvc/script/load_phalcon.php';

use OPNsense\PolicyVpn\Algorithms as A;

$failed = 0;
$passed = 0;
function check($name, $cond, $got = null)
{
    global $failed, $passed;
    if ($cond) {
        $passed++;
    } else {
        $failed++;
        echo "FAIL: {$name}" . ($got !== null ? " (got: " . var_export($got, true) . ")" : '') . "\n";
    }
}

/* phase 1 */
$p = A::ikeProposals('aes256-sha256', '20');
check('p1 default parameter: classical only', $p === 'aes256-sha256-ecp384', $p);
$p = A::ikeProposals('aes256-sha256', '20', 'off');
check('p1 off: classical only', $p === 'aes256-sha256-ecp384', $p);
$p = A::ikeProposals('aes256-sha256,aes256gcm-prfsha384', '20,21', 'mlkem768');
check('p1 ML-KEM-768 fallback: hybrid proposals first, then the classical ones',
    $p === 'aes256-sha256-ecp384-ecp521-ke1_mlkem768,aes256gcm16-prfsha384-ecp384-ecp521-ke1_mlkem768,' .
    'aes256-sha256-ecp384-ecp521,aes256gcm16-prfsha384-ecp384-ecp521', $p);
$p = A::ikeProposals('aes256-sha256', '31', 'mlkem768_req');
check('p1 ML-KEM-768 required: hybrid only', $p === 'aes256-sha256-curve25519-ke1_mlkem768', $p);
$p = A::ikeProposals('aes128-sha256', '19', 'mlkem1024');
check('p1 ML-KEM-1024 fallback', $p === 'aes128-sha256-ecp256-ke1_mlkem1024,aes128-sha256-ecp256', $p);
$p = A::ikeProposals('aes128-sha256', '19', 'mlkem1024_req');
check('p1 ML-KEM-1024 required', $p === 'aes128-sha256-ecp256-ke1_mlkem1024', $p);
$p = A::ikeProposals('aes128-sha256', '19', 'bogus');
check('p1 unknown setting counts as off', $p === 'aes128-sha256-ecp256', $p);
$p = A::ikeProposals('nonsense-x', '19', 'mlkem768');
check('p1 no valid proposal stays empty (no lone ke1_ proposal)', $p === '', $p);
$p = A::ikeProposals(A::P1_DEFAULT, A::P1_DH_DEFAULT, 'mlkem768');
check('p1 reference defaults: 5 hybrid + 5 classical proposals', count(explode(',', $p)) === 10, $p);
check('p1 every hybrid proposal ends with ke1_mlkem768',
    count(array_filter(explode(',', $p), fn($x) => str_ends_with($x, '-ke1_mlkem768'))) === 5, $p);

/* phase 2 */
$p = A::espProposals('aes256gcm', true, '20', 'mlkem768');
check('p2 PFS + fallback', $p === 'aes256gcm16-ecp384-ke1_mlkem768,aes256gcm16-ecp384', $p);
$p = A::espProposals('aes256gcm', false, '20', 'mlkem768_req');
check('p2 without PFS: no key exchange at all', $p === 'aes256gcm16', $p);
$p = A::espProposals('aes128-null', true, '14', 'mlkem768_req');
check('p2 PFS + required', $p === 'aes128-modp2048-ke1_mlkem768', $p);
$p = A::espProposals('aes256-sha256', true, '20');
check('p2 default parameter: classical', $p === 'aes256-sha256-ecp384', $p);

/* setting helper and catalog */
check('pq(): fallback variant', A::pq('mlkem768') === ['mlkem768', false]);
check('pq(): required variant', A::pq('mlkem1024_req') === ['mlkem1024', true]);
check('pq(): off', A::pq('off') === [null, false]);
$cat = A::catalog();
check('catalog: pq options in the model order', array_column($cat['pq'], 'value') === array_keys(A::PQ_KE), $cat['pq']);
check('catalog: default ML-KEM-768 with fallback', $cat['pq_default'] === 'mlkem768');

/* model defaults agree with the library */
$xml = simplexml_load_file('/usr/local/opnsense/mvc/app/models/OPNsense/PolicyVpn/PolicyVpn.xml');
$defaults = $xml->xpath('//pq_ke/Default');
check('model: phase 1 and phase 2 pq_ke default to the library default', count($defaults) === 2 &&
    (string)$defaults[0] === A::PQ_DEFAULT && (string)$defaults[1] === A::PQ_DEFAULT);
foreach ($xml->xpath('//pq_ke/OptionValues') as $opts) {
    check('model: pq_ke options match the library', array_keys((array)$opts) === array_keys(A::PQ_KE), array_keys((array)$opts));
}

echo "{$passed} passed, {$failed} failed\n";
exit($failed);
