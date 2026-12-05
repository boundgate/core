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

namespace OPNsense\PolicyVpn;

use OPNsense\Base\BaseModel;
use OPNsense\Base\Messages\Message;
use OPNsense\Core\Config;
use OPNsense\Firewall\Util;

/**
 * IPsec tunnels like the reference firewall's VPN Tunnels: route-based site to site tunnels (phase 1 settings on
 * the tunnel, phase 2 selectors in "selectors"). Every tunnel owns one tunnel interface (VTI ipsec<reqid>,
 * assigned automatically, see library PolicyVpn\Apply), its addresses are set in the interface editor.
 */
class PolicyVpn extends BaseModel
{
    const DEVICE_PREFIX = 'ipsec';
    const REQID_FIRST = 1000;
    /* phase 2 settings all selectors of a tunnel share (they are negotiated as one SA) */
    const SHARED_SELECTOR_FIELDS = [
        'proposals', 'pfs', 'dh_groups', 'pq_ke', 'replay', 'auto_negotiate', 'keepalive', 'keylife_type', 'keylife_seconds', 'keylife_kbytes',
    ];

    /**
     * @return array interface key => [descr, device] usable as outgoing interface (enabled, not loopback, not one of
     *               our tunnel interfaces)
     */
    public static function outgoingInterfaces(): array
    {
        $result = [];
        $cfg = Config::getInstance()->object();
        foreach ($cfg->interfaces->children() as $key => $node) {
            $dev = (string)$node->if;
            if (empty((string)$node->enable) || $dev === '' || $dev === 'lo0' || str_starts_with($dev, self::DEVICE_PREFIX) ||
                !empty((string)$node->virtual)) {
                continue;
            }
            $result[$key] = ['descr' => (string)$node->descr ?: strtoupper($key), 'device' => $dev];
        }
        return $result;
    }

    /**
     * @param string $uuid tunnel uuid
     * @return array selectors of the tunnel (uuid => node), configuration order
     */
    public function selectorsOf(string $uuid): array
    {
        $result = [];
        foreach ($this->selectors->selector->iterateItems() as $sid => $sel) {
            if ((string)$sel->tunnel === $uuid) {
                $result[$sid] = $sel;
            }
        }
        return $result;
    }

    /**
     * @param string $value selector address: CIDR, host or range a-b
     * @return string|null family (inet / inet6) or null when invalid
     */
    public static function selectorFamily(string $value): ?string
    {
        $value = trim($value);
        if (strpos($value, '-') !== false) {
            [$a, $b] = array_map('trim', explode('-', $value, 2));
            if (Util::isIpAddress($a) && Util::isIpAddress($b) && Util::isIpv6Address($a) === Util::isIpv6Address($b)) {
                return Util::isIpv6Address($a) ? 'inet6' : 'inet';
            }
            return null;
        }
        if (Util::isSubnet($value) || Util::isIpAddress($value)) {
            return Util::isIpv6Address(explode('/', $value)[0]) ? 'inet6' : 'inet';
        }
        return null;
    }

    /**
     * @return array tunnel uuid => tunnel interface device for the tunnels with a reqid
     */
    public function devices(): array
    {
        $result = [];
        foreach ($this->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            if ((string)$tunnel->reqid !== '') {
                $result[$uuid] = self::DEVICE_PREFIX . (string)$tunnel->reqid;
            }
        }
        return $result;
    }

    /**
     * {@inheritdoc}
     */
    public function performValidation($validateFullModel = false)
    {
        $messages = parent::performValidation($validateFullModel);
        $ifs = self::outgoingInterfaces();
        foreach ($this->tunnels->tunnel->iterateItems() as $uuid => $tunnel) {
            $sels = $this->selectorsOf($uuid);
            $selChanged = false;
            foreach ($sels as $sel) {
                $selChanged = $selChanged || $sel->isFieldChanged();
            }
            if (!$validateFullModel && !$tunnel->isFieldChanged() && !$selChanged) {
                continue;
            }
            $ref = $tunnel->__reference;
            $family = (string)$tunnel->family;
            $name = (string)$tunnel->name;
            if (preg_match('/^con[0-9]+$/i', $name)) {
                $messages->appendMessage(new Message(gettext('This name is reserved, choose another one.'), $ref . '.name'));
            }
            if ((string)$tunnel->type === 'static') {
                $gw = trim((string)$tunnel->remote_gateway);
                $ok = $family === 'inet' ? Util::isIpv4Address($gw) : Util::isIpv6Address($gw);
                if (!$ok) {
                    $messages->appendMessage(new Message(
                        $family === 'inet' ? gettext('Enter the IPv4 address of the remote gateway.') : gettext('Enter the IPv6 address of the remote gateway.'),
                        $ref . '.remote_gateway'
                    ));
                } elseif (in_array($gw, ['0.0.0.0', '::'], true)) {
                    $messages->appendMessage(new Message(gettext('Enter the address of the remote gateway.'), $ref . '.remote_gateway'));
                }
            } elseif ((string)$tunnel->type === 'ddns' && trim((string)$tunnel->remote_fqdn) === '') {
                $messages->appendMessage(new Message(gettext('Enter the DNS name of the remote gateway.'), $ref . '.remote_fqdn'));
            } elseif ((string)$tunnel->type === 'dialup') {
                $this->validateDialup($tunnel, $ref, $messages);
            }
            $pid = trim((string)$tunnel->peer_id);
            $ptype = (string)$tunnel->peer_id_type;
            if ($pid !== '' && !preg_match('/^[a-z0-9]+:/i', $pid)) {
                if ($ptype === 'ip' && !Util::isIpAddress($pid)) {
                    $messages->appendMessage(new Message(gettext('Enter an IP address as peer ID.'), $ref . '.peer_id'));
                } elseif ($ptype !== 'dn' && !($ptype === 'auto' && strpos($pid, '=') !== false) && preg_match('/[\s,=]/', $pid)) {
                    $messages->appendMessage(new Message(gettext('Spaces, commas and = are only allowed in a distinguished name.'), $ref . '.peer_id'));
                }
            }
            if (!isset($ifs[(string)$tunnel->interface])) {
                $messages->appendMessage(new Message(gettext('Select an enabled interface.'), $ref . '.interface'));
            }
            if ((string)$tunnel->local_gateway_mode === 'specify') {
                $lg = trim((string)$tunnel->local_gateway);
                if (!($family === 'inet' ? Util::isIpv4Address($lg) : Util::isIpv6Address($lg))) {
                    $messages->appendMessage(new Message(
                        $family === 'inet' ? gettext('Enter an IPv4 address of this firewall.') : gettext('Enter an IPv6 address of this firewall.'),
                        $ref . '.local_gateway'
                    ));
                }
            }
            if ((string)$tunnel->auth_method === 'psk') {
                if ($tunnel->psk->getValue() === '') {
                    $messages->appendMessage(new Message(gettext('Enter the pre-shared key.'), $ref . '.psk'));
                }
            } else {
                if ((string)$tunnel->certificate === '') {
                    $messages->appendMessage(new Message(gettext('Select the certificate of this firewall.'), $ref . '.certificate'));
                }
                /* dial-up users signing in with EAP need no client certificate */
                $eapUsers = (string)$tunnel->type === 'dialup' && (string)$tunnel->ike_version === '2' && !empty((string)$tunnel->eap);
                if ((string)$tunnel->peer_ca === '' && !$eapUsers) {
                    $messages->appendMessage(new Message(gettext('Select the CA that issued the peer certificate.'), $ref . '.peer_ca'));
                }
            }
            $tokens = Algorithms::tokens((string)$tunnel->proposals);
            if (empty($tokens) || count($tokens) > 10) {
                $messages->appendMessage(new Message(gettext('Add 1 to 10 proposals.'), $ref . '.proposals'));
            }
            foreach ($tokens as $token) {
                if (Algorithms::ike($token) === null) {
                    $messages->appendMessage(new Message(sprintf(gettext('%s is not a phase 1 proposal.'), strtoupper($token)), $ref . '.proposals'));
                } elseif ((string)$tunnel->ike_version === '1' && in_array(explode('-', $token)[0], Algorithms::AEAD, true)) {
                    $messages->appendMessage(new Message(sprintf(
                        gettext('%s can not be used in phase 1 with IKE version 1 (IKEv1 has no authenticated encryption for the IKE SA); it works in phase 2.'),
                        strtoupper($token)
                    ), $ref . '.proposals'));
                }
            }
            $this->checkGroups((string)$tunnel->dh_groups, $ref . '.dh_groups', $messages, true);
            if ((string)$tunnel->ike_version === '1' && Algorithms::pq((string)$tunnel->pq_ke)[1]) {
                $messages->appendMessage(new Message(
                    gettext('A required post-quantum key exchange needs IKE version 2 (IKEv1 has no additional key exchanges).'),
                    $ref . '.pq_ke'
                ));
            }
            foreach (['tunnel_ip' => 'inet', 'tunnel_remote' => 'inet', 'tunnel_ip6' => 'inet6', 'tunnel_remote6' => 'inet6'] as $f => $fam) {
                $v = trim((string)$tunnel->$f);
                $base = explode('/', $v)[0];
                if ($v !== '' && !($fam === 'inet' ? Util::isIpv4Address($base) : Util::isIpv6Address($base))) {
                    $messages->appendMessage(new Message(gettext('Enter a valid address.'), $ref . '.' . $f));
                }
            }

            /* phase 2 selectors */
            if (empty($sels)) {
                $messages->appendMessage(new Message(gettext('Add at least one phase 2 selector.'), $ref . '.selectors'));
            }
            $names = [];
            /* one SA pair per tunnel interface (SwanctlConfig): the selectors share the advanced phase 2 settings */
            $firstSel = null;
            if (count($sels) > 1 && (string)$tunnel->ike_version === '1') {
                $messages->appendMessage(new Message(
                    gettext('IKE version 1 negotiates one address pair per SA and the tunnel interface uses a single SA: use one selector (e.g. 0.0.0.0/0 or ::/0) or IKE version 2.'),
                    $ref . '.selectors'
                ));
            }
            foreach ($sels as $sid => $sel) {
                if ($firstSel === null) {
                    $firstSel = $sel;
                } else {
                    foreach (self::SHARED_SELECTOR_FIELDS as $f) {
                        if (($f === 'dh_groups' || $f === 'pq_ke') && empty((string)$sel->pfs)) {
                            continue;
                        }
                        $a = $f === 'proposals' || $f === 'dh_groups' ? Algorithms::tokens((string)$sel->$f) : (string)$sel->$f;
                        $b = $f === 'proposals' || $f === 'dh_groups' ? Algorithms::tokens((string)$firstSel->$f) : (string)$firstSel->$f;
                        if ($a != $b) {
                            $messages->appendMessage(new Message(sprintf(
                                gettext('Selector %s: all selectors of a tunnel share one SA, so its advanced settings (proposals, PFS, Diffie-Hellman groups, replay detection, auto-negotiate, keep alive, key lifetime) must be the same as in selector %s.'),
                                (string)$sel->name,
                                (string)$firstSel->name
                            ), $sel->__reference . '.' . $f));
                            break;
                        }
                    }
                }
                $sref = $sel->__reference;
                $sname = (string)$sel->name;
                if (isset($names[strtolower($sname)])) {
                    $messages->appendMessage(new Message(sprintf(gettext('Selector %s: the name is used twice.'), $sname), $sref . '.name'));
                }
                $names[strtolower($sname)] = true;
                foreach (['local', 'remote'] as $side) {
                    $fam = self::selectorFamily((string)$sel->$side);
                    if ($fam === null) {
                        $messages->appendMessage(new Message(sprintf(
                            gettext('Selector %s: enter a subnet, an address or a range as %s address.'),
                            $sname,
                            $side === 'local' ? gettext('local') : gettext('remote')
                        ), $sref . '.' . $side));
                    } elseif ($fam !== self::selectorFamily((string)$sel->{$side === 'local' ? 'remote' : 'local'}) && $side === 'remote') {
                        $messages->appendMessage(new Message(sprintf(gettext('Selector %s: local and remote address must be of the same IP version.'), $sname), $sref . '.remote'));
                    }
                }
                $ptokens = Algorithms::tokens((string)$sel->proposals);
                if (empty($ptokens) || count($ptokens) > 10) {
                    $messages->appendMessage(new Message(sprintf(gettext('Selector %s: add 1 to 10 proposals.'), $sname), $sref . '.proposals'));
                }
                foreach ($ptokens as $token) {
                    if (Algorithms::esp($token) === null) {
                        $messages->appendMessage(new Message(sprintf(gettext('Selector %s: %s is not a phase 2 proposal.'), $sname, strtoupper($token)), $sref . '.proposals'));
                    } elseif ((string)$tunnel->ike_version === '1' && in_array($token, Algorithms::P2_NOT_IKEV1, true)) {
                        $messages->appendMessage(new Message(sprintf(
                            gettext('Selector %s: %s can not be negotiated with IKE version 1 (it has no IKEv1 identifier).'),
                            $sname,
                            strtoupper($token)
                        ), $sref . '.proposals'));
                    }
                }
                if (!empty((string)$sel->pfs)) {
                    $this->checkGroups((string)$sel->dh_groups, $sref . '.dh_groups', $messages, true, $sname);
                    if ((string)$tunnel->ike_version === '1' && Algorithms::pq((string)$sel->pq_ke)[1]) {
                        $messages->appendMessage(new Message(sprintf(
                            gettext('Selector %s: a required post-quantum key exchange needs IKE version 2.'),
                            $sname
                        ), $sref . '.pq_ke'));
                    }
                }
                if ((int)(string)$sel->protocol === 0 && ((int)(string)$sel->local_port !== 0 || (int)(string)$sel->remote_port !== 0)) {
                    $messages->appendMessage(new Message(sprintf(gettext('Selector %s: ports need a protocol.'), $sname), $sref . '.protocol'));
                }
            }
        }
        /* selectors of tunnels that do not exist (anymore) */
        $tunnels = [];
        foreach ($this->tunnels->tunnel->iterateItems() as $uuid => $t) {
            $tunnels[$uuid] = true;
        }
        foreach ($this->selectors->selector->iterateItems() as $sel) {
            if (($validateFullModel || $sel->isFieldChanged()) && !isset($tunnels[(string)$sel->tunnel])) {
                $messages->appendMessage(new Message(gettext('The tunnel of this selector does not exist.'), $sel->__reference . '.tunnel'));
            }
        }
        return $messages;
    }

    /**
     * dial-up (remote access) settings, see PolicyVpn\Dialup
     */
    private function validateDialup($tunnel, string $ref, $messages): void
    {
        /*
         * Dial-up tunnels on the same local address and IKE version are told apart by the peer ID the client sends
         * (strongSwan prefers the exact ID match, a tunnel accepting any peer ID is the fallback): only one of them may
         * accept any peer ID, and two may not accept the same one. Otherwise a client can end up in the wrong tunnel
         * (e.g. a certificate tunnel answering a pre-shared key client).
         */
        $addr = fn($t) => (string)$t->interface . '|' . ((string)$t->local_gateway_mode === 'specify' ? trim((string)$t->local_gateway) : '') .
            '|' . (string)$t->ike_version;
        /* reported on the tunnel being changed (existing conflicts do not block saving other tunnels) */
        foreach ($tunnel->isFieldChanged() ? $this->tunnels->tunnel->iterateItems() : [] as $other) {
            if ($other === $tunnel || (string)$other->type !== 'dialup' || $addr($other) !== $addr($tunnel)) {
                continue;
            }
            $mine = trim((string)$tunnel->peer_id) !== '' ? SwanctlConfig::peerId($tunnel) : '';
            $theirs = trim((string)$other->peer_id) !== '' ? SwanctlConfig::peerId($other) : '';
            if (strtolower($mine) === strtolower($theirs)) {
                $messages->appendMessage(new Message(sprintf(
                    $mine === '' ? gettext('Dial-up tunnel %s on the same address and IKE version also accepts any peer ID: give one of them a specific peer ID (the ID the clients send), otherwise clients may end up in the wrong tunnel.')
                        : gettext('Dial-up tunnel %s on the same address and IKE version accepts the same peer ID.'),
                    (string)$other->name
                ), $ref . '.peer_id'));
            }
        }
        $users = (string)$tunnel->ike_version === '2' ? !empty((string)$tunnel->eap) : (string)$tunnel->xauth !== 'disable';
        if ($users) {
            $group = trim((string)$tunnel->user_group);
            $found = $group !== '' && class_exists('OPNsense\\PolicyUser\\PolicyUser') &&
                (new \OPNsense\PolicyUser\PolicyUser())->getGroupByName($group) !== null;
            if (!$found) {
                $messages->appendMessage(new Message(gettext('Select the user group whose users may connect.'), $ref . '.user_group'));
            }
        }
        if (empty((string)$tunnel->mode_cfg)) {
            return;
        }
        $pools = 0;
        foreach (['pool4' => 'inet', 'pool6' => 'inet6'] as $f => $fam) {
            $v = trim((string)$tunnel->$f);
            if ($v === '') {
                continue;
            }
            $pools++;
            $b = Dialup::poolBounds($v);
            if ($b === null || Util::isIpv6Address($b[0]) !== ($fam === 'inet6')) {
                $messages->appendMessage(new Message(
                    $fam === 'inet' ? gettext('Enter an IPv4 subnet (198.51.100.0/24) or a range (198.51.100.10-198.51.100.200).')
                        : gettext('Enter an IPv6 subnet (2001:db8:30::/64) or a range.'),
                    $ref . '.' . $f
                ));
                continue;
            }
            /* client addresses must not be addresses of this firewall's networks or of another dial-up tunnel */
            foreach ($this->tunnels->tunnel->iterateItems() as $other) {
                if ($other === $tunnel || (string)$other->type !== 'dialup' || trim((string)$other->$f) === '') {
                    continue;
                }
                $ob = Dialup::poolBounds((string)$other->$f);
                if ($ob !== null && strcmp(inet_pton($b[0]), inet_pton($ob[1])) <= 0 && strcmp(inet_pton($ob[0]), inet_pton($b[1])) <= 0) {
                    $messages->appendMessage(new Message(sprintf(gettext('Overlaps the client address range of tunnel %s.'), (string)$other->name), $ref . '.' . $f));
                }
            }
        }
        if ($pools === 0) {
            $messages->appendMessage(new Message(gettext('Enter a client address range (IPv4, IPv6 or both).'), $ref . '.pool4'));
        }
        if ((string)$tunnel->dns_mode === 'specify') {
            $servers = array_filter(array_map('trim', preg_split('/[\s,]+/', (string)$tunnel->dns_servers)));
            if (empty($servers) || count($servers) > 4) {
                $messages->appendMessage(new Message(gettext('Enter 1 to 4 DNS servers.'), $ref . '.dns_servers'));
            }
            foreach ($servers as $s) {
                if (!Util::isIpAddress($s)) {
                    $messages->appendMessage(new Message(sprintf(gettext('%s is not an IP address.'), $s), $ref . '.dns_servers'));
                }
            }
        }
        if (!empty((string)$tunnel->split_tunnel)) {
            $split = Dialup::splitNetworks($tunnel)['ts'];
            if (empty($split['inet']) && empty($split['inet6'])) {
                $messages->appendMessage(new Message(gettext('Add the networks the clients reach through the tunnel (address objects of type host or network, or subnets), or switch split tunnel off.'), $ref . '.split_networks'));
            }
        }
    }

    private function checkGroups(string $list, string $field, $messages, bool $required, string $prefix = '')
    {
        $nums = Algorithms::tokens($list);
        $pre = $prefix !== '' ? sprintf(gettext('Selector %s: '), $prefix) : '';
        if ($required && empty($nums)) {
            $messages->appendMessage(new Message($pre . gettext('Select at least one Diffie-Hellman group.'), $field));
        }
        foreach ($nums as $num) {
            if (!ctype_digit($num) || !isset(Algorithms::DH_GROUPS[(int)$num])) {
                $messages->appendMessage(new Message($pre . sprintf(gettext('Diffie-Hellman group %s is not offered.'), $num), $field));
            }
        }
    }
}
