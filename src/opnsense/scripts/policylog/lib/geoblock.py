"""
    Copyright (c) 2026 Boundgate contributors
    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
     this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
     notice, this list of conditions and the following disclaimer in the
     documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
    INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
    AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
    AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
    OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.


    --------------------------------------------------------------------------------------
    Geo Blocking (Security Profiles > Geo Blocking, module PolicyGeo): its block rules sit in inline anchors whose
    innermost name the filter log reports (\\OPNsense\\PolicyGeo\\Filter::anchorName()):
      g<kind><profile 6 hex>[<policy 6 hex>]
      kind s / d: firewall policy, source / destination address checked
      kind i / o: traffic to / from the firewall (with a policy part: a Local-In policy, without: the Local-In
                  Geo Blocking setting)
    This module maps a name to the profile and the policy, from the configuration (re-read when it changes).
"""
import os
import re
import xml.etree.ElementTree as ET
from . import common

ANCHOR_RE = re.compile(r'^g([sdio])([0-9a-f]{6})([0-9a-f]{6})?$')


class GeoBlocks:
    def __init__(self):
        self.mtime = None
        self.profiles = {}      # 6 hex => (uuid, name)
        self.policies = {}      # 6 hex => (uuid, name, sequence, 'forward' | 'localin')

    def refresh(self):
        try:
            mtime = os.path.getmtime(common.CONFIG_FILE)
        except OSError:
            return
        if mtime == self.mtime:
            return
        try:
            root = ET.parse(common.CONFIG_FILE).getroot()
        except (ET.ParseError, OSError):
            return
        self.mtime = mtime
        profiles = {}
        for node in root.findall('OPNsense/PolicyGeo/profiles/profile'):
            uuid = (node.get('uuid') or '').lower()
            if uuid:
                profiles[uuid.replace('-', '')[:6]] = (uuid, node.findtext('name') or '')
        policies = {}
        for path, kind in (('OPNsense/Policy/Policy/policies/policy', 'forward'),
                           ('OPNsense/Policy/LocalIn/policies/policy', 'localin')):
            for node in root.findall(path):
                uuid = (node.get('uuid') or '').lower()
                if uuid:
                    policies[uuid.replace('-', '')[:6]] = (uuid, node.findtext('name') or '', node.findtext('sequence') or '', kind)
        self.profiles = profiles
        self.policies = policies

    def parse(self, anchor):
        """ :param anchor: anchor name of a filter log record
            :return: None or dict kind (s, d, i, o), scope (forward, localin, setting), profile_uuid, profile_name,
                     profile_id (6 hex), policy_uuid, policy_name, policy_seq, remote (src | dst)
        """
        match = ANCHOR_RE.match(anchor or '')
        if match is None:
            return None
        self.refresh()
        kind, prof, pol = match.group(1), match.group(2), match.group(3)
        profile = self.profiles.get(prof, (None, ''))
        policy = self.policies.get(pol, (None, '', '', None)) if pol else (None, '', '', None)
        if kind in ('s', 'd'):
            scope = 'forward'
        else:
            scope = 'localin' if pol else 'setting'
        return {
            'kind': kind, 'scope': scope, 'profile_id': prof, 'profile_uuid': profile[0], 'profile_name': profile[1],
            'policy_uuid': policy[0], 'policy_name': policy[1],
            'policy_seq': int(policy[2]) if str(policy[2]).isdigit() else None,
            'remote': 'dst' if kind in ('d', 'o') else 'src',
        }
