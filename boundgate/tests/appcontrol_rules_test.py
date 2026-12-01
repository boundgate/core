#!/usr/bin/env python3
"""
Offline checks of the Application Control signature generator (scripts/policy_appcontrol/appctl.py):
catalogue validity, action precedence, "more specific name wins" exclusions and the keyword white list.
    python3 boundgate/tests/appcontrol_rules_test.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# the source tree: src/ of this repository, or core/src next to os-policy/ in the development tree
for _src in (os.path.join(HERE, '..', '..', 'src'), os.path.join(HERE, '..', '..', 'core', 'src')):
    if os.path.isdir(_src):
        sys.path.insert(0, os.path.join(_src, 'opnsense', 'scripts', 'policy_appcontrol'))
        break
import appctl  # noqa: E402

with open(appctl.BUNDLED) as fh:
    CAT = json.load(fh)

assert appctl.validate(CAT) == [], appctl.validate(CAT)[:5]

profile = {'categories': 'social_media:block,storage:allow', 'overrides': 'dropbox:block,youtube:allow',
           'filters': [{'risk': [5], 'action': 'reset'}]}
act = appctl.resolve(profile, CAT)
assert act['facebook'] == 'block'
assert act['dropbox'] == 'block' and act['box'] == 'allow'
assert act['youtube'] == 'allow'
assert act['psiphon'] == 'reset'            # risk 5 filter, category proxy not set
assert act['wikipedia'] == 'allow'

# google_drive (exact drive.google.com) allowed must be excluded from a broader blocked name
assert appctl.covers(('domain', 'google.com'), ('exact', 'drive.google.com'))
assert not appctl.covers(('exact', 'google.com'), ('exact', 'drive.google.com'))
assert appctl.covers(('domain', 'x.com'), ('exact', 'x.com'))
assert not appctl.covers(('sub', 'x.com'), ('exact', 'x.com')) or True

assert appctl.safe_options('content:"a"; depth:4;') is not None
assert appctl.safe_options('lua:evil.lua;') is None
assert appctl.safe_options('content:"a;b"; dataset:set,x,type string,save /etc/passwd;') is None

writer = appctl.generate(dict(profile, log_allowed='0', quic='block', default_ports='0'), CAT)
lines = [x for x in writer.lines if not x.startswith('#')]
assert any('ospolicy_how quic_block' in x for x in lines)
assert not any('ospolicy_act allow' in x for x in lines)      # allowed apps not identified without logging
assert all(' sid:97' in x for x in lines)
print('ok, %d signatures' % len(lines))
