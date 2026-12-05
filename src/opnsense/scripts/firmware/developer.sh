#!/bin/sh

# Copyright (C) 2026 Boundgate contributors
# All rights reserved.
#
# Redistribution and use in source and binary forms, with or without
# modification, are permitted provided that the following conditions are met:
#
# 1. Redistributions of source code must retain the above copyright notice,
#    this list of conditions and the following disclaimer.
#
# 2. Redistributions in binary form must reproduce the above copyright
#    notice, this list of conditions and the following disclaimer in the
#    documentation and/or other materials provided with the distribution.
#
# THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES,
# INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY
# AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
# AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY,
# OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
# SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
# INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
# CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
# ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
# POSSIBILITY OF SUCH DAMAGE.


# Developer mode of this firewall (hidden: not shown in the web interface, the console menu or the
# documentation). The flag <system><developer>1</developer></system> is kept only here and read by
#   - scripts/firmware/repos/Boundgate.sh: the product repository uses the Feature channel (every build)
#     instead of the Mature channel
#   - models/OPNsense/PolicyUi/Menu/Menu.php: the To Sort menu section is shown
#
#   developer.sh on | off | status

FLAG=system.developer

case "${1:-}" in
status)
	[ "$(/usr/local/sbin/pluginctl -g "${FLAG}" 2> /dev/null)" = 1 ] && echo on || echo off
	exit 0
	;;
on|off)
	;;
*)
	echo "usage: $(basename "$0") on|off|status" >&2
	exit 2
	;;
esac

MODE=$1 /usr/local/bin/php <<'PHP'
<?php
require_once('script/load_phalcon.php');
$cfg = OPNsense\Core\Config::getInstance();
$system = $cfg->object()->system;
if (getenv('MODE') === 'on') {
    $system->developer = '1';
} elseif (isset($system->developer)) {
    unset($system->developer);
}
$cfg->save();
PHP

# apply: repository channel (firmware configuration), the next update check uses it
/usr/local/sbin/configctl firmware reload > /dev/null
"$0" status
