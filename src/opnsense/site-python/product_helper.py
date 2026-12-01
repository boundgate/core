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

    Product identity for outbound requests: "<product>/<version> (<component>)", read from the
    product file the package build writes (/usr/local/opnsense/version/core).
"""
import json

PRODUCT_FILE = '/usr/local/opnsense/version/core'


def product():
    """ :return: (name, version) of the installed product """
    try:
        with open(PRODUCT_FILE) as fh:
            core = json.load(fh)
        return core.get('product_name') or 'Boundgate', core.get('product_version') or ''
    except (OSError, ValueError):
        return 'Boundgate', ''


def user_agent(component=None):
    """ :return: HTTP User-Agent, e.g. "Boundgate/2026.12.01001 (geocity)" """
    name, version = product()
    agent = '%s/%s' % (name, version) if version else name
    return '%s (%s)' % (agent, component) if component else agent
