#!/usr/local/bin/python3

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

    System: Settings, Email Service: send a test mail with the mail server settings of Monit
    (OPNsense.monit.general). usage: mailtest.py <recipient>
    Prints one JSON line {"status": "ok"|"error", "message": ...}; the password never appears in the output.
"""
import json
import re
import smtplib
import socket
import ssl
import sys
import xml.etree.ElementTree as ET
from email.message import EmailMessage


def result(status, message, secret=''):
    message = str(message)
    if secret:
        message = message.replace(secret, '***')
    print(json.dumps({'status': status, 'message': message[:500]}))
    # always 0: configd drops the output of a failing script_output action, the status is in the JSON
    sys.exit(0)


recipient = sys.argv[1] if len(sys.argv) > 1 else ''
if not re.match(r'^[^@\s"\'<>,;]{1,64}@[A-Za-z0-9.-]{1,253}$', recipient):
    result('error', 'invalid recipient')
try:
    root = ET.parse('/conf/config.xml').getroot()
except Exception as exc:
    result('error', 'configuration unreadable: %s' % exc)
general = root.find('./OPNsense/monit/general')
if general is None:
    result('error', 'no mail server configured')


def val(name, default=''):
    node = general.find(name)
    return (node.text or '').strip() if node is not None and node.text else default


server = val('mailserver', '127.0.0.1').split(',')[0]
port = int(val('port', '25') or 25)
username = val('username')
password = val('password')
use_ssl = val('ssl', '0') == '1'
verify = val('sslverify', '1') == '1'
hostname = (root.findtext('./system/hostname') or 'firewall') + '.' + (root.findtext('./system/domain') or 'local')

context = ssl.create_default_context()
if not verify:
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE

msg = EmailMessage()
msg['Subject'] = 'Test email from %s' % hostname
msg['From'] = username if '@' in username else 'firewall@%s' % hostname
msg['To'] = recipient
msg.set_content('This is a test email sent from System: Settings (Email Service) of %s.\n' % hostname)

try:
    if use_ssl:
        smtp = smtplib.SMTP_SSL(server, port, timeout=15, context=context)
    else:
        smtp = smtplib.SMTP(server, port, timeout=15)
        smtp.ehlo()
        if smtp.has_extn('starttls'):
            # like Monit: STARTTLS whenever the server offers it
            smtp.starttls(context=context)
            smtp.ehlo()
    if username and password:
        smtp.login(username, password)
    smtp.send_message(msg)
    smtp.quit()
except (smtplib.SMTPException, socket.error, ssl.SSLError, OSError) as exc:
    result('error', '%s: %s' % (type(exc).__name__, exc), password)
result('ok', 'test email sent to %s via %s:%d' % (recipient, server, port))
