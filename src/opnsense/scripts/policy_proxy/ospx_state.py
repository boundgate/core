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

    Per-client state of the web filter actions that depend on the user (urlcheck.py "user" helper, portal.py):

        tokens   one-time confirmation tokens of the warning / authentication pages: bound to the web filter
                 profile, the client address and the host the page was shown for, short lived (TOKEN_TTL)
        grants   what a client may pass after "Proceed" (kind warn), a login (kind auth) or an override sign-in
                 (kind override, with the user name): profile, client,
                 scope (cat:<category> or dom:<domain>), until "expires" (warning interval of the profile)
        quota    used time per day, profile, client and category (active minutes, see Quota in urlcheck.py)
        failures failed logins per client (rate limit of the login page)

    One sqlite file (WAL, shared by the helper processes and the portal), survives restarts. Rows expire and
    every table is capped (oldest rows go first), the file can not grow without bounds.
"""

import os
import secrets
import sqlite3
import time

STATE_DIR = '/var/db/ospolicy_proxy/state'
STATE_DB = STATE_DIR + '/state.db'
TOKEN_TTL = 600
TOKEN_REUSE = 120
MAX_TOKENS = 4000
MAX_GRANTS = 20000
MAX_QUOTA = 20000
MAX_FAILURES = 2000
PURGE_INTERVAL = 30

SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
    token TEXT PRIMARY KEY, kind TEXT NOT NULL, profile TEXT NOT NULL, client TEXT NOT NULL, host TEXT NOT NULL,
    scopes TEXT NOT NULL, categories TEXT NOT NULL, url TEXT NOT NULL, listener TEXT NOT NULL,
    created REAL NOT NULL, expires REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS tokens_lookup ON tokens (profile, client, url);
CREATE INDEX IF NOT EXISTS tokens_expires ON tokens (expires);
CREATE TABLE IF NOT EXISTS grants (
    profile TEXT NOT NULL, client TEXT NOT NULL, kind TEXT NOT NULL, scope TEXT NOT NULL, user TEXT NOT NULL DEFAULT '',
    created REAL NOT NULL, expires REAL NOT NULL, PRIMARY KEY (profile, client, kind, scope)
);
CREATE INDEX IF NOT EXISTS grants_expires ON grants (expires);
CREATE TABLE IF NOT EXISTS quota (
    day TEXT NOT NULL, profile TEXT NOT NULL, client TEXT NOT NULL, category TEXT NOT NULL,
    used INTEGER NOT NULL, last INTEGER NOT NULL, PRIMARY KEY (day, profile, client, category)
);
CREATE TABLE IF NOT EXISTS failures (client TEXT NOT NULL, time REAL NOT NULL);
CREATE INDEX IF NOT EXISTS failures_client ON failures (client, time);
"""


class State:
    def __init__(self, path=STATE_DB):
        self.path = path
        self.db = None
        self.next_purge = 0

    def conn(self):
        if self.db is None:
            os.makedirs(os.path.dirname(self.path), mode=0o750, exist_ok=True)
            old = os.umask(0o077)
            try:
                self.db = sqlite3.connect(self.path, timeout=2, isolation_level=None)
            finally:
                os.umask(old)
            self.db.execute('PRAGMA journal_mode=WAL')
            self.db.execute('PRAGMA synchronous=NORMAL')
            self.db.executescript(SCHEMA)
        return self.db

    def close(self):
        if self.db is not None:
            self.db.close()
            self.db = None

    def _purge(self, now):
        if now < self.next_purge:
            return
        self.next_purge = now + PURGE_INTERVAL
        db = self.conn()
        db.execute('DELETE FROM tokens WHERE expires < ?', [now])
        db.execute('DELETE FROM grants WHERE expires < ?', [now])
        db.execute('DELETE FROM quota WHERE day <> ?', [time.strftime('%Y-%m-%d', time.localtime(now))])
        db.execute('DELETE FROM failures WHERE time < ?', [now - 3600])
        for table, limit, order in (('tokens', MAX_TOKENS, 'created'), ('grants', MAX_GRANTS, 'created'),
                                    ('quota', MAX_QUOTA, 'last'), ('failures', MAX_FAILURES, 'time')):
            db.execute(
                'DELETE FROM %s WHERE rowid IN (SELECT rowid FROM %s ORDER BY %s DESC LIMIT -1 OFFSET ?)'
                % (table, table, order), [limit]
            )

    # tokens ----------------------------------------------------------------------------------------------

    def issue(self, kind, profile, client, host, scopes, categories, url, listener):
        """ :return: token of a confirmation page, an unused one of the same page is reused (sub requests,
        reloads) while it is valid for at least TOKEN_REUSE seconds """
        now = time.time()
        self._purge(now)
        db = self.conn()
        row = db.execute(
            'SELECT token FROM tokens WHERE profile = ? AND client = ? AND url = ? AND kind = ? AND scopes = ? '
            'AND expires > ? ORDER BY expires DESC LIMIT 1', [profile, client, url, kind, ' '.join(scopes), now + TOKEN_REUSE]
        ).fetchone()
        if row:
            return row[0]
        token = secrets.token_urlsafe(24)
        db.execute(
            'INSERT INTO tokens (token, kind, profile, client, host, scopes, categories, url, listener, created, '
            'expires) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
            [token, kind, profile, client, host, ' '.join(scopes), ' '.join(categories), url, listener, now,
             now + TOKEN_TTL]
        )
        return token

    def peek(self, token):
        """ :return: dict of a valid (unexpired) token or None """
        if not token or len(token) > 64:
            return None
        row = self.conn().execute(
            'SELECT kind, profile, client, host, scopes, categories, url, listener, expires FROM tokens '
            'WHERE token = ? AND expires > ?', [token, time.time()]
        ).fetchone()
        if row is None:
            return None
        keys = ('kind', 'profile', 'client', 'host', 'scopes', 'categories', 'url', 'listener', 'expires')
        result = dict(zip(keys, row))
        result['scopes'] = result['scopes'].split()
        result['categories'] = result['categories'].split()
        return result

    def consume(self, token):
        """ :return: dict of the token when it was valid, the token is gone afterwards (one-time) """
        db = self.conn()
        db.execute('BEGIN IMMEDIATE')
        try:
            result = self.peek(token)
            db.execute('DELETE FROM tokens WHERE token = ?', [token])
            db.execute('COMMIT')
        except Exception:
            db.execute('ROLLBACK')
            raise
        return result

    # grants ----------------------------------------------------------------------------------------------

    def grant(self, profile, client, kind, scopes, duration, user=''):
        now = time.time()
        self._purge(now)
        db = self.conn()
        for scope in scopes:
            db.execute(
                'INSERT OR REPLACE INTO grants (profile, client, kind, scope, user, created, expires) '
                'VALUES (?, ?, ?, ?, ?, ?, ?)', [profile, client, kind, scope, user, now, now + duration]
            )

    def granted(self, profile, client, kind, scopes):
        """ :return: the scopes (of the given ones) with a valid grant """
        if not scopes:
            return set()
        rows = self.conn().execute(
            'SELECT scope FROM grants WHERE profile = ? AND client = ? AND kind = ? AND expires > ? AND scope IN (%s)'
            % ','.join('?' * len(scopes)), [profile, client, kind, time.time()] + list(scopes)
        ).fetchall()
        return {r[0] for r in rows}

    def granted_users(self, profile, client, kind, scopes):
        """ :return: user names of the valid grants of the given scopes (newest first) """
        if not scopes:
            return []
        rows = self.conn().execute(
            'SELECT user FROM grants WHERE profile = ? AND client = ? AND kind = ? AND expires > ? AND scope IN (%s) '
            'ORDER BY created DESC' % ','.join('?' * len(scopes)), [profile, client, kind, time.time()] + list(scopes)
        ).fetchall()
        return [r[0] for r in rows if r[0]]

    def revoke_others(self, profile, client, kind, user):
        """ end the grants of other users on a client (override scope "user": the grant follows the user) """
        self.conn().execute('DELETE FROM grants WHERE profile = ? AND client = ? AND kind = ? AND user <> ?',
                            [profile, client, kind, user])

    # quota -----------------------------------------------------------------------------------------------

    def quota_use(self, profile, client, category, step=60):
        """ count the current minute (once) for client and category, :return: seconds used today """
        now = time.time()
        self._purge(now)
        minute = int(now // step)
        day = time.strftime('%Y-%m-%d', time.localtime(now))
        db = self.conn()
        row = db.execute(
            'SELECT used, last FROM quota WHERE day = ? AND profile = ? AND client = ? AND category = ?',
            [day, profile, client, category]
        ).fetchone()
        if row is None:
            db.execute('INSERT OR IGNORE INTO quota (day, profile, client, category, used, last) VALUES (?, ?, ?, ?, ?, ?)',
                       [day, profile, client, category, step, minute])
            return step
        used, last = row
        if last != minute:
            used += step
            db.execute('UPDATE quota SET used = ?, last = ? WHERE day = ? AND profile = ? AND client = ? AND category = ?',
                       [used, minute, day, profile, client, category])
        return used

    def quota_used(self, profile, client, category):
        day = time.strftime('%Y-%m-%d')
        row = self.conn().execute(
            'SELECT used FROM quota WHERE day = ? AND profile = ? AND client = ? AND category = ?',
            [day, profile, client, category]
        ).fetchone()
        return row[0] if row else 0

    # login rate limit ------------------------------------------------------------------------------------

    def failed(self, client):
        self.conn().execute('INSERT INTO failures (client, time) VALUES (?, ?)', [client, time.time()])

    def failures(self, client, window=300):
        row = self.conn().execute('SELECT COUNT(*) FROM failures WHERE client = ? AND time > ?',
                                  [client, time.time() - window]).fetchone()
        return row[0] if row else 0
