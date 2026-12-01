"""Small API client for the CI test firewall (URL and credentials from the environment, see vm.sh creds)."""
import base64
import json
import os
import ssl
import urllib.error
import urllib.request

BASE = os.environ.get("BG_URL", "https://127.0.0.1:10443").rstrip("/")
AUTH = "Basic " + base64.b64encode(
    ("%s:%s" % (os.environ.get("BG_API_KEY", ""), os.environ.get("BG_API_SECRET", ""))).encode()).decode()
CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


class ApiError(Exception):
    pass


def call(method, path, body=None, timeout=300, raw=False):
    """ (status, parsed JSON or text) """
    data = None
    headers = {"Authorization": AUTH}
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    elif method == "POST":
        data = b""
    req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, context=CTX, timeout=timeout) as resp:
            status, text = resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        status, text = exc.code, exc.read().decode("utf-8", "replace")
    if raw:
        return status, text
    try:
        return status, (json.loads(text) if text else {})
    except ValueError:
        return status, {"raw": text[:400]}


def get(path):
    status, res = call("GET", path)
    if status != 200:
        raise ApiError("HTTP %d GET %s: %s" % (status, path, json.dumps(res)[:400]))
    return res


def post(path, body=None):
    status, res = call("POST", path, body)
    if status != 200:
        raise ApiError("HTTP %d POST %s: %s" % (status, path, json.dumps(res)[:400]))
    return res
