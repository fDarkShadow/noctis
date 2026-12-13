#!/usr/bin/env python3
"""Dahua web login mock (POST /RPC2_Login, global.login two-step exchange).

DAHUA_MODE: vuln (admin/admin and admin/000000 accepted, or the passwords of DAHUA_DEFAULTS, Default MD5 digest) |
vuln_basic (same accounts, Basic = base64(user:password)) |
patched (the default passwords are refused) | blanket (honeypot: every login accepted) |
other (not a Dahua device: 404)
"""
import base64
import hashlib
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DAHUA_MODE", "patched")
REALM = "Login to NOCTISDVR"
RANDOM = "1948372650"
SESSION = 2418335
DEFAULTS = tuple(os.environ.get("DAHUA_DEFAULTS", "admin,000000").split(","))


def md5u(s):
    return hashlib.md5(s.encode()).hexdigest().upper()


def accepted(params):
    user = params.get("userName", "")
    pw = params.get("password", "")
    if MODE == "blanket":
        return True
    if user != "admin" or MODE == "patched":
        return False
    for good in DEFAULTS:
        if MODE == "vuln_basic":
            want = base64.b64encode(("admin:" + good).encode()).decode()
        else:
            want = md5u("admin:%s:%s" % (RANDOM, md5u("admin:%s:%s" % (REALM, good))))
        if pw == want:
            return True
    return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "other" or self.path != "/RPC2_Login":
            self._send(404, b"Not Found")
            return
        try:
            req = json.loads(raw)
        except ValueError:
            self._send(200, {"result": False, "error": {"code": 268632064}, "id": 0})
            return
        params = req.get("params", {})
        rid = req.get("id", 0)
        if params.get("password", "") == "":
            enc = "Basic" if MODE == "vuln_basic" else "Default"
            p = {"encryption": enc}
            if enc == "Default":
                p.update({"random": RANDOM, "realm": REALM})
            self._send(200, {"error": {"code": 268632079, "message": "Component error: password not valid!"},
                             "id": rid, "params": p, "result": False, "session": SESSION})
        elif accepted(params):
            self._send(200, {"id": rid, "params": None, "result": True, "session": SESSION})
        else:
            self._send(200, {"error": {"code": 268632085, "message": "Component error: login failed!"},
                             "id": rid, "result": False, "session": SESSION})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
