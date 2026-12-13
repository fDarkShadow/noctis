#!/usr/bin/env python3
"""Hikvision ISAPI login mock for the default-credentials check (no CVE).

HIK_MODE
  vuln         challenge/response login (SHA-256, 100 iterations), the password is 12345
  vuln_salt    same with the salted "irreversible" scheme
  vuln_digest  HTTP Digest login on /ISAPI/Security/userCheck, the password is 12345
  patched      challenge/response login, the password was changed
  catchall     challenge/response login that accepts any password (the wrong-password control must catch it)
"""
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HIK_MODE", "patched")
PASSWORD = "12345" if MODE.startswith("vuln") else "Str0ng-Pass-7"
SID = "091322c23220371b3388"
CHALLENGE = "5fa3c9d41b7e8206a1d4c3b2e9f07a55"
SALT = "c6e0b1f9a2d84733"
ITER = 100
REALM = "DVRNVRDVS"
NONCE = "16c2671a88d919b48d011bfe56765a0e:1540569274326"
OK = "<?xml version='1.0' encoding='UTF-8'?>\n<SessionLogin><statusValue>200</statusValue><statusString>OK</statusString></SessionLogin>"
FAIL = "<?xml version='1.0' encoding='UTF-8'?>\n<SessionLogin><statusValue>401</statusValue><statusString>Unauthorized</statusString></SessionLogin>"


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


def expected_chal(pw):
    if MODE == "vuln_salt":
        p = sha(sha("admin" + SALT + pw) + CHALLENGE)
        for _ in range(2, ITER):
            p = sha(p)
        return p
    p = sha(pw) + CHALLENGE
    for _ in range(1, ITER):
        p = sha(p)
    return p


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/xml")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/ISAPI/Security/sessionLogin/capabilities":
            if MODE == "vuln_digest":
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Digest realm="%s", domain="::", qop="auth", nonce="%s", opaque="", algorithm="MD5", stale="FALSE"' % (REALM, NONCE))
                self.send_header("WWW-Authenticate", 'Basic realm="%s"' % REALM)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            salt = ""
            if MODE == "vuln_salt":
                salt = "<isIrreversible>true</isIrreversible>\n<salt>%s</salt>\n" % SALT
            self._send(200, "<SessionLoginCap>\n<sessionID>%s</sessionID>\n<challenge>%s</challenge>\n<iterations>%d</iterations>\n%s</SessionLoginCap>" % (SID, CHALLENGE, ITER, salt))
        elif u.path == "/ISAPI/Security/userCheck" and MODE == "vuln_digest":
            auth = self.headers.get("Authorization", "")
            f = dict(re.findall(r'(\w+)="?([^",]+)"?', auth))
            ok = False
            if f.get("username") == "admin" and f.get("nonce") == NONCE:
                ha1 = md5("admin:%s:%s" % (REALM, PASSWORD))
                ha2 = md5("GET:" + self.path)
                want = md5("%s:%s:%s:%s:%s:%s" % (ha1, NONCE, f.get("nc"), f.get("cnonce"), f.get("qop"), ha2))
                ok = f.get("response") == want
            if ok:
                self._send(200, OK)
            else:
                self.send_response(401)
                self.send_header("Content-Length", "0")
                self.end_headers()
        else:
            self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode(errors="replace")
        if u.path == "/ISAPI/Security/sessionLogin" and MODE != "vuln_digest":
            m = re.search(r"<password>([0-9a-f]+)</password>", body)
            ok = MODE == "catchall" or (m is not None and m.group(1) == expected_chal(PASSWORD) and f"<sessionID>{SID}</sessionID>" in body)
            self._send(200, OK if ok else FAIL)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
