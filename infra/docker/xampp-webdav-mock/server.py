#!/usr/bin/env python3
# Mock for CVE-2012-10062 — XAMPP /webdav/ protected by HTTP Digest (realm
# "XAMPP with WebDAV").
#
# XAMPP_MODE
#   vuln    : the default account wampp:xampp is accepted (200).
#   patched : the password was changed — the default one is refused (401).
#   open    : accepts any Digest credentials (control: must not be reported).
#   nodav   : /webdav/ is a plain 404 (no WebDAV folder).
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XAMPP_MODE", "patched")
REALM = "XAMPP with WebDAV"
NONCE = "noctisnonce0123456789abcdef"
SECRET = "xampp" if MODE in ("vuln", "open") else "Str0ng-changed-pw"


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


def parse(header):
    out = {}
    for part in header[len("Digest "):].split(","):
        k, _, v = part.strip().partition("=")
        out[k] = v.strip('"')
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.14 (Win32) DAV/2 mod_ssl/2.2.14 OpenSSL/0.9.8l PHP/5.3.1"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorised(self):
        h = self.headers.get("Authorization", "")
        if not h.startswith("Digest "):
            return False
        if MODE == "open":
            return True
        a = parse(h)
        ha1 = md5("wampp:%s:%s" % (REALM, SECRET))
        ha2 = md5("GET:" + a.get("uri", ""))
        if "qop" in a:
            want = md5(":".join([ha1, a.get("nonce", ""), a.get("nc", ""), a.get("cnonce", ""), a["qop"], ha2]))
        else:
            want = md5(ha1 + ":" + a.get("nonce", "") + ":" + ha2)
        return a.get("username") == "wampp" and a.get("nonce") == NONCE and a.get("response") == want

    def do_GET(self):
        path = self.path.split("?")[0]
        if path != "/webdav/" or MODE == "nodav":
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        if self._authorised():
            return self._send(200, "<html><body><h1>WebDAV</h1></body></html>")
        chal = 'Digest realm="%s", nonce="%s", algorithm=MD5, qop="auth"' % (REALM, NONCE)
        return self._send(401, "<html><body><h1>Unauthorized</h1></body></html>", [("WWW-Authenticate", chal)])

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
