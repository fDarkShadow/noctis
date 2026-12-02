#!/usr/bin/env python3
"""WIFICAM (P2P) IP camera mock — GoAhead system.ini pre-auth disclosure.

CVE-2017-8225 (Pierre Kim, 2017): the vendor GoAhead skips authentication on
.ini files when the URL carries the empty parameters `loginuse` and
`loginpas`, so GET /system.ini?loginuse&loginpas downloads the binary device
configuration (camera name, MAC, plaintext user accounts).

vuln:    /system.ini?loginuse&loginpas -> 200 + binary config (5120 bytes);
         /system.ini without them -> 401 (Basic realm "GoAhead").
patched: /system.ini -> 401 with or without the parameters.
Both:    /login.cgi -> the WIFICAM login script variables (same product UI),
         so the patched host still looks like a WIFICAM and only the
         disclosure differs.
"""
import os
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("WIFICAM_MODE", "patched") == "vuln"

ADMIN_PASSWORD = "NoctisCamPw42"   # mock secret — must never reach a finding


def _field(text, size):
    raw = text.encode()
    return raw + b"\x00" * (size - len(raw))


def _system_ini():
    blob = b"".join([
        b"\x23\x01\x00\x00",                  # header / version
        _field("IPCAM", 64),                  # alias
        _field("00:12:6F:2A:9C:41", 32),      # MAC address
        _field("192.168.1.107", 16),
        _field("255.255.255.0", 16),
        _field("192.168.1.1", 16),
        struct.pack("<H", 81),                # http port
        _field("admin", 32), _field(ADMIN_PASSWORD, 32), b"\xff\x00\x00\x00",
        _field("guest", 32), _field("", 32), b"\x01\x00\x00\x00",
        _field("visitor", 32), _field("", 32), b"\x00\x00\x00\x00",
        bytes(range(256)),                    # non-UTF-8 binary area
    ])
    return blob + b"\x00" * (5120 - len(blob))


SYSTEM_INI = _system_ini()

LOGIN_CGI = (
    'var loginuser="admin";\r\n'
    'var loginpass="%s";\r\n'
    'var loginpri=255;\r\n'
    'var language=0;\r\n' % ADMIN_PASSWORD
)


class Handler(BaseHTTPRequestHandler):
    server_version = "GoAhead-Webs"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _unauthorized(self):
        self._send(401, "<html><head><title>Document Error: Unauthorized</title></head>"
                        "<body><h2>Access Error: Unauthorized</h2></body></html>",
                   extra={"WWW-Authenticate": 'Basic realm="GoAhead"'})

    def do_GET(self):
        parts = urlsplit(self.path)
        params = {p.split("=", 1)[0]: p.split("=", 1)[1] if "=" in p else ""
                  for p in parts.query.split("&") if p}
        bypass = params.get("loginuse") == "" and params.get("loginpas") == "" \
            and "loginuse" in params and "loginpas" in params

        if parts.path == "/system.ini":
            if VULN_MODE and bypass:
                self._send(200, SYSTEM_INI, ct="text/plain")
            else:
                self._unauthorized()
        elif parts.path == "/login.cgi":
            self._send(200, LOGIN_CGI, ct="text/plain")
        elif parts.path in ("/", "/index.htm"):
            self._send(200, "<html><head><title>IPCAM</title></head>"
                            "<body><a href=\"admin.htm\">admin login</a></body></html>")
        else:
            self._send(404, "<html><body><h2>Access Error: Page Not Found</h2></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
