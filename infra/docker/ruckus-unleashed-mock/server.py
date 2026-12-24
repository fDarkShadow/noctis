#!/usr/bin/env python3
"""Ruckus Unleashed (Appweb 3.4.2) mock — CVE-2019-19843.

Vuln: /web/user/wps_tool_cache -> /tmp and /var/run -> /tmp, so the rpmd registry backup
/var/run/rpmkey<rev> (revision in /var/run/rpmkey.rev) is served without authentication.
The backup is binary; the admin account sits in clear text in the
all_powerful_login_name / all_powerful_login_password records.
Patched (200.7.10.202.92+): the symlink is gone — 404 for anything under wps_tool_cache.
RUCKUS_MODE=login (inventory container_env): a patched box whose web server answers every
unknown path with a 200 login page — the rev must not be lifted from page digits.
"""
import os
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RUCKUS_MODE", "patched")
VULN_MODE = MODE == "vuln"
LOGIN_PAGE = ("<html><head><title>Unleashed Login</title></head><body>Ruckus Unleashed "
              "200.7.10.202.121 <form action=\"/admin/login.jsp\"></form></body></html>")
REV = "17"
# /upnp.jsp device description, served only when RUCKUS_UPNP_VERSION is set.
UPNP_VERSION = os.environ.get("RUCKUS_UPNP_VERSION", "")
UPNP = ('<?xml version="1.0"?>\n<root xmlns="urn:schemas-upnp-org:device-1-0"><device>'
        '<manufacturer>%s</manufacturer><modelDescription>%s</modelDescription>'
        '<modelName>R510</modelName><modelNumber>%s</modelNumber></device></root>\n') % (
            os.environ.get("RUCKUS_UPNP_MANUFACTURER", "Ruckus Wireless"),
            os.environ.get("RUCKUS_UPNP_DESCRIPTION", "Ruckus Wireless Unleashed"), UPNP_VERSION)
CACHE = "/user/wps_tool_cache/var/run/"


def _record(name, value):
    # Fake rpmd framing: u16 type, u16 name length, name, NUL, u32 value length, value, NUL.
    n, v = name.encode(), value.encode()
    return struct.pack(">HH", 0x0103, len(n)) + n + b"\x00" + struct.pack(">I", len(v)) + v + b"\x00"


RPMKEY = (
    b"RPMK\x00\x02\x00\x00\x00\x00\x01\x9a"
    + _record("system-name", "Ruckus-Unleashed")
    + _record("all_powerful_login_name", "admin")
    + _record("all_powerful_login_password", "NoctisMockPw1")
    + _record("country-code", "US")
)


class Handler(BaseHTTPRequestHandler):
    server_version = "Embedthis-Appweb/3.4.2"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if UPNP_VERSION and path == "/upnp.jsp":
            self._send(200, UPNP, "text/xml")
        elif VULN_MODE and path == CACHE + "rpmkey.rev":
            self._send(200, REV + "\n", "text/plain")
        elif VULN_MODE and path == CACHE + "rpmkey" + REV:
            self._send(200, RPMKEY, "application/octet-stream")
        elif path in ("/", "/admin/login.jsp") or MODE == "login":
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body><h2>Access Error: 404 -- Not Found</h2><p>Cannot open URL</p></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
