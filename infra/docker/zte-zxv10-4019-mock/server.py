#!/usr/bin/env python3
"""ZTE ZXV10 W300 web interface mock — CVE-2014-4019 / CVE-2014-4154.

RomPager web server of the ZTE ZXV10 W300 ADSL router (firmware
W300V1.0.0a_ZRD_LK). Every page asks for HTTP Basic authentication with
realm "ZXV10 W300", except two files on the vulnerable firmware:

  /rom-0               ZyNOS configuration backup (binary, 16 KiB). Its block
                       table at 0x2000 names "autoexec.net", "dbgarea" and
                       "spt.dat"; the compressed configuration starts at 8568.
  /basic/tc2wanfun.js  WAN setup script assigning `pwdppp`, the PPPoE/PPPoA
                       password, once an administrator has logged in.

ZTE_W300_MODE
  vuln         both files are served without authentication.
  patched      both files require authentication (401 + realm), like every page.
  other_realm  same exposure on another ZyNOS/TrendChip router (realm
               "TD-W8901G") — the feed reports it without a CVE.
  decoy        not a router: every path answers 200 with an HTML page that
               quotes "dbgarea", "spt.dat" and "pwdppp" (forum / docs page) —
               no finding.
  root_redirect  vuln, but `/` answers 302 to /main.html (no realm there);
               other protected paths still answer 401 + realm "ZXV10 W300".
  textnote     not a router: /rom-0 answers 200 text/plain notes quoting
               "dbgarea" and "spt.dat", every other path 404 — no finding.
  catchall     answers every *.js path with the tc2wanfun.js script and every
               other path with the rom-0 image (honeypot / broken server) — the
               feed's random-name controls must suppress both findings.
ZTE_PPP_PASSWORD   value of pwdppp (default "Mock-PPP-Pa55"; "" = no admin
                   session since the last reboot).
ZTE_ROM0=off       /rom-0 answers 404 (only the tc2wanfun.js finding).
ZTE_WANJS=off      /basic/tc2wanfun.js answers 404 (only the rom-0 finding).
"""
import os
import struct
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZTE_W300_MODE", "patched")
PPP_PASSWORD = os.environ.get("ZTE_PPP_PASSWORD", "Mock-PPP-Pa55")
ROM0_ON = os.environ.get("ZTE_ROM0", "on") != "off"
WANJS_ON = os.environ.get("ZTE_WANJS", "on") != "off"
REALM = "TD-W8901G" if MODE == "other_realm" else "ZXV10 W300"
EXPOSED = MODE in ("vuln", "other_realm", "root_redirect")


def build_rom0():
    """16 KiB ZyNOS rom-0 image: boot area, block table at 0x2000, LZS data."""
    img = bytearray(16384)
    for i in range(0x2000):
        img[i] = (i * 7 + 3) & 0xFF if i % 64 < 8 else 0
    table = b""
    for name, length, off in (
        (b"autoexec.net", 0x0018, 0x2100),
        (b"dbgarea", 0x0400, 0x2120),
        (b"spt.dat", 0x1A00, 0x2178),
    ):
        table += name.ljust(14, b"\x00") + struct.pack(">HHH", 1, length, off)
    img[0x2000:0x2000 + len(table)] = table
    # Stand-in for the LZS-compressed configuration (no clear-text secret).
    seed = 0x5A
    for i in range(8568, 16384):
        seed = (seed * 1103515245 + 12345) & 0x7FFFFFFF
        img[i] = (seed >> 16) & 0xFF
    return bytes(img)


ROM0 = build_rom0()

WANJS = (
    "var wanType = \"pppoe\";\n"
    "var userppp = \"user@isp\";\n"
    "var pwdppp = \"%s\";\n"
    "function doLoad() {\n"
    "  if (document.forms[0].wan_PPPPassword != null)\n"
    "    document.forms[0].wan_PPPPassword.value = pwdppp;\n"
    "}\n"
) % PPP_PASSWORD

DECOY = (
    "<html><head><title>ZyNOS rom-0 explained</title></head><body>"
    "<p>The rom-0 backup holds the dbgarea and spt.dat blocks; spt.dat keeps the"
    " admin password. tc2wanfun.js sets var pwdppp = \"...\" after login.</p>"
    "</body></html>"
)

UNAUTH = "<html><head><title>Protected Object</title></head><body><h1>Protected Object</h1>This object on the RomPager server is protected.</body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "RomPager/4.07"
    sys_version = "UPnP/1.0"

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

    def _unauth(self):
        self._send(401, UNAUTH, extra={"WWW-Authenticate": 'Basic realm="%s"' % REALM})

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "decoy":
            self._send(200, DECOY)
        elif MODE == "textnote":
            if path == "/rom-0":
                self._send(200, "rom-0 notes: blocks autoexec.net, dbgarea, spt.dat (config)\n", ct="text/plain")
            else:
                self._send(404, "<html><body>Not Found</body></html>")
        elif MODE == "root_redirect" and path == "/":
            self._send(302, "", extra={"Location": "/main.html"})
        elif MODE == "catchall":
            if path.endswith(".js"):
                self._send(200, WANJS, ct="application/x-javascript")
            else:
                self._send(200, ROM0, ct="application/octet-stream")
        elif path == "/rom-0" and EXPOSED:
            if ROM0_ON:
                self._send(200, ROM0, ct="application/octet-stream")
            else:
                self._send(404, "<html><body>Not Found</body></html>")
        elif path == "/basic/tc2wanfun.js" and EXPOSED:
            if WANJS_ON:
                self._send(200, WANJS, ct="application/x-javascript")
            else:
                self._send(404, "<html><body>Not Found</body></html>")
        else:
            self._unauth()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
