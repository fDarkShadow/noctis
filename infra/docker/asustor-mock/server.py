#!/usr/bin/env python3
"""Mock ASUSTOR ADM — CVE-2018-11509/11510/11511 unauthenticated RCE.

Vuln mode: a GET to /portal/apis/aggrecate_js.cgi whose `script` parameter
carries a `"&<cmd>&"` shell break-out "executes" the injected command (here
`ls -l`) and reflects its directory-listing output (drwx... root root).
Patched mode: the handler returns benign JS (200 `var launcher={};`) with no
command output reflected → no finding.

CVE-2018-12318 (feed asustor/asustor-adm-snmp-password-disclosure): an
unauthenticated POST /portal/apis/services/snmp.cgi?act=get returns the SNMP
settings JSON with the community names and the cleartext v3 password (vuln);
patched ADM requires a session and answers `"success": false`.
ASUSTOR_SNMP_JSON=compact serves the same settings as compact JSON
(`"success":true`, no spaces), which the NASL's literal marker misses.

The injection payload is URL-encoded (%22/%26/%20) and arrives via raw
tcp_connect, so the handler inspects self.path verbatim (it is NOT decoded).
"""
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ASUSTOR_MODE", "patched") == "vuln"

# SNMP settings returned by snmp.cgi?act=get (vuln) — ExtJS-style JSON with the
# NASL markers `"success": true` and `"passwd":`.
SNMP_SETTINGS = (
    '{ "success": true, "data": { "enable": true, "v1v2": true, '
    '"rocommunity": "public", "rwcommunity": "nocTisRw", "v3": true, '
    '"username": "snmpadmin", "auth": "MD5", "passwd": "N0ctisSnmpPass!", '
    '"privacy": "DES", "privpasswd": "N0ctisPriv!", "trap": false } }\n'
)
if os.environ.get("ASUSTOR_SNMP_JSON") == "compact":
    SNMP_SETTINGS = (
        '{"success":true,"data":{"enable":true,"rocommunity":"public",'
        '"username":"snmpadmin","passwd":"N0ctisSnmpPass!"}}'
    )
SNMP_DENIED = '{ "success": false, "error_code": 5000, "error_msg": "Permission denied" }\n'

# Realistic `ls -l` output reflected by the vulnerable CGI.
LS_OUTPUT = (
    "total 20\n"
    "drwxr-xr-x 2 root root 4096 Jun 29  2018 apis\n"
    "drwxr-xr-x 5 root root 4096 Jun 29  2018 portal\n"
    "-rw-r--r-- 1 root root  512 Jun 29  2018 launcher.js\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # self.path keeps the raw, URL-encoded request target (%22/%26/%20).
        if self.path.startswith("/portal/apis/aggrecate_js.cgi"):
            # The injected shell break-out is `%22%26...%26%22` → `"&...&"`.
            if VULN_MODE and "%22%26" in self.path and "%26%22" in self.path:
                self._send(200, "var launcher=\n" + LS_OUTPUT)
            else:
                # Patched: injection stripped/rejected — benign JS, no listing.
                self._send(200, "var launcher={};\n")
            return
        elif self.path.startswith("/portal/apis/services/snmp.cgi"):
            # CVE-2018-12318: settings readable without a session (vuln only).
            if VULN_MODE and "act=get" in self.path:
                self._send(200, SNMP_SETTINGS, "application/json")
            else:
                self._send(200, SNMP_DENIED, "application/json")
            return
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
