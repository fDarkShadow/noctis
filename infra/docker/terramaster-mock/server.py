#!/usr/bin/env python3
# Mock for TerraMaster TOS — unauthenticated `module/api.php?mobile/webNasIPS`
# / `mobile/wapNasIPS` information disclosure (CVE-2022-24990, CVE-2021-45839,
# CVE-2021-45842; NASL gb_terramaster_nas_info_discl_vuln_dec21_active).
#
# Modes (TERRAMASTER_MODE env):
#   vuln      — TOS 4.2.29: webNasIPS and wapNasIPS, requested with the mobile
#               app's `User-Agent: TNAS`, answer 200 JSON whose `data` string
#               carries ADDR/NAME/PWD(admin md5-crypt hash)/SAT/DAT/IFC lines
#               (JSON-escaped `\nPWD:`). Any other UA gets 403 code:false.
#   vuln_info — older TOS 4.2.0x: only wapNasIPS leaks, and its `data` is a
#               JSON-encoded object with `firmware`/`mac`/`ip`/`hostname` (no
#               PWD) — exercises the feed's device-info branch and 2nd URL.
#   patched   — TOS 4.2.31+: both endpoints require a session → 403 code:false.
#
# The hash is a fixed fake value (not a real password).
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TERRAMASTER_MODE", "patched")

FAKE_PWD = "$1$NOCTISmk$Zb3cFakeHashForTestOnly."

PWD_DATA = (
    "ADDR:6c:bf:b5:00:11:22\n"
    "NAME:TNAS-001122\n"
    "PWD:" + FAKE_PWD + "\n"
    "SAT:1\n"
    "DAT:2022-03-02 09:20:46\n"
    "IFC:eth0\n"
)

INFO_DATA = json.dumps({
    "firmware": "TOS_S2.0_4.2.07",
    "mac": "6c:bf:b5:00:11:22",
    "ip": "192.168.1.50",
    "hostname": "TNAS-001122",
    "version": "4.2.07",
    "port": "8181",
}, separators=(",", ":"))

DENIED = json.dumps({"code": False, "msg": "Permission denied", "data": ""}, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "TerraMaster")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        ua = self.headers.get("User-Agent", "")
        path = self.path
        if path in ("/module/api.php?mobile/webNasIPS", "/module/api.php?mobile/wapNasIPS"):
            ep = path.rsplit("/", 1)[1]
            if ua != "TNAS":
                self._send(403, DENIED)
            elif MODE == "vuln":
                self._send(200, json.dumps({"code": True, "msg": ep + " successful", "data": PWD_DATA}, separators=(",", ":")))
            elif MODE == "vuln_info" and ep == "wapNasIPS":
                self._send(200, json.dumps({"code": True, "msg": ep + " successful", "data": INFO_DATA}, separators=(",", ":")))
            else:
                self._send(403, DENIED)
        elif path == "/":
            self._send(200, "<html><head><title>TOS</title></head><body>TerraMaster</body></html>",
                       "text/html")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
