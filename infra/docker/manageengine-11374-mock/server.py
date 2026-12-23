#!/usr/bin/env python3
"""ManageEngine login pages for CVE-2026-11374: <product>_vuln, <product>_patched (adaudit, adssp, m365), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ME_MODE", "adaudit_patched")

PAGES = {
    "adaudit": ('<html><head><title>ADAudit Plus</title><script src="js/ADAPLogin.js?v=%s"></script></head>'
                '<body><option value="ADAuditPlus Authentication">ADAuditPlus Authentication</option></body></html>'),
    "adssp": ('<html><head><title>ADSelfService Plus</title><script src="/js/ValidateLogon.js?build=%s"></script></head>'
              '<body><option value="ADSelfService Plus Authentication" title="">ADSelfService Plus</option></body></html>'),
    "m365": ('<html><head><title>M365 Manager Plus</title>'
             '<script src="/adsf/js/common/WindowHandler.js?bN=5138"></script></head>'
             '<body><img src="/images/o365-logo-w.png?bN=%s"></body></html>'),
}
BUILDS = {"adaudit_vuln": "8702", "adaudit_patched": "8703", "adssp_vuln": "6518", "adssp_patched": "6519",
          "m365_vuln": "4816", "m365_patched": "4817"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not Found")
        if MODE == "other":
            return self._send(200, '<html><title>ADManager Plus</title><script src="js/ADAPLogin.js?v=7000"></script></html>')
        self._send(200, PAGES[MODE.split("_")[0]] % BUILDS[MODE])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
