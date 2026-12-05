#!/usr/bin/env python3
"""Mock for the Verizon Fios Quantum Gateway G1100 /api password salt disclosure
(CVE-2019-3916; same firmware as CVE-2019-3915 / CVE-2019-3914).

vuln:    like firmware 02.01.00.05 (Tenable TRA-2019-17), any unauthenticated
         request under /api gets HTTP 401 with the JSON status object that
         holds "passwordSalt":"<uuid>" (plus requirePassword, maxUsers,
         denyState...). Served by lighttpd/1.4.38 on the real device.
patched: like 02.02.00.13, the same 401 JSON status object without the salt.
Both:    `/` serves the gateway login page, which quotes the word passwordSalt in
         its JavaScript (an HTML page that names the field must not count).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("VERIZON_FIOS_MODE", "patched") == "vuln"

SALT = "6299bfce-1d56-4a6c-9bd8-352dc9ce865c"

LOGIN_PAGE = (
    "<!DOCTYPE html><html><head><title>Verizon Router</title>"
    "<script>var cfg = {\"passwordSalt\":\"\"}; /* filled from /api */</script>"
    "</head><body><div ng-app=\"bhr4\">Fios Quantum Gateway - Sign In</div></body></html>\n"
)


def api_status():
    obj = {"doSetupWizard": False, "requirePassword": True, "isWireless": False}
    if VULN_MODE:
        obj["passwordSalt"] = SALT
    obj.update({"error": 1, "maxUsers": 10, "denyState": 0, "denyTimeout": 0})
    return json.dumps(obj, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    server_version = "lighttpd/1.4.38"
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
        if path == "/api" or path.startswith("/api/"):
            self._send(401, api_status(), "application/json; charset=utf-8")
        elif path in ("/", "/index.html"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>404 - Not Found</body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
