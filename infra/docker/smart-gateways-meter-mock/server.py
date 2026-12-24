#!/usr/bin/env python3
"""Mock of the Smart Gateways Smart Meter Gateway web interface (CVE-2026-158779)."""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

# vuln / patched: HTTP Basic. vuln_form / patched_form: HTML login form.
# other: another device that accepts the same account. open: status page without any login.
MODE = os.environ.get("SG_MODE", "patched")
PASSWORD = "changed-by-owner" if MODE.startswith("patched") else "smartgateways"
API = ('{"mac_address": "C0_49_EF_00_00_01", "gateway_model": "connectix_smartmeter_gateway_v1.0", '
       '"startup_time": "1970-01-01T02:00:32Z", "firmware_running": "2026120201"}')
STATUS = ("<h1>SMART METER GATEWAY</h1><button>Logout</button><button>Change Password</button>"
          "<table><tr><td>Gateway type</td><td>NL - DSMR4+5</td></tr>"
          "<tr><td>Firmware running</td><td>2026120201</td></tr></table>")
FORM = ('<h1>SMART METER GATEWAY</h1><form action="/login" method="POST">'
        '<input type="text" name="USERNAME"><input type="password" name="PASSWORD">'
        '<input type="submit" name="SUBMIT" value="Submit"></form>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=(), ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/smartmeter/api/read" and MODE != "other":
            self._send(200, API, ct="application/json")
        elif self.path != "/":
            self._send(404, "Not found")
        elif MODE == "open":
            self._send(200, STATUS)
        elif MODE.endswith("_form"):
            signed_in = self.headers.get("Cookie") == "ESPSESSIONID=1" and PASSWORD == "smartgateways"
            self._send(200, STATUS if signed_in else FORM)
        else:
            expected = "Basic " + base64.b64encode(f"admin:{PASSWORD}".encode()).decode()
            if self.headers.get("Authorization") == expected:
                self._send(200, STATUS)
            else:
                self._send(401, "401", [("WWW-Authenticate", 'Basic realm="Login Required"')])

    def do_POST(self):
        data = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin1"))
        if (MODE.endswith("_form") and self.path == "/login"
                and data.get("USERNAME") == ["admin"] and data.get("PASSWORD") == [PASSWORD]):
            self._send(302, "", [("Location", "/"), ("Set-Cookie", "ESPSESSIONID=1")])
        else:
            self._send(200, FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
