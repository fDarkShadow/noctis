#!/usr/bin/env python3
"""TOTOLINK EX200 cstecgi.cgi mock (CVE-2024-31816 / CVE-2024-31817).

TOTOLINK_MODE: vuln, patched (session required), newer (same version, later build date, open), nowizard (status open, wizard refused).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOTOLINK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/cgi-bin/cstecgi.cgi":
            return self._send(404, "Not found")
        try:
            topic = json.loads(raw)["topicurl"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "{}")
        if MODE == "patched":
            return self._send(401, '{"success":false,"error":"session required"}', "application/json")
        built = "2025-01-01 10:00:00" if MODE == "newer" else "2020-12-11 09:52:36"
        common = {"productName": "EX200", "fmVersion": "V4.0.3c.7646"}
        if topic == "setting/getSysStatusCfg":
            status = dict(common, buildTime=built, lanIp="192.168.0.254", ssid1="MOCK_SSID", wifiKey1="mock-not-a-secret")
            return self._send(200, json.dumps(status), "application/json")
        if topic == "setting/getEasyWizardCfg" and MODE != "nowizard":
            return self._send(200, json.dumps(dict(common, ssid="MOCK_SSID", wpakey="mock-not-a-secret")), "application/json")
        self._send(200, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
