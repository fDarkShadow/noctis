#!/usr/bin/env python3
"""TOTOLINK T6 cstecgi.cgi mock (CVE-2026-51617 / CVE-2026-51625).

TOTOLINK_MODE: vuln, patched (session required), newer (other build, open),
nokey (status open, Wi-Fi request refused).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOTOLINK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/cgi-bin/cstecgi.cgi":
            return self._send(404, "Not found", "text/plain")
        try:
            topic = json.loads(raw)["topicurl"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "{}")
        if MODE == "patched":
            return self._send(401, '{"success":false,"error":"session required"}')
        build = "V4.1.5cu.900_B20240101" if MODE == "newer" else "V4.1.5cu.748_B20211015"
        if topic == "getSysStatusCfg":
            return self._send(200, json.dumps({"fmVersion": build, "lanIp": "192.168.0.1", "serialNumber": "MOCK0001"}))
        if topic == "getWiFiEasyCfg" and MODE != "nokey":
            return self._send(200, json.dumps({"ssid": "MOCK_SSID", "wpaKey": "mock-not-a-secret"}))
        if topic == "setTelnetCfg" and MODE != "newer":
            return self._send(200, '{"success":true,"error":""}')
        self._send(200, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
