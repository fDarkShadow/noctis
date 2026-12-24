#!/usr/bin/env python3
"""TOTOLINK A3300R / X6000R cstecgi.cgi mock (CVE-2025-52046 / CVE-2025-52053).

TOTOLINK_MODE: vuln (runs the wget placed in desc / file_name), patched (session required, newer
build), other (a web server that is not a router: no SHTTPD banner).
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TOTOLINK_MODE", "patched")
INJECTABLE = {"setWiFiAclRules": "desc", "UploadFirmwareFile": "file_name"}


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if MODE == "other" else "SHTTPD/1.42"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><title>Login</title></html>", "text/html")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/cgi-bin/cstecgi.cgi" or MODE == "other":
            return self._send(404, "Not found", "text/plain")
        try:
            data = json.loads(raw)
            topic = data["topicurl"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "{}")
        if topic == "getSysStatusCfg":
            build = "V9.4.0cu.1360_B20241207" if MODE == "vuln" else "V9.4.0cu.1679_B20261102"
            return self._send(200, json.dumps({"fmVersion": build}))
        if MODE == "patched":
            return self._send(401, '{"success":false,"error":"session required"}')
        value = str(data.get(INJECTABLE.get(topic, ""), ""))
        match = re.search(r"`wget -qO /dev/null (http://[^`\s]+)`", value)
        if match:
            try:
                urllib.request.urlopen(match.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(200, '{"success":true,"error":""}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
