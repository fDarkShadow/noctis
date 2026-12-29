#!/usr/bin/env python3
"""TOTOLINK cstecgi.cgi mock (CVE-2025-4268, CVE-2025-60687, CVE-2025-60702).

TOTOLINK_MODEL: lr1200gb, a720r or a950rg. TOTOLINK_MODE: vuln, patched (newer build, ping runs no command)
or other (a web server that is not a router).
"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODEL = os.environ.get("TOTOLINK_MODEL", "a950rg")
MODE = os.environ.get("TOTOLINK_MODE", "patched")
BUILDS = {
    "lr1200gb": ("V9.1.0u.6619_B20230130", "V9.1.0u.6700_B20260101"),
    "a720r": ("V4.1.5cu.374_B20180613", "V4.1.5cu.3740_B20260101"),
    "a950rg": ("V5.9c.4592_B20191022", "V5.9c.4700_B20260101"),
}


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx" if MODE == "other" else "SHTTPD/1.42"
    sys_version = ""

    def log_message(self, *args):
        pass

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
        if self.path == "/cgi-bin/system.cgi" and MODEL == "a950rg" and MODE != "other":
            return self._ping(raw.decode(errors="replace"))
        if self.path != "/cgi-bin/cstecgi.cgi" or MODE == "other":
            return self._send(404, "Not found", "text/plain")
        try:
            data = json.loads(raw)
            topic = data["topicurl"]
        except (ValueError, KeyError, TypeError):
            return self._send(400, "{}")
        if topic in ("getSysStatusCfg", "setting/getSysStatusCfg"):
            build = BUILDS[MODEL][0 if MODE == "vuln" else 1]
            return self._send(200, json.dumps({"productName": MODEL.upper(), "fmVersion": build}))
        if topic == "setDiagnosisCfg" and MODEL == "a950rg":
            return self._ping(str(data.get("ipDoamin", "")))
        self._send(200, "{}")

    def _ping(self, address):
        if MODE == "vuln":
            match = re.search(r"`wget -qO- (http://[^`\s]+)`", address)
            if match:
                try:
                    urllib.request.urlopen(match.group(1), timeout=5).read()
                except OSError:
                    pass
        self._send(200, "{}")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
