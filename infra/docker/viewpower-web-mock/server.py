#!/usr/bin/env python3
"""ViewPower monitor page CVE-2022-31491: vuln, vuln_netguard, patched, other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VIEWPOWER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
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
        path, ver = "/ViewPower/monitor", "ViewPowerHTML V1.04-25300"
        if MODE == "vuln":
            ver = "ViewPowerHTML V1.04-21353"
        if MODE == "vuln_netguard":
            path, ver = "/NetGuard/monitor", "NetGuard V1.04-22000"
        if MODE == "other":
            return self._send(200, "<h3>V1.04-10000</h3>")
        if self.path != path:
            return self._send(404, "Not found")
        self._send(200, "<div><h3>UPS monitoring software:</h3>\n<h3>%s</h3></div>" % ver)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
