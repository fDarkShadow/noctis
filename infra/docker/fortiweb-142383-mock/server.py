#!/usr/bin/env python3
"""FortiWeb GUI mock (CVE-2026-142383). Modes: vuln, patched, open (status served to any request)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FORTIWEB_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # Route on the raw request line: the traversal must arrive untouched.
        raw = self.requestline.split(" ")[1]
        traversal = raw == "/api/v2.0/system/status.systemstatus%3f/../../../../cgi-bin/fwbcgi"
        served = json.dumps({"results": {"firmwareVersion": "FortiWeb-VM7.6.9.B1133",
                                         "serialNumber": "FVVM000000000000"}})
        if MODE == "open":
            self._send(200, served)
        elif not traversal:
            self._send(401, "{}")
        elif MODE == "vuln" and self.headers.get("REDIRECT_STATUS") == "200" and self.headers.get("CgiInfo"):
            self._send(200, served)
        else:
            self._send(403, "<html><title>403 Forbidden</title></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
