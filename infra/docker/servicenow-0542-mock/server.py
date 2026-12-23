#!/usr/bin/env python3
"""ServiceNow CVE-2026-0542: public /stats.do page. SNOW_BUILD overrides the build tag, SNOW_LOCKED=1 asks for a login."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("SNOW_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/stats.do":
            if os.environ.get("SNOW_LOCKED") == "1":
                return self._send(200, "<html><title>Log in | ServiceNow</title></html>", "text/html")
            default = "glide-zurich-07-01-2025__patch4-hotfix1-12-19-2025" if VULN else "glide-zurich-07-01-2025__patch5-01-05-2026"
            tag = os.environ.get("SNOW_BUILD", default)
            return self._send(200, f"<html><body>Servlet statistics<br/>Build name: Zurich<br/>Build date: 12-19-2025_1100<br/>Build tag: {tag}<br/></body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
