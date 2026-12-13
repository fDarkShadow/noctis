#!/usr/bin/env python3
"""TheServer server.ini mock (CVE-2002-2389).

THESERVER_MODE:
  vuln          /server.ini answers 200 with an INI file, other paths 404
  patched       server.ini not served: 404
  reflector     honeypot: every path answers 200 with an HTML page (no INI shape)
  reflector_ini honeypot: every path answers 200 with INI text, the absent-.ini control must suppress the finding
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("THESERVER_MODE", "patched")
INI = "[Server]\r\nPort=80\r\nAdminUser=admin\r\nAdminPassword=NOCTIS_dummy\r\n\r\n[Logging]\r\nEnabled=1\r\n"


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
        uri = self.path.split("?", 1)[0]
        if MODE == "reflector_ini":
            self._send(200, INI, "text/plain")
        elif MODE == "reflector":
            self._send(200, "<html><body>Welcome</body></html>")
        elif MODE == "vuln" and uri == "/server.ini":
            self._send(200, INI, "text/plain")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
