#!/usr/bin/env python3
"""Microsoft Exchange Outlook Web App login page detected mock (no CVE).

GET /owa/auth/logon.aspx  (vuln: 302 to ?replaceCurrent=1, then the page)

OWA_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OWA_MODE", "patched")
PAGE = "<html><head><title>Outlook Web App</title></head><body><div class=\"signInHeader\">Outlook Web App</div><link href=\"/owa/auth/15.1.2308/themes/resources/logon.css\" rel=\"stylesheet\"><!-- OwaPage = ASP.auth_logon_aspx --></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        hdr = (("X-OWA-Version", "15.1.2308.8"),)
        if MODE == "echo":
            return self._send(200, PAGE, hdr)
        if path == "/owa/auth/logon.aspx":
            if MODE == "vuln":
                if "replaceCurrent" not in parts.query:
                    return self._send(302, "", (("Location", "/owa/auth/logon.aspx?replaceCurrent=1"),))
                return self._send(200, PAGE, hdr)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
