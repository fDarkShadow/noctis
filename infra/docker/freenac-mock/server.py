#!/usr/bin/env python3
"""FreeNAC mock — CVE-2012-6559 (stats.php reflected XSS).

FREENAC_MODE:
  vuln     login.php identifies FreeNAC; stats.php prints ?type= unencoded.
  patched  same pages, ?type= HTML-encoded.
  other    not FreeNAC: stats.php reflects the tag but login.php has no FreeNAC titles.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("FREENAC_MODE", "patched")
DIRS = ("", "/freenac", "/nac")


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
        u = urlsplit(self.path)
        base = next((d for d in DIRS if u.path in (d + "/login.php", d + "/stats.php")), None)
        if base is None:
            return self._send(404, "Not found")
        if u.path.endswith("/login.php"):
            if MODE == "other":
                return self._send(200, "<html><title>Login</title><body>Please sign in</body></html>")
            return self._send(200, "<html><head><title>FreeNAC website</title></head>"
                                   "<body><h1>FreeNAC :: Login</h1></body></html>")
        typ = parse_qs(u.query, keep_blank_values=True).get("type", [""])[0]
        shown = typ if MODE in ("vuln", "other") else html.escape(typ)
        return self._send(200, "<html><body><h2>Server status</h2><p>Device Class</p>"
                               "<div>Graph: %s</div></body></html>" % shown)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
