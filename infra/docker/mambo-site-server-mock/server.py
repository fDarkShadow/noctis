#!/usr/bin/env python3
"""Mambo Site Server mock — CVE-2003-1204 (themes/mambosimple.php sitename XSS).

MAMBOSS_MODE:
  vuln     mambosimple.php prints ?sitename= unencoded in a detection link.
  patched  same page, sitename HTML-encoded.
  echo     any /themes/*.php reflects the query (a reflecting server, not Mambo).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MAMBOSS_MODE", "patched")
DIRS = ("", "/mambo", "/mambosite", "/cms")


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
        if MODE == "echo":
            ok = any(u.path.startswith(d + "/themes/") for d in DIRS)
        else:
            ok = any(u.path == d + "/themes/mambosimple.php" for d in DIRS)
        if not ok:
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        name = q.get("sitename", [""])[0]
        shown = name if MODE in ("vuln", "echo") else html.escape(name)
        return self._send(200, "<html><head><title>%s</title></head><body>"
                               "<a href=\"?detection=detected&sitename=%s\">link</a></body></html>"
                               % (shown, shown))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
