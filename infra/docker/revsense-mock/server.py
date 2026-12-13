#!/usr/bin/env python3
"""Mock for RevSense 1.0 index.php (CVE-2008-6385).

index.php writes the section parameter back into its "AdRevenue Error"
message without HTML-encoding it (cross-site scripting).

Modes (REVSENSE_MODE):
  vuln     1.0: section written back raw.
  echo     look-alike behind a reflector: section raw on index.php AND
           every other path also echoes the query (TN: witness).
  patched  section HTML-encoded.
REVSENSE_DIR (default /revsense): install directory ("" = web root).
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REVSENSE_MODE", "patched")
BASE = os.environ.get("REVSENSE_DIR", "/revsense").rstrip("/")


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
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == BASE + "/index.php":
            sec = q.get("section", [""])[0]
            shown = sec if MODE in ("vuln", "echo") else html.escape(sec)
            self._send(200, "<html><body>"
                       f"<p>AdRevenue Error: [ {shown} ] not found</p></body></html>\n")
        elif MODE == "echo":
            self._send(200, "<html><body>" + urllib.parse.unquote(u.query) + "</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
