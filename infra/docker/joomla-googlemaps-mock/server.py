#!/usr/bin/env python3
"""Mock of the Joomla! Googlemaps plugin proxy (CVE-2013-7433 / CVE-2013-7429).

plugin_googlemap2_proxy.php (before 3.1) fetches the `url` it is given and, on
failure, prints the value inside "Couldn't resolve host" without escaping.

GOOGLEMAPS_MODE
  vuln       url printed as received.
  patched    url HTML-escaped (3.1).
  reflector  not Joomla: every *.php path prints all parameters unescaped
             (generic reflector, must not be reported).
GOOGLEMAPS_DIR  folder of the Joomla install, default "" (web root).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("GOOGLEMAPS_MODE", "patched")
DIR = os.environ.get("GOOGLEMAPS_DIR", "")
PROXY = DIR + "/plugins/content/plugin_googlemap2_proxy.php"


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
        parts = urlsplit(self.path)
        q = parse_qs(parts.query, keep_blank_values=True)
        if MODE == "reflector" and parts.path.endswith(".php"):
            self._send(200, "<html><body>%s</body></html>" % " ".join(v for vs in q.values() for v in vs))
            return
        if parts.path == PROXY:
            url = q.get("url", [""])[0]
            if MODE == "vuln":
                shown = url
            else:
                shown = html.escape(url)
            self._send(200, "<html><body>Couldn't resolve host '%s'</body></html>" % shown)
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
