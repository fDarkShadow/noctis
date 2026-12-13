#!/usr/bin/env python3
"""Traffic Analyzer ta_loaded.js.php aoid parameter XSS mock (CVE-2013-3526).

TA3526_MODE:
  vuln     <dir>/wp-content/plugins/trafficanalyzer/js/ta_loaded.js.php prints the aoid parameter unencoded
  patched  aoid is HTML-encoded
  echo     honeypot: every path prints every query value unencoded
  aoidecho honeypot: every path prints the aoid value unencoded (the absent-script control must catch it)
TA3526_DIR: WordPress folder, default "" (web root); other paths answer 404 (echo answers everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("TA3526_MODE", "patched")
DIR = os.environ.get("TA3526_DIR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()))
            return
        if MODE == "aoidecho":
            self._send(200, "<html><body>%s</body></html>" % params.get("aoid", ""))
            return
        if parts.path != DIR + "/wp-content/plugins/trafficanalyzer/js/ta_loaded.js.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        search = params.get("aoid", "")
        if MODE != "vuln":
            search = html.escape(search)
        self._send(200, 'var ta_aoid = "<a href=\\"#\\" id=\\"%s\\"></a>";' % search)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
