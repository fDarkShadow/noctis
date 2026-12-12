#!/usr/bin/env python3
"""Mock of the Citrix NetScaler web management interface (CVE-2007-6037).

/ws/generic_api_call.pl?function=statns&standalone=<x> prints `standalone` inside a
<script> block. Vuln mode prints it raw, patched mode HTML-escapes it.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote
from mocklib import serve

MODE = os.environ.get("NETSCALER_MODE", "patched")
VULN_MODE = MODE == "vuln"  # NETSCALER_MODE=echo (TN): echoes the raw request line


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
        if MODE == "echo":
            # TN: answers every request 200 and echoes the raw (decoded) request line
            return self._send(200, "<html><body><pre>%s</pre></body></html>" % unquote(self.path))
        u = urlsplit(self.path)
        if u.path == "/ws/generic_api_call.pl" and (parse_qs(u.query).get("function") or [""])[0] == "statns":
            standalone = (parse_qs(u.query).get("standalone") or [""])[0]
            if not VULN_MODE:
                standalone = html.escape(standalone)
            self._send(
                200,
                "<html><head><title>NetScaler Statistics</title></head><body>"
                '<script>var standalone = "%s";</script></body></html>' % standalone,
            )
        elif u.path == "/":
            self._send(200, "<html><title>Citrix NetScaler</title></html>")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
