#!/usr/bin/env python3
# Mock for NetIQ Access Manager (CVE-2014-5216) — "error" parameter reflected
# XSS on /nidp/jsp/x509err.jsp.
#
# Vuln mode: the parameter is reflected into the page unescaped.
# Patched mode: the parameter is HTML-encoded (&lt;...&gt;).
# echo mode: any path answers 200 and prints the raw and URL-decoded request line
# (a blanket reflector; the control request exposes it).
# Other paths return 404 in vuln/patched mode.
import html
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NAM_MODE", "patched")
VULN_MODE = MODE == "vuln"

PAGE = (
    "<html><head><title>NetIQ Access Manager</title></head><body>"
    "<h1>Certificate error</h1><p class='error'>{val}</p></body></html>"
)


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
            from urllib.parse import unquote
            return self._send(200, "<pre>%s\n%s</pre>" % (self.path, unquote(self.path)))
        if u.path == "/nidp/jsp/x509err.jsp":
            val = parse_qs(u.query).get("error", [""])[0]
            if not VULN_MODE:
                val = html.escape(val, quote=True)
            self._send(200, PAGE.format(val=val))
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
