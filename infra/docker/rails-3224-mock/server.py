#!/usr/bin/env python3
"""Rails web-console X-Forwarded-For whitelist bypass mock (CVE-2015-3224).

RAILS3224_MODE:
  vuln     X-Forwarded-For: 0000::1 gets the console markup on error pages; the REPL endpoint
           evaluates `echo NOCTIS$((a+b))` back-tick commands
  patched  the header is ignored: plain 404 page without console, REPL path 404
  echo     honeypot: console markup on every page, the REPL endpoint echoes the request body
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("RAILS3224_MODE", "patched")
CONSOLE = "/__web_console"
SESSION = "5f3a9c1d2e"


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

    def _whitelisted(self):
        return MODE == "echo" or (MODE == "vuln" and self.headers.get("X-Forwarded-For") == "0000::1")

    def _page(self):
        page = "<html><body><h1>Routing Error</h1>"
        if self._whitelisted():
            page += ('<div id="console" data-remote-path="%s" data-session-id="%s" '
                     'data-mount-point="%s"></div>' % (CONSOLE, SESSION, CONSOLE))
        self._send(404, page + "</body></html>")

    def do_GET(self):
        self._page()

    def do_PUT(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if not self._whitelisted() or self.path != "%s/repl_sessions/%s" % (CONSOLE, SESSION):
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        cmd = parse_qs(raw).get("input", [""])[0]
        m = re.fullmatch(r"`echo NOCTIS\$\(\((\d+)\+(\d+)\)\)`", cmd)
        if MODE == "echo" or not m:
            out = cmd
        else:
            out = "NOCTIS%d" % (int(m.group(1)) + int(m.group(2)))
        self._send(200, '{"output":"=> \\"%s\\\\n\\"\\n"}' % out.replace('"', '\\"'), "application/json")

    def do_POST(self):
        self._page()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
