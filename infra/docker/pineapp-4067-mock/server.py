#!/usr/bin/env python3
"""PineApp Mail-SeCure livelog.html command injection mock (BID 61473).

The mock never runs a shell: it base64-decodes nsserver and recognises the benign arithmetic commands the feed
sends (echo NOCTIS$((A-B)) and echo NOCTIS`expr A - B`), printing the computed value as the shell would.

PINEAPP4067_MODE:
  vuln     PineApp home page; livelog.html runs the injected command
  patched  same pages, nsserver is only HTML-encoded
  expr     like vuln, but the shell has no $((..)) arithmetic: only the `expr` form works
  echo     honeypot: mentions PineApp and prints the decoded nsserver for every path
  other    like vuln but the home page does not mention PineApp
"""
import base64
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PINEAPP4067_MODE", "patched")

INJECT = re.compile(r"^[^;]*;(.*)$", re.S)
ARITH = re.compile(r"^echo NOCTIS\$\(\((\d+)-(\d+)\)\)\s*$")
EXPR = re.compile(r"^echo NOCTIS`expr (\d+) - (\d+)`\s*$")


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
        try:
            ns = base64.b64decode(params.get("nsserver", "")).decode("latin-1")
        except Exception:
            ns = ""
        if MODE == "echo":
            self._send(200, "<html><body>PineApp %s</body></html>" % html.escape(ns))
            return
        if parts.path == "/":
            title = "Login" if MODE == "other" else "PineApp Mail-SeCure"
            self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
            return
        if parts.path == "/livelog.html":
            out = ""
            if MODE in ("vuln", "expr", "other"):
                m = INJECT.match(ns)
                if m:
                    c = m.group(1)
                    a = ARITH.match(c) if MODE != "expr" else None
                    e = EXPR.match(c)
                    if a:
                        out = "NOCTIS%d" % (int(a.group(1)) - int(a.group(2)))
                    elif e:
                        out = "NOCTIS%d" % (int(e.group(1)) - int(e.group(2)))
            else:
                out = html.escape(ns)
            self._send(200, "<html><body><pre>%s</pre></body></html>" % out)
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
