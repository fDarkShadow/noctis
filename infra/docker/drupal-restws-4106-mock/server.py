#!/usr/bin/env python3
"""Drupal RESTWS passthru RCE mock (SA-CONTRIB-2016-040).

The mock never runs a shell: it recognises the benign arithmetic commands the feed sends (echo NOCTIS$((A-B)) and
echo NOCTIS`expr A - B`) and prints the computed value, as the vulnerable page callback would.

DRUPAL4106_MODE:
  vuln     Drupal home page; taxonomy_vocabulary/<x>/passthru/<cmd> runs the command
  patched  same pages, the callback is rejected (404)
  expr     like vuln, but the shell has no $((..)) arithmetic: only the `expr` form works
  echo     honeypot: Drupal-looking page printing the query for every path
  other    like vuln but the home page is not Drupal
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DRUPAL4106_MODE", "patched")

CALL = re.compile(r"^taxonomy_vocabulary/[^/]+/passthru/(.*)$", re.S)
ARITH = re.compile(r"^echo NOCTIS\$\(\((\d+)-(\d+)\)\)$")
EXPR = re.compile(r"^echo NOCTIS`expr (\d+) - (\d+)`$")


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True)).get("q", "")
        drupal = "<html><head><meta name=\"Generator\" content=\"Drupal 7 (http://drupal.org)\" /></head><body>%s<script>Drupal.settings={};</script></body></html>"
        if MODE == "echo":
            self._send(200, drupal % q)
            return
        if parts.path == "/":
            self._send(200, drupal % "" if MODE != "other" else "<html><body>Welcome</body></html>")
            return
        if parts.path == "/index.php":
            m = CALL.match(q)
            if m and MODE in ("vuln", "expr", "other"):
                c = m.group(1)
                a = ARITH.match(c) if MODE != "expr" else None
                e = EXPR.match(c)
                out = ""
                if a:
                    out = "NOCTIS%d" % (int(a.group(1)) - int(a.group(2)))
                elif e:
                    out = "NOCTIS%d" % (int(e.group(1)) - int(e.group(2)))
                self._send(200, "<html><body>%s</body></html>" % out)
                return
        self._send(404, "<html><body>Page not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
