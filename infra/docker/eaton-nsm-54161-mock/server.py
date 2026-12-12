#!/usr/bin/env python3
"""Eaton Network Shutdown Module view_list.php code injection mock (BID 54161).

The mock never runs a shell: it recognises the benign arithmetic commands the feed sends
(echo NOCTIS$((A-B)) and echo NOCTIS`expr A - B`) and prints the computed value, as the vulnerable
module's shell would.

EATONNSM_MODE:
  vuln     / sets the NSMID cookie; view_list.php evaluates the injected passthru("...") command
  patched  same pages, the parameter is only HTML-encoded (no command runs)
  expr     like vuln, but the shell has no $((..)) arithmetic: only the `expr` form works
  echo     honeypot: sets NSMID and prints the raw query (including the command text) for every path
  nonsm    like vuln but / sets no NSMID cookie (not the module)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("EATONNSM_MODE", "patched")

INJECT = re.compile(r'^0"\]\) & passthru\("(.*)"\);#$')
ARITH = re.compile(r"^echo NOCTIS\$\(\((\d+)-(\d+)\)\)$")
EXPR = re.compile(r"^echo NOCTIS`expr (\d+) - (\d+)`$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        cookie = [] if MODE == "nonsm" else [("Set-Cookie", "NSMID=abc123; path=/")]
        if MODE == "echo":
            self._send(200, "<html><body>%s</body></html>" % " ".join(params.values()), cookie)
            return
        if parts.path == "/":
            self._send(200, "<html><body>Network Shutdown Module</body></html>", cookie)
            return
        if parts.path == "/view_list.php":
            value = params.get("paneStatusListSortBy", "")
            out = ""
            if MODE in ("vuln", "expr", "nonsm"):
                m = INJECT.match(value)
                if m:
                    c = m.group(1)
                    a = ARITH.match(c) if MODE != "expr" else None
                    e = EXPR.match(c)
                    if a:
                        out = "NOCTIS%d" % (int(a.group(1)) - int(a.group(2)))
                    elif e:
                        out = "NOCTIS%d" % (int(e.group(1)) - int(e.group(2)))
            else:
                out = html.escape(value)
            self._send(200, "<html><body><div>status list</div><pre>%s</pre></body></html>" % out, cookie)
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
