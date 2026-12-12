#!/usr/bin/env python3
"""WD My Cloud Dropbox app dropbox.php command injection mock.

The mock never runs a shell: it recognises the benign arithmetic commands the feed sends (;echo NOCTIS$((A-B));
and ;echo NOCTIS`expr A - B`;) in the account parameter and prints the computed value, as the shell would.

WDDROPBOX4163_MODE:
  vuln     dropbox.php runs the injected command
  patched  the account value is rejected (no command runs)
  expr     like vuln, but the shell has no $((..)) arithmetic: only the `expr` form works
  echo     honeypot: every path prints the decoded query (never the computed value)
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WDDROPBOX4163_MODE", "patched")

ARITH = re.compile(r"^;echo NOCTIS\$\(\((\d+)-(\d+)\)\);$")
EXPR = re.compile(r"^;echo NOCTIS`expr (\d+) - (\d+)`;$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "echo":
            self._send(200, "<r>%s</r>" % html.escape(" ".join(params.values())))
            return
        if parts.path == "/Dropbox/php/dropbox.php" and params.get("cmd") == "getBlacklist":
            acct = params.get("account", "")
            out = ""
            if MODE in ("vuln", "expr"):
                a = ARITH.match(acct) if MODE != "expr" else None
                e = EXPR.match(acct)
                if a:
                    out = "NOCTIS%d" % (int(a.group(1)) - int(a.group(2)))
                elif e:
                    out = "NOCTIS%d" % (int(e.group(1)) - int(e.group(2)))
            self._send(200, "<blacklist>%s</blacklist>" % out)
            return
        self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
