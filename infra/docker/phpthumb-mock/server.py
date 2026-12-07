#!/usr/bin/env python3
"""phpThumb mock — `fltr[]` blur filter OS command injection (CVE-2010-1598).

phpThumb < 1.7.9 builds the ImageMagick command line
    convert ... -blur <fltr value> ...
from the `fltr[]=blur|<args>` request parameter without escaping; with
phpThumbDebug=9 the page prints the debug output, which holds the output of
the shell command line.

PHPTHUMB_MODE
  vuln     the filter value is pasted raw: `;` ends convert and starts a command.
  patched  the filter value is escapeshellarg()-quoted: the shell sees one odd
           argument and the debug page reflects the raw injected text (a
           reflector, to prove the feed needs real shell arithmetic).

The shell simulator splits on `;`, knows `echo NOCTIS`expr <a> + <b>`` and
answers "not found" for anything else. No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("PHPTHUMB_MODE", "patched") == "vuln"

PATHS = ("/phpThumb.php", "/phpThumb/phpThumb.php")
EXPR = re.compile(r"`expr (\d+) \+ (\d+)`")


def run_one(cmd):
    cmd = cmd.strip()
    if not cmd:
        return ""
    if cmd.startswith("echo "):
        return EXPR.sub(lambda m: str(int(m.group(1)) + int(m.group(2))), cmd[5:]) + "\n"
    return "sh: 1: %s: not found\n" % cmd.split()[0]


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
        if u.path not in PATHS:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = parse_qs(u.query, keep_blank_values=True)
        flt = (q.get("fltr[]") or [""])[0]
        out = ""
        if VULN:
            # `convert ... -blur <flt>`: every `;`-separated tail is its own command
            out = "".join(run_one(p) for p in flt.split(";")[1:])
        else:
            out = "sh: 1: convert: invalid argument '%s'\n" % flt
        dbg = "phpThumb() debug<br>Source: %s<br>Command line: convert -blur %s<br><pre>%s</pre>" % (
            html.escape((q.get("src") or [""])[0]), html.escape(flt), html.escape(out))
        self._send(200, "<html><body>%s</body></html>" % dbg)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
