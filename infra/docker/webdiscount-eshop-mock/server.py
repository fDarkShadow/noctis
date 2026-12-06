#!/usr/bin/env python3
"""WebDiscount (e)shop mock — eshop.pl seite= command execution (CVE-2001-1014).

The (e)shop Online-Shop System's eshop.pl shows a shop page: it opens the
file named by seite with Perl's two-argument open() and prints it. ";" and
"|" are not filtered (Bugtraq 2001-09-15, "eshop.pl?seite=;ls|"), so
open(SEITE, "seiten/$seite") with seite=";cmd|" runs "seiten/;cmd" through
/bin/sh as a read pipe and prints the command's output as the page.

ESHOP_MODE
  vuln           seite read from the query string (own parser: split on &,
                 URL-decoded).
  vuln_pathinfo  seite read only from path info (eshop.pl/seite=...), raw —
                 the feed's second request form must work on its own.
  patched        seite restricted to [A-Za-z0-9_.-]; an invalid name is
                 reflected raw in a "Seite … nicht gefunden" line (a reflector,
                 proving the feed needs real shell arithmetic, not an echo).

The shell simulator expands ${IFS} to a space, keeps the last stage of the
pipeline, splits it on `;` and knows:
  echo <words>                    -> the words (`expr <a> - <b>` evaluated)
  anything else                   -> nothing
No subprocess / os.system / eval / file I/O.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ESHOP_MODE", "patched")
VULN = MODE in ("vuln", "vuln_pathinfo")
PATHINFO = MODE == "vuln_pathinfo"

SCRIPT = "/cgi-bin/eshop.pl"
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
SAFE = re.compile(r"^[A-Za-z0-9_.-]+$")

PAGES = {
    "start": "<h2>Willkommen</h2><p>Unser Angebot: Handys, Zubeh&ouml;r, Vertr&auml;ge.</p>",
}


def run_one(cmd):
    words = cmd.split()
    if not words or words[0] != "echo":
        return ""
    out = EXPR.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), " ".join(words[1:]))
    return out + "\n"


def shell(line):
    line = line.replace("${IFS}", " ")
    last = line.split("|")[-1]  # the pipeline's output is its last stage's
    return "".join(run_one(p) for p in last.split(";"))


def page(inner):
    return ("<html><head><title>(e)shop Online-Shop</title></head><body>"
            "<table><tr><td>%s</td></tr></table>"
            "<p>(e)shop Online-Shop System &copy; WEBDISCOUNT</p>"
            "</body></html>" % inner)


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
        path, _, query = self.path.partition("?")
        seite = "start"
        if path == SCRIPT:
            if not PATHINFO:
                for pair in query.split("&"):
                    k, _, v = pair.partition("=")
                    if k == "seite":
                        seite = unquote_plus(v)
        elif path.startswith(SCRIPT + "/seite="):
            if PATHINFO or not VULN:
                seite = path[len(SCRIPT + "/seite="):]
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if VULN and seite.endswith("|"):
            # open(SEITE, "seiten/$seite"): "seiten/;cmd|" is a read pipe.
            self._send(200, page(shell(("seiten/" + seite)[:-1])))
            return
        if seite in PAGES:
            self._send(200, page(PAGES[seite]))
            return
        if VULN or SAFE.match(seite):
            self._send(200, page("Seite %s nicht gefunden" % seite))
            return
        self._send(200, page("Ung&uuml;ltige Seite %s" % seite))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
