#!/usr/bin/env python3
"""ShopPlus mock — shopplus.cgi file= command execution (CVE-2001-0992).

The ShopPlus shopping cart CGI, shopplus.cgi, shows a shop page: it opens the
file named by file= (under the shop directory picked by dn=) with Perl's
two-argument open() and prints it inside the shop template. A value ending in
`|` makes open() run "<shopdir>/<file>" through /bin/sh as a read pipe —
"shops/<dn>/;<cmd>|" runs <cmd> (the first word just fails) and its output is
printed as the page (SecuriTeam 2001, BugTraq 2001-09/0012).

SHOPPLUS_MODE
  vuln          the query string is URL-decoded (CGI.pm-style parser).
  vuln_rawqs    the query string is used raw (never decoded) — the feed's
                single ${IFS} payload must work here too.
  vuln_cgipm    CGI.pm-style parser: the query is split on `&` AND `;`, so
                file=;cmd| arrives empty — only the feed's `;`-free
                file=|cmd| fallback reaches the shell.
  patched       file= is restricted to [A-Za-z0-9_.-]; an invalid name is
                reflected raw in a "File … not found" line (a reflector, to
                prove the feed needs real shell arithmetic, not an echo).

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

MODE = os.environ.get("SHOPPLUS_MODE", "patched")
VULN = MODE in ("vuln", "vuln_rawqs", "vuln_cgipm")
DECODE = MODE != "vuln_rawqs"

SCRIPT = re.compile(r"^/cgi-bin/shopplus\.cgi$")
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
SAFE = re.compile(r"^[A-Za-z0-9_.-]+$")

FILES = {
    "index.html": "<h2>Welcome to our shop</h2><p>Browse the catalogue.</p>",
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
    return ("<html><head><title>ShopPlus</title></head><body>"
            "<table><tr><td>%s</td></tr></table>"
            "<p>Powered by ShopPlus</p></body></html>" % inner)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if not SCRIPT.match(path):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        params = {"dn": "example.com", "file": "index.html"}
        pairs = re.split(r"[&;]", query) if MODE == "vuln_cgipm" else query.split("&")
        for pair in pairs:
            k, _, v = pair.partition("=")
            if k in params:
                params[k] = unquote_plus(v, encoding="latin-1") if DECODE else v
        f = params["file"]
        if VULN and f.endswith("|"):
            # open(PAGE, "shops/$dn/$file"): "shops/x/;cmd|" is a read pipe.
            out = shell(("shops/%s/%s" % (params["dn"], f))[:-1])
            self._send(200, page(out))
            return
        if f in FILES:
            self._send(200, page(FILES[f]))
            return
        if VULN or SAFE.match(f):
            self._send(200, page("File %s not found" % f))
            return
        self._send(200, page("Invalid file name %s" % f))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
