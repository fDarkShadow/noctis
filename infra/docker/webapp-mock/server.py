#!/usr/bin/env python3
"""WebAPP mock — mods/apage/apage.cgi f= command execution (CVE-2005-1628).

WebAPP (web-app.net "Web Automated Perl Portal") 0.9.9.2.1 ships the apage
module, mods/apage/apage.cgi, which shows a static page: it opens the file
named by f= with Perl's two-argument open() and prints it inside the portal
template. A value ending in `|` makes open() run "<pagedir>/<f>" through
/bin/sh as a read pipe — "pages/file.htm.|<cmd>" runs <cmd> (the first word
just fails) and its output is printed as the page (EDB 1004/1005).

WEBAPP_MODE
  vuln          the query string is URL-decoded (WebAPP's own parser).
  vuln_rawqs    the query string is used raw (never decoded) — the feed's
                single ${IFS} payload must work here too.
  patched       f= is restricted to [A-Za-z0-9_.-]; an invalid name is
                reflected raw in a "Page … not found" line (a reflector, to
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

MODE = os.environ.get("WEBAPP_MODE", "patched")
VULN = MODE in ("vuln", "vuln_rawqs")
DECODE = MODE != "vuln_rawqs"

SCRIPT = re.compile(r"^/cgi-bin/mods/apage/apage\.cgi$")
EXPR = re.compile(r"`expr (\d+) - (\d+)`")
SAFE = re.compile(r"^[A-Za-z0-9_.-]+$")

PAGES = {
    "about.htm": "<h2>About us</h2><p>Welcome to our community portal.</p>",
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


def page(title, inner):
    return ("<html><head><title>%s</title>"
            '<meta name="Generator" content="WebAPP v0.9.9.2.1"></head><body>'
            "<table><tr><td>%s</td></tr></table>"
            '<p>This site was made with <a href="http://www.web-app.net">WebAPP</a> v0.9.9.2.1</p>'
            "</body></html>" % (title, inner))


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
        if path in ("/cgi-bin/", "/cgi-bin/index.cgi"):
            self._send(200, page("WebAPP", "Home"))
            return
        if not SCRIPT.match(path):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        f = "about.htm"
        for pair in query.split("&"):
            k, _, v = pair.partition("=")
            if k == "f":
                f = unquote_plus(v) if DECODE else v
        if VULN and f.endswith("|"):
            # open(PAGE, "pages/$f"): "pages/file.htm.|cmd|" is a read pipe.
            out = shell(("pages/" + f)[:-1])
            self._send(200, page("Page", out))
            return
        if f in PAGES:
            self._send(200, page("Page", PAGES[f]))
            return
        if VULN or SAFE.match(f):
            self._send(200, page("Page", "Page %s not found" % f))
            return
        self._send(200, page("Page", "Invalid page name %s" % f))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
