#!/usr/bin/env python3
"""OSClass classifieds mock — admin login page + search page for the
CVE-2012-0973/0974/5162/5163 check (OSClass before 2.3.5).

Environment:
  OSCLASS_MODE  vuln | patched
                  vuln:    the search page echoes sCity / sPattern / sPriceMax /
                           sPriceMin raw into the HTML (CVE-2012-0974)
                  patched: the same values are HTML-escaped
  OSCLASS_DIR   install path ("" = web root, default "/osclass")
  OSCLASS_PARAM vuln only: the one parameter that is NOT escaped (default "sCity";
                  "sPattern" models a build that fixed sCity only)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("OSCLASS_MODE", "patched") == "vuln"
DIR = os.environ.get("OSCLASS_DIR", "/osclass").rstrip("/")
PARAM = os.environ.get("OSCLASS_PARAM", "sCity")
PARAMS = ("sCity", "sPattern", "sPriceMax", "sPriceMin")

ADMIN = ('<html><head><title>OSClass admin panel login</title>'
         '<meta name="generator" content="OSClass"></head><body>'
         '<form action="index.php"><input name="user"></form>'
         '<h1><a href="http://osclass.org" title="OSClass">OSClass</a></h1></body></html>')


def search_page(q):
    vals = []
    for p in PARAMS:
        v = q.get(p, [""])[0]
        raw = VULN and p == PARAM
        vals.append('<input type="text" name="%s" value="%s">' % (p, v if raw else html.escape(v, quote=True)))
    return ('<html><head><title>Search - Classifieds</title></head><body>'
            '<form method="get">%s</form><p>0 listings</p></body></html>' % "".join(vals))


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
        q = parse_qs(u.query)
        if u.path == DIR + "/oc-admin/index.php":
            self._send(200, ADMIN)
        elif u.path == DIR + "/index.php" and q.get("page", [""])[0] == "search":
            self._send(200, search_page(q))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
