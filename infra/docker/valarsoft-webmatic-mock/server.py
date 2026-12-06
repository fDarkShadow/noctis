#!/usr/bin/env python3
"""Valarsoft Webmatic mock — home page fingerprint for the CVE-2009-4379 /
CVE-2009-4380 version checks (Webmatic before 3.0.3).

Environment:
  WEBMATIC_MODE     vuln (default version 3.0.2) | patched (default 3.0.3)
  WEBMATIC_VERSION  overrides the version printed in the footer
  WEBMATIC_DIR      install path ("" = web root, or e.g. "/webmatic")
  WEBMATIC_PAGE     default | custom | title | decoy
                      default: stock home page — "Welcome to Webmatic" title
                               plus the "Powered by: Webmatic X.Y" footer link
                      custom:  site title changed by the owner, footer link only
                      title:   default title, version as plain footer text
                               ("Webmatic X.Y - Valarsoft", no link)
                      decoy:   not Webmatic — a page that merely names
                               "Webmatic 2.1" in plain text (no title, no footer)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBMATIC_MODE", "patched")
VERSION = os.environ.get("WEBMATIC_VERSION") or ("3.0.2" if MODE == "vuln" else "3.0.3")
DIR = os.environ.get("WEBMATIC_DIR", "").rstrip("/")
PAGE = os.environ.get("WEBMATIC_PAGE", "default")

FOOTER = ('<div class="foot"><a href="http://www.valarsoft.com" TARGET="NEW">'
          'Powered by: Webmatic %s</a></div>' % VERSION)


def home_page():
    if PAGE == "decoy":
        return ("<html><head><title>CMS reviews</title></head><body>"
                "<h1>Comparing PHP CMS</h1><p>We tried Webmatic 2.1 last year "
                "and moved on.</p></body></html>")
    title = "Rossi Photography" if PAGE == "custom" else "Welcome to Webmatic"
    foot = ("<div class=\"foot\">Webmatic %s - Valarsoft</div>" % VERSION
            if PAGE == "title" else FOOTER)
    return ("<html><head><title>Webmatic</title></head><body>"
            "<table><tr><td><h1>%s</h1></td></tr>"
            "<tr><td>Home page</td></tr><tr><td>%s</td></tr></table>"
            "</body></html>" % (title, foot))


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
        path = self.path.split("?", 1)[0]
        if path in (DIR + "/index.php", DIR + "/", DIR or "/"):
            self._send(200, home_page())
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
