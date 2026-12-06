#!/usr/bin/env python3
"""Document Manager (dmanager, "Porte Documents") mock — login page and
php/version file for the CVE-2010-0612 version check (fixed in 4.0).

The real markup is not available (project site and tarballs are gone); these
pages only carry the strings the detection reads.

Environment:
  DMANAGER_MODE     vuln (default version 3.0) | patched (default 4.0)
  DMANAGER_VERSION  overrides the version shown
  DMANAGER_DIR      install path ("" = web root, or e.g. "/dmanager")
  DMANAGER_PAGE     en | fr | catchall | noversion
                      en:        English login page "Document Manager version X"
                      fr:        French login page "Porte Documents", no version
                                 on it; version only in php/version
                      catchall:  not Document Manager — every path answers 200
                                 with a page holding "version 2.1" / numbers
                      noversion: login page names the product, no version on
                                 it, php/version absent (404)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DMANAGER_MODE", "patched")
VERSION = os.environ.get("DMANAGER_VERSION") or ("3.0" if MODE == "vuln" else "4.0")
DIR = os.environ.get("DMANAGER_DIR", "").rstrip("/")
PAGE = os.environ.get("DMANAGER_PAGE", "en")

FORM = ('<form method="post" action="login.php"><input type="text" name="login">'
        '<input type="password" name="password"><input type="submit" value="OK">'
        '</form>')


def login_page():
    if PAGE == "fr":
        return ("<html><head><title>Porte Documents</title></head><body>"
                "<h1>Porte Documents</h1><p>Identification</p>%s</body></html>" % FORM)
    if PAGE == "noversion":
        return ("<html><head><title>Document Manager</title></head><body>"
                "<h1>Document Manager</h1>%s</body></html>" % FORM)
    return ("<html><head><title>Document Manager</title>"
            "<!-- jquery version 1.3.2 --></head><body>"
            "<h1>Document Manager</h1>%s<div class=\"foot\">Document Manager "
            "version %s - GNU GPL</div></body></html>" % (FORM, VERSION))


CATCHALL = ("<html><head><title>Intranet</title></head><body><p>Portal version "
            "2.1 (build 1.1), 2009</p></body></html>")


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
        if PAGE == "catchall":
            self._send(200, CATCHALL)
        elif path == DIR + "/php/login.php":
            self._send(200, login_page())
        elif path == DIR + "/php/version" and PAGE != "noversion":
            self._send(200, VERSION + "\n", "text/plain")
        else:
            self._send(404, "<html><body><h1>Not Found</h1><p>Apache 2.2.14</p></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
