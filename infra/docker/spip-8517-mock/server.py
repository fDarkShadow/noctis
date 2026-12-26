#!/usr/bin/env python3
"""SPIP BigUp uploaded-field-name code execution (CVE-2024-8517), as observed on real SPIP 4.3.1 / 4.3.2.

SPIP_MODE     vuln: die('N'.(a*c).'Z') in a file field name answers the product; patched: the home page
SPIP_VERSION  announced in Composed-By
SPIP_NOFORM   "1": no public page carries a form
SPIP_OTHER    "1": another application
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("SPIP_MODE", "patched") == "vuln"
VERSION = os.environ.get("SPIP_VERSION", "4.3.1" if VULN else "4.3.2")
NOFORM = os.environ.get("SPIP_NOFORM", "") == "1"
OTHER = os.environ.get("SPIP_OTHER", "") == "1"
ARGS = "PXnEXQKYdDALODZNqR5unjtxGfEEbN6jrJeDk2vx/kxikEm96PtCB7fYQUUowMiK=="
FIELD = re.compile(r"""name="f[0-9a-f]+\['\.die\('N'\.\((\d+)\*(\d+)\)\.'Z'\)\.'\]"; filename=""")
FORM = """<form method='post'><span><input name='formulaire_action' type='hidden'
\t\tvalue='login'><input name='formulaire_action_args' type='hidden'
\t\tvalue='%s'><input name='formulaire_action_sign' type='hidden'
\t\tvalue=''></span></form>""" % ARGS


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        if not OTHER:
            self.send_header("Composed-By", "SPIP %s @ www.spip.net" % VERSION)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if OTHER or url.path != "/spip.php":
            return self._send(404, "<html><body>Not found</body></html>")
        page = parse_qs(url.query).get("page", [""])[0]
        if page in ("login", "spip_pass") and not NOFORM:
            return self._send(200, "<html><body>%s</body></html>" % FORM)
        self._send(200, "<html><head><title>Mon site SPIP</title></head><body></body></html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        field = FIELD.search(body)
        valid = ARGS in body and 'name="bigup_retrouver_fichiers"' in body and not NOFORM
        if not OTHER and VULN and valid and field:
            return self._send(200, "N%dZ" % (int(field.group(1)) * int(field.group(2))))
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
