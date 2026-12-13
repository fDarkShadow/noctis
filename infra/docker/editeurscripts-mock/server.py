#!/usr/bin/env python3
# Mock for the EditeurScripts PHP applications (EsContacts 1.0, EsBaseAdmin 2.1,
# EsPartenaires 1.0, EsNews 1.2): reflected cross-site scripting in the msg
# parameter (CVE-2008-2037, CVE-2008-6868, CVE-2008-6876, CVE-2009-2581).
# The sources are no longer published; the mock follows the advisories: the
# login page (modifier.php for EsNews) prints msg without escaping.
#
# ES_MODE
#   vuln      : the page of every product in ES_PRODUCTS prints msg as received.
#   patched   : same pages, msg is HTML-escaped.
#   reflector : not EditeurScripts — every *.php path, existing or not, prints
#               all its parameters unescaped (generic reflector, must not be
#               reported thanks to the feed's absent-script control).
# ES_PRODUCTS comma list of escontacts,esbaseadmin,espartenaires,esnews (default all).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ES_MODE", "patched")
PRODUCTS = set(os.environ.get("ES_PRODUCTS", "escontacts,esbaseadmin,espartenaires,esnews").split(","))
PAGES = {
    "/EsContacts/login.php": "escontacts",
    "/EsBaseAdmin/default/login.php": "esbaseadmin",
    "/EsPartenaires/login.php": "espartenaires",
    "/EsNews/admin/news/modifier.php": "esnews",
}
PAGE = """<html>
<head><title>Connexion</title></head>
<body>
<form method="post" action="login.php"><input name="login"><input type="password" name="pass"></form>
<p class="msg">{msg}</p>
</body>
</html>
"""
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.9"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        if MODE == "reflector":
            if parts.path.endswith(".php"):
                self._send(200, "<html><body>Request: " + " ".join(params.values()) + "</body></html>")
            else:
                self._send(404, NOT_FOUND)
            return
        prod = PAGES.get(parts.path)
        if prod and prod in PRODUCTS:
            msg = params.get("msg", "")
            self._send(200, PAGE.format(msg=msg if MODE == "vuln" else html.escape(msg)))
            return
        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
