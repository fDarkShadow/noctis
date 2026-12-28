#!/usr/bin/env python3
# Mock for phpLDAPadmin CVE-2024-9101 (entry_chooser.php element parameter reaching eval()).
#
# PLA_MODE
#   vuln    : 1.2.6.7 behaviour (htmlspecialchars + addslashes, then eval).
#   patched : Debian patched build (no eval, values kept in string literals).
#   echo    : every path reflects every query value with a phpLDAPadmin title, without eval.
# PLA_DIR   install folder, default "/phpldapadmin".
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PLA_MODE", "patched")
DIR = os.environ.get("PLA_DIR", "/phpldapadmin")
COOKIE = "5d89dac18813e15aa2f75788275e3588=noctismocksession"


def esc(v):
    return html.escape(v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"'), quote=False).replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        title = "<title>phpLDAPadmin (1.2.6.7) - </title>"
        if MODE == "echo":
            return self._send(200, title + " ".join(q.values()), [("Set-Cookie", COOKIE + "; path=/")])
        if parts.path == DIR + "/index.php":
            return self._send(200, "<html><head>%s</head><body></body></html>" % title, [("Set-Cookie", COOKIE + "; path=/")])
        if parts.path != DIR + "/entry_chooser.php":
            return self._send(404, "Not found")
        if COOKIE not in self.headers.get("Cookie", ""):
            return self._send(302, "", [("Location", "index.php")])
        form, element = esc(q.get("form", "")), esc(q.get("element", ""))
        if MODE == "vuln":
            js = "\teval ('o = opener.document.getElementById(\"%s\").%s;');\t\to.value = dn;" % (form, element)
        else:
            js = "\tvar formElement = opener.document.getElementById(\"%s\");\tvar elementName = \"%s\";" % (form, element)
        self._send(200, '<div class="popup"><h3 class="subtitle">Entry Chooser</h3><script type="text/javascript">\tfunction returnDN(dn) {%s\t}</script></div>' % js)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
