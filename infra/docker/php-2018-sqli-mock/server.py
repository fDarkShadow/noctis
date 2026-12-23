#!/usr/bin/env python3
"""Shared mock for five 2018 PHP application CVEs.

PRODUCT: oopblog | silurus | webiness | tina4 | parish
SQLI_MODE: vuln (the injected product is computed; parish announces v2.0) |
patched (input ignored; parish announces v2.1) | nodb (tina4 whose kim.db does not exist yet: a raw "/kim"
request builds it, which the feed must not do) | echo (the request is reflected, nothing is computed)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, unquote_plus

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "oopblog")
MODE = os.environ.get("SQLI_MODE", "patched")


def computed(text):
    m = re.search(r"(\d{6})\*(\d{6})", text)
    return str(int(m.group(1)) * int(m.group(2))) if m else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    created = False

    def handle_any(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        path = self.path.split("?")[0]
        text = unquote(self.path) + " " + unquote_plus(body)
        value = computed(text) if MODE == "vuln" else None
        shown = "nc%snc" % value if value else "Welcome"
        if MODE == "echo":
            return self._send(200, "<div class='contentsection contemplete'>Silurus WsDatabase Edit Menu Item : "
                                   + text + "</div>")
        if PRODUCT == "oopblog" and path == "/posts.php":
            return self._send(200, '<div class="contentsection contemplete clear"><h2>%s</h2></div>' % shown)
        if PRODUCT == "silurus" and path == "/wcategory.php":
            return self._send(200, "<a>%s</a> Powered by Silurus Free Classifieds Script" % shown)
        if PRODUCT == "webiness" and path == "/protected/library/ajax/WsModelGrid.php":
            if value:
                return self._send(500, "<b>Fatal error</b>:  WsDatabase: <code>SQLSTATE[HY000]: General error: "
                                       "1105 XPATH syntax error: '~%s~'</code>" % value)
            return self._send(200, "<tr><td>no data found</td></tr>")
        if PRODUCT == "tina4" and MODE == "nodb":
            if "/kim" in self.path:
                Handler.created = True
            if Handler.created and unquote(path) == "/kim.db":
                return self._send(200, b"SQLite format 3\x00", "application/octet-stream")
            return self._send(200, "<title>Tina4</title>")
        if PRODUCT == "tina4" and unquote(path) == "/kim.db" and MODE == "vuln":
            return self._send(206, b"SQLite format 3\x00", "application/octet-stream")
        if PRODUCT == "tina4" and path.startswith("/kim/menu/get/"):
            if value:
                return self._send(200, "<B>Edit Menu Item : %s</B>" % shown)
            return self._send(200, "Invalid Menu Item")
        if PRODUCT == "parish" and path == "/index.php/site/login":
            version = "v2.0" if MODE == "vuln" else "v2.1"
            return self._send(200, '<div id="footer"><a href="http://www.aliveparish.com">Alive Parish</a> '
                                   "<acronym title='%s\n'>%s\n</acronym>&nbsp;|</div>" % (version, version))
        return self._send(404, "Not Found")

    do_GET = do_POST = handle_any


if __name__ == "__main__":
    serve(Handler, HTTPServer)
