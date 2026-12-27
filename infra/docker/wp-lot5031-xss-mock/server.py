#!/usr/bin/env python3
"""Reflected XSS mock for two WordPress plugin scripts.

- AntiSpam for Contact Form 7 (CVE-2024-27961): b8 install/setup_berkeleydb.php writes the request
  path, PATH_INFO included, into its form action.
- wp-mpdf (CVE-2024-27962): GeSHi contrib/cssgen.php step 3 writes default-styles into its page.

LOT5031_MODE  vuln (reflects unescaped) | escaped (script present, escapes) | patched (script absent)
Every other path answers 404 with a short page that names no product.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT5031_MODE", "patched")
B8 = "/wp-content/plugins/cf7-antispam/vendor/l3u/b8/install/setup_berkeleydb.php"
CSSGEN = "/wp-content/plugins/wp-mpdf/vendor/geshi/geshi/contrib/cssgen.php"


def show(value):
    return value if MODE == "vuln" else html.escape(value, quote=True)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = unquote(url.path)
        query = parse_qs(url.query)
        if MODE != "patched" and (path == B8 or path.startswith(B8 + "/")):
            self._send(200, '<h1>b8 Berkeley DB setup</h1>\n\n<form action="%s" method="post">\n' % show(path))
        elif MODE != "patched" and path == CSSGEN and query.get("step") == ["3"]:
            style = show(query.get("default-styles", [""])[0])
            self._send(200, "<title>GeSHi CSSGen</title><h1>Step 3</h1><pre>/* GeSHi */\n.php .de1, .php .de2 {%s}</pre>" % style)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
