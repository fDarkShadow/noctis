#!/usr/bin/env python3
"""BLOG:CMS 4.2.1.f mock — photo/templates/admin_default/confirm.tpl.php 'nsextt' reflected.

BLOGCMS_MODE: vuln (echoed raw), patched (HTML-encoded), echo (not BLOG:CMS: reflects the
query string on every path). The app may live under /blog or /cms.
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("BLOGCMS_MODE", "patched")
TPL = "/photo/templates/admin_default/confirm.tpl.php"


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        for pre in ("/blog", "/cms"):
            if path.startswith(pre + "/"):
                path = path[len(pre):]
        get = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        term = get.get("nsextt", "")
        if MODE == "echo":
            return self._send(200, "<html><body>%s</body></html>" % term)
        if path == TPL:
            shown = term if MODE == "vuln" else esc(term)
            return self._send(200, '<form action=""><p>Confirm</p><input type="hidden" '
                                   'name="x" value="%s"/></form>' % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
