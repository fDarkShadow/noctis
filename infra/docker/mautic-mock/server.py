#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Mautic landing pages: page 1 published, page 3 unpublished, page 2 deleted.
MODE = os.environ.get("MAUTIC_MODE", "patched")
PAGES = {1: True, 3: os.environ.get("MAUTIC_ALL_PUBLISHED") == "1"}
CATCHALL = os.environ.get("MAUTIC_CATCHALL") == "1"   # every preview is served and every public address refused
OTHER = os.environ.get("MAUTIC_OTHER") == "1"         # same answers on a product that is not Mautic

LOGIN = ('<!DOCTYPE html><html><head><title>%s</title>'
         '<link rel="stylesheet" href="/media/css/app.css" data-source="%s" />'
         '<script>var mautic%s = \'\';</script></head><body>login</body></html>')


class Handler(BaseHTTPRequestHandler):

    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/s/login":
            return self._send(200, LOGIN % (("App", "app", "AppPath") if OTHER else ("Mautic", "mautic", "BasePath")))
        preview = re.fullmatch(r"/page/preview/(\d+)", self.path)
        public = re.fullmatch(r"/(\d+):noctis", self.path)
        if CATCHALL and preview:
            return self._send(200, "<html>page</html>")
        if CATCHALL and public:
            return self._send(403, "Access denied")
        m = preview or public
        if not m or int(m.group(1)) not in PAGES:
            return self._send(404, "Page not found")
        published = PAGES[int(m.group(1))]
        if preview:
            if MODE != "vuln" and not published:
                return self._send(403, "Access denied")
            return self._send(200, "<html><body>landing page</body></html>")
        if not published:
            return self._send(403, "Access denied")
        self._send(301, "", [("Location", "/some-page")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
