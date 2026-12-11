#!/usr/bin/env python3
# Mock for CVE-2019-16645 — Embedthis GoAhead 2.5.0 Host header injection.
#
# GOAHEAD_MODE
#   vuln    : POST /goform/login, /config/log_off_page.htm and / answer with a 302
#             whose Location header and "has moved" body link are built from the
#             request's Host header.
#   patched : the same requests redirect to a fixed, configured host name (Host ignored).
#   echo    : server that mirrors the whole request in a 200 reply (no redirect):
#             must not be reported.
# GOAHEAD_SERVER
#   Server header value, default "GoAhead-Webs". Any other value models a web
#   server that is not GoAhead.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GOAHEAD_MODE", "patched")
SERVER = os.environ.get("GOAHEAD_SERVER", "GoAhead-Webs")
FIXED = "device.local"
PAGES = ("/goform/login", "/config/log_off_page.htm", "/")


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=()):
        body = body.encode("latin-1")
        self.send_response(code)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html><body>Welcome</body></html>\n")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length) if length else b""
        if MODE == "echo":
            self._send(200, "ECHO\n" + str(self.headers) + data.decode("latin-1"))
            return
        if self.path not in PAGES:
            self._send(404, "<html><body><h2>Access Error: Page Not Found</h2></body></html>\n")
            return
        host = self.headers.get("Host", FIXED) if MODE == "vuln" else FIXED
        url = "http://%s/home.asp" % host
        body = '<html><head></head><body>\r\n\t\tThis document has moved to a new <a href="%s">location</a>.\r\n\t\tPlease update your documents to reflect the new location.\r\n\t\t</body></html>\r\n' % url
        self._send(302, body, [("Location", url)])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
