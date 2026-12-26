#!/usr/bin/env python3
"""ASUS router web interface mock for the path-based login bypass (asus-dsl-ac88u-path-auth-bypass feed).

ASUS_MODE=vuln      /js/..%2f%2f/ and /images/..%2f%2f/ skip the login check
ASUS_MODE=images    only the /images/ prefix is accepted
ASUS_MODE=asuswrt   bypass accepted, firmware without wizard.htm (settings page only)
ASUS_MODE=patched   every protected page redirects to the login page
ASUS_MODE=open      every path returns the wizard page (catch-all server)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ASUS_MODE", "patched")
WIZARD = b"<html><head><script>function initial(){ show_wizardmenu(); }</script></head><body></body></html>"
SYSTEM = b'<html><body><input id="http_username_new" name="http_username_new"></body></html>'
LOGIN = b'<html><head><meta http-equiv="refresh" content="0; url=/Main_Login.asp"></head></html>'


class Handler(BaseHTTPRequestHandler):
    server_version = "httpd/2.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None):
        self.send_response(code)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        both = ("/js/..%2f%2f/", "/images/..%2f%2f/")
        prefixes = {"vuln": both, "asuswrt": both, "images": both[1:]}.get(MODE, ())
        pages = {"wizard.htm": WIZARD, "Advanced_System_Content.asp": SYSTEM}
        if MODE == "asuswrt":
            del pages["wizard.htm"]
        if MODE == "open":
            self._send(200, WIZARD + SYSTEM)
            return
        for prefix in prefixes:
            if self.path.startswith(prefix) and self.path[len(prefix):] in pages:
                self._send(200, pages[self.path[len(prefix):]])
                return
        self._send(302, LOGIN, "/Main_Login.asp")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
