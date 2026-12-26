#!/usr/bin/env python3
"""Login As Users mock for CVE-2024-43311. LAU_MODE: vuln | patched | readme (affected release, panel never rendered)
| always (patched release on a page that always contains the panel markup) | other (product absent)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LAU_MODE", "patched")
VERSION = "1.4.2" if MODE in ("vuln", "readme") else "1.4.3"
PANEL = ('<div class="gwslau_logout_box gwslau_sidepanel" id="gwslau_sidepanel"><span></span>'
         '<button id="gwslau_logout_btn_logout_box">Back To Your Account</button></div>')


class Handler(BaseHTTPRequestHandler):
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
        path = self.path.split("?")[0]
        cookie = self.headers.get("Cookie", "")
        forged = "gwslau_new_user_id=" in cookie and "gwslau_old_user_id=" in cookie
        if path == "/":
            panel = PANEL if MODE == "always" or (MODE == "vuln" and forged) else ""
            self._send(200, f"<html><body>Home{panel}</body></html>")
        elif MODE != "other" and path == "/wp-content/plugins/login-as-users/readme.txt":
            self._send(200, f"=== Login As Users ===\nStable tag: {VERSION}\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
