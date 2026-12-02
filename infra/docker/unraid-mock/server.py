#!/usr/bin/env python3
"""Mock for Unraid OS 6.8.0 — CVE-2020-5847 (template.php RCE) and CVE-2020-5849
(auth_request.php whitelist bypass).
Ported from OpenVAS NASLs 2020/unraid/gb_unraid_rce_vuln_feb20_active.nasl and
gb_unraid_auth_bypass_vuln_feb20_active.nasl (GPL-2.0-only, Greenbone Community Feed).

UNRAID_NOAUTH=1 (container_env) simulates an Unraid with no root password set:
every page, /Settings included, is served without a login."""
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("UNRAID_MODE", "patched") == "vuln"
NO_AUTH = os.environ.get("UNRAID_NOAUTH", "") == "1"

SETTINGS_HTML = (
    "<!DOCTYPE html><html><head><title>Tower/Settings</title></head><body>"
    "<div class=\"Panel\"><a href=\"/Settings/DateTime\">"
    "<img src=\"/webGui/icons/clock.png\" class=\"PanelImg\">"
    "<div class=\"PanelText\">Date and Time</div></a></div>"
    "<div class=\"Panel\"><a href=\"/Settings/DiskSettings\">"
    "<img src=\"/webGui/icons/disk.png\" class=\"PanelImg\">"
    "<div class=\"PanelText\">Disk Settings</div></a></div>"
    "</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect_login(self):
        self.send_response(302)
        self.send_header("Location", "/login")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def do_GET(self):
        if VULN_MODE and self.path.startswith("/webGui/images/green-on.png") and "site[x][text]" in self.path:
            html = ("<html><head><title>phpinfo()</title></head><body>"
                    "<h1>PHP Version 7.3.11</h1>"
                    "<tr><td>PHP API</td><td>20180731</td></tr>"
                    "</body></html>")
            self._send(200, html, ct="text/html")
        elif self.path.split("?")[0] in ("/Settings", "/Settings/"):
            # CVE-2020-5849 control request: protected page, no session.
            if NO_AUTH:
                self._send(200, SETTINGS_HTML, ct="text/html")
            else:
                self._redirect_login()
        elif self.path.split("?")[0] == "/webGui/images/green-on.png/Settings":
            # CVE-2020-5849: 6.8.0 whitelists by strpos() prefix, so the asset
            # prefix lets the Settings page through; 6.8.1 matches exactly.
            if VULN_MODE or NO_AUTH:
                self._send(200, SETTINGS_HTML, ct="text/html")
            else:
                self._redirect_login()
        elif self.path.split("?")[0] == "/login":
            self._send(200, "<html><body><form action=\"/login\" method=\"post\">"
                            "<input name=\"username\"><input name=\"password\" type=\"password\">"
                            "</form></body></html>", ct="text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
