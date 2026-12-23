#!/usr/bin/env python3
"""ILIAS shib_logout.php (CVE-2026-80428): vuln (10.9), footerless (10.9 without version),
broken (11.2, handler aborts), patched (10.10), old (8.23, no back-channel handler), other (a Shibboleth app that is not ILIAS)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ILIAS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        version = {"vuln": "10.9 2026-07-07", "broken": "11.2 2026-07-07", "old": "8.23 2025-01-01"}.get(MODE, "10.10 2026-08-11")
        wsdl = ('<?xml version ="1.0" encoding ="UTF-8" ?>\n<definitions name="LogoutNotification" '
                'targetNamespace="urn:mace:shibboleth:2.0:sp:notify">\n'
                '<service name="LogoutNotificationService"></service>\n</definitions>')
        if path == "/login.php":
            title = "Moodle" if MODE == "other" else "Login to ILIAS: ILIAS"
            footer = "" if MODE in ("footerless", "other") else "powered by ILIAS (v%s)" % version
            self._send(200, "<html><head><title>%s</title></head><body><footer>%s</footer></body></html>" % (title, footer))
        elif path == "/shib_logout.php":
            if MODE in ("patched", "old"):
                self._send(302, headers={"Location": "/login.php"})
            elif MODE == "broken":
                self._send(500, "Whoops, looks like something went wrong.")
            else:
                self._send(200, wsdl, "text/xml;charset=UTF-8")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
