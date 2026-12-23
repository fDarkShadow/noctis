#!/usr/bin/env python3
# Mock for the Fabrik, WebErpMesv2 and E-cab Taxi Booking Manager CVE 2026 checks.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse

from mocklib import serve

VULN = os.environ.get("LOT129_MODE", "patched") == "vuln"
# Every page belongs to another product.
OTHER = os.environ.get("LOT129_OTHER") == "1"
# Every application path redirects to the login page, as a front end that guards everything does.
CATCHALL = os.environ.get("LOT129_CATCHALL") == "1"

LOGIN = ('<html><head><title>WEB ERP MES</title>'
         '<link rel="stylesheet" href="/vendor/adminlte/dist/css/adminlte.min.css"></head>'
         '<body><form action="/login" method="post"></form></body></html>')
EXPENSE_FILE = re.compile(r"^/en/human-resources/expense/file/[a-f0-9\-]+\.(jpeg|jpg|png|gif|pdf)$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", location=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlparse(self.path).path

        if path == "/administrator/components/com_fabrik/fabrik.xml":
            name = "Other Component" if OTHER else "fabrik"
            version = "4.6.7" if VULN else "4.6.8"
            return self._send(200, f'<?xml version="1.0"?>\n<extension type="component">\n'
                                   f"\t<name>{name}</name>\n\t<version>{version}</version>\n</extension>\n",
                              "application/xml")

        if path == "/wp-content/plugins/ecab-taxi-booking-manager/readme.txt":
            title = "Some Other Plugin" if OTHER else "E-cab Taxi Booking Manager for Woocommerce"
            version = "2.0.3" if VULN else "2.0.5"
            return self._send(200, f"=== {title} ===\nStable tag: trunk\n\n== Changelog ==\n"
                                   f"= {version} = \n1. changes\n= 2.0.1 = \n1. changes\n", "text/plain")

        if path == "/login":
            return self._send(200, "<html><title>Sign in</title></html>" if OTHER else LOGIN)
        if CATCHALL and path.startswith("/en/"):
            return self._send(302, "", location="/login")
        if path == "/en/human-resources/expense/show/1":
            return self._send(302, "", location="/login")
        if EXPENSE_FILE.match(path) and not VULN:
            return self._send(302, "", location="/login")
        return self._send(404, "Not Found")

    def do_POST(self):
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
