#!/usr/bin/env python3
"""SuperWebMailer SOAP API description page mock (CVE-2024-24131).

/login.php carries the product generator meta; /api/api.php/<extra> renders the NuSOAP description page, whose WSDL link
quotes PHP_SELF raw (vuln) or HTML-encoded (patched). SWM_MODE=other serves the same SOAP page without SuperWebMailer.
SWM_PREFIX installs the product in a subdirectory, SWM_SERVICE names the SOAP service (the product's is
SuperWebMailerAPI), SWM_LOGIN=off removes the login page.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SWM_MODE", "patched")
PREFIX = os.environ.get("SWM_PREFIX", "")
SERVICE = os.environ.get("SWM_SERVICE", "Service" if MODE == "other" else "SuperWebMailerAPI")
LOGIN = os.environ.get("SWM_LOGIN", "on") == "on"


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
        path = unquote(urlsplit(self.path).path)
        if LOGIN and path == PREFIX + "/login.php":
            product = "Other Mailer" if MODE == "other" else "SuperWebMailer http://www.superwebmailer.de/"
            self._send(200, f'<html><head><meta name="generator" content="{product}" /></head><body>Login</body></html>')
        elif path == PREFIX + "/api/api.php" or path.startswith(PREFIX + "/api/api.php/"):
            link = path if MODE != "patched" else html.escape(path)
            self._send(200, f"<html><head><title>NuSOAP: {SERVICE}</title></head><body><div class=nav>"
                       f'<p>View the <a href="{link}?wsdl">WSDL</a> for the service.</p></div></body></html>')
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
