#!/usr/bin/env python3
"""WiMAX modem (Seowon CPE) mock.

WIMAX_MODE:
  vuln     /cgi-bin/multi_wifi.cgi returns the Wi-Fi setup page without authentication
  patched  the CGI asks for a login (401)
  echo     every URL returns the page markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WIMAX_MODE", "patched")
PAGE = (
    "<html><head><title>SeowonCPE</title></head><body><h1>WiMAX</h1>"
    "<form name=wifi_setup><select name=wifi_mode></select><select name=auth_mode></select>"
    "<input name=w_ssid value=home><input name=network_key value=secret1234></form></body></html>"
)
PAGE_HTML = PAGE.replace("<h1>WiMAX</h1>", "<h1>>WiMAX</h1>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE_HTML)
        if path == "/cgi-bin/multi_wifi.cgi":
            if MODE == "vuln":
                return self._send(200, PAGE_HTML)
            return self._send(401, "<html>Login required</html>")
        return self._send(404, "<html>Not Found</html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
