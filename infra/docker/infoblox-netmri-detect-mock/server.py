#!/usr/bin/env python3
"""Infoblox NetMRI web interface detected mock (no CVE).

POST /netmri/config/userAdmin/login.tdf (mode=LOGIN-FORM)

NETMRIDET_MODE
  vuln     the login page (title NetMRI Login, version row)
  vuln2    the "Network Automation Login" title variant
  vuln3    only the "Infoblox NetMRI Appliance" text
  patched  the path is not served (404)
  echo     every path returns the page (the control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("NETMRIDET_MODE", "patched")
PAGES = {
    "vuln": "<html><head><title>NetMRI Login</title></head><body><table><tr><td>Version:</td>\n<td>7.4.2.1</td></tr></table></body></html>",
    "vuln2": "<html><head><title>Network Automation Login</title></head><body></body></html>",
    "vuln3": "<html><head><title>Login</title></head><body>Infoblox NetMRI Appliance</body></html>",
}
PAGES["echo"] = PAGES["vuln"]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode(errors="replace") if n else ""
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGES["echo"])
        if path == "/netmri/config/userAdmin/login.tdf" and "mode=LOGIN-FORM" in data:
            if MODE in PAGES:
                return self._send(200, PAGES[MODE])
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
