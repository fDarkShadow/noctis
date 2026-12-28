#!/usr/bin/env python3
"""CIRCUTOR TCP2RS+ configuration web page (CVE-2024-8892), after the vendor manual M98233201-03."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("TCP2RS_MODE", "patched") == "vuln"
# "other": another device's page that also shows a version 1.3b
VARIANT = os.environ.get("TCP2RS_VARIANT", "")


def page():
    version = "1.3b" if VULN else "1.4"
    mac, extra = "00:26:45:00:00:01", ""
    if VARIANT == "other":
        mac = "00:11:22:33:44:55"
    if VARIANT == "input":
        extra = f'<tr><td>Version</td><td><input type="text" value="{version}" readonly></td></tr>'
    else:
        extra = f"<tr><td>Version</td><td>{version}</td></tr>"
    return ("<html><head><title>Setup</title></head><body>"
            "<h3>Network setup</h3><h3>Protocol setup</h3><h3>Serial port setup</h3><h3>Security setup</h3>"
            f"<h3>Information</h3><table>{extra}<tr><td>MAC</td><td>{mac}</td></tr></table>"
            "</body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        ok = self.path == "/"
        body = (page() if ok else "Not found").encode()
        self.send_response(200 if ok else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
