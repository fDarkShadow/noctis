#!/usr/bin/env python3
"""Cisco multiplatform IP phone status page mock (CVE-2024-20378).

MPP_MODE: vuln (12.0.3, XML status page), html (11.3.7, web page only), sr (12.0.4SR1), patched (12.0.5),
other (provisioning server listing load files), echo (every path answers the query only),
inventory (a web page listing phone firmware without being a phone).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MPP_MODE", "patched")
LOADS = {"vuln": "sip68xx.12-0-3MPP0203-204", "sr": "sip68xx.12-0-4SR1MPP0001-1", "patched": "sip68xx.12-0-5MPP0001-1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self.send(200, f"<html>{self.path}</html>")
        if MODE == "other":
            return self.send(200, "<html><a href=\"sip68xx.11-3-7MPP0001.272.loads\">sip68xx.11-3-7MPP0001.272.loads</a></html>")
        if MODE == "inventory":
            return self.send(200, "<html><th>Model</th><th>Software Version</th><tr><td>CP-6821</td><td>sip68xx.11-3-7MPP0001-272</td></tr></html>")
        if MODE == "html" and path == "/":
            return self.send(200, "<html><table><tr><td>Product Name:</td><td>CP-6821-3PCC</td></tr><tr><td>Software Version:</td><td><font>sip68xx.11-3-7MPP0001-272</font></td></tr></table></html>")
        if MODE in LOADS and path == "/admin/status.xml":
            return self.send(200, f"<status><Product_Name>CP-6821-3PCC</Product_Name><Software_Version>{LOADS[MODE]}</Software_Version></status>", "text/xml")
        self.send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
