#!/usr/bin/env python3
"""Home page of a Pepperl+Fuchs IO-Link master web interface.

IOLM_MODE is vuln (firmware 1.6.20), patched (1.7.8) or other (an unrelated page quoting a version).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("IOLM_MODE", "patched")
VERSION = {"vuln": "1.6.20", "patched": "1.7.8"}.get(MODE, "1.6.20")

ROWS = [
    ("Host Name", ""),
    ("Type Code", "ICE2-8IOL-G65L-V1D"),
    ("Article Number", "70104877"),
    ("Application Base", f"EtherNet/IP {VERSION}"),
    ("Supported Protocols", "EtherNet/IP, ModbusTCP, OPC UA, MQTT"),
]
if MODE == "other":
    ROWS = [("Product", "Gateway"), ("Application Base", "EtherNet/IP 1.6.20")]

PAGE = (
    "<html><head><title>Home</title></head><body><h1>Home</h1><table><tr><th colspan=\"2\">SYSTEM INFORMATION</th></tr>"
    + "".join(f"<tr><td>{k}</td>\n<td>{v}</td></tr>" for k, v in ROWS)
    + "</table></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        found = self.path in ("/", "/index.php")
        body = (PAGE if found else "Not found").encode()
        self.send_response(200 if found else 404)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
