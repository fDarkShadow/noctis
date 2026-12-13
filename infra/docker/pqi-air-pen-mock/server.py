#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# PQI_MODE: vuln (configuration export served), patched (login required), echo (every path returns the export)
MODE = os.environ.get("PQI_MODE", "patched")
CONF = ("staWirelessMode=9\nwanConnectionMode=DHCP\nHostName=AirPen\nlan_ipaddr=192.168.1.1\n"
        "WAN_MAC_ADDR=00:11:22:33:44:55\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, CONF)
        if self.path == "/cgi-bin/ExportSettings.sh":
            if MODE == "vuln":
                return self._send(200, CONF)
            return self._send(401, "Unauthorized", "text/html")
        self._send(404, "Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
