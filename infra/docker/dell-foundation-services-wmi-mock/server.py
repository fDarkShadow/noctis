#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("DFS_MODE", "patched") == "vuln"
ECHO = os.environ.get("DFS_ECHO", "") == "1"
OK = ('<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>'
      '<GetWmiCollectionResponse xmlns="http://tempuri.org/"><GetWmiCollectionResult><Row><Value>Microsoft Windows 10 Pro</Value></Row>'
      '</GetWmiCollectionResult></GetWmiCollectionResponse></s:Body></s:Envelope>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Server", "Microsoft-HTTPAPI/2.0")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self._send(404, "Not Found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        self.rfile.read(n)
        if ECHO or (VULN and self.path == "/Dell%20Foundation%20Services/ISystemInfoCapabilitiesApi"):
            self._send(200, OK, "text/xml")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
