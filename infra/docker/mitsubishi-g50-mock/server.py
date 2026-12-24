#!/usr/bin/env python3
"""Mitsubishi Electric G-50 XML interface (/servlet/MIMEReceiveServlet).
G50_MODE: vuln, patched (request refused without login), echo (returns the request body), other (another XML product)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("G50_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found", "text/html")

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if self.path != "/servlet/MIMEReceiveServlet":
            return self._send(404, "Not found", "text/html")
        if MODE == "echo":
            return self._send(200, req)
        if MODE == "patched":
            return self._send(401, "Unauthorized", "text/html")
        head = '<?xml version="1.0" encoding="UTF-8"?><Packet><Command>getResponse</Command><DatabaseManager>'
        model = "PLC-9000" if MODE == "other" else "G-50A"
        if "<Command>getRequest</Command>" in req and "<SystemData " in req:
            return self._send(200, head + '<SystemData Model="%s" Version="3.33" /></DatabaseManager></Packet>' % model)
        self._send(200, head + "</DatabaseManager></Packet>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
