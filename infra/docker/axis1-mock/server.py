#!/usr/bin/env python3
"""Apache Axis 1.4 (CVE-2026-90436): vuln (version service, SOAP fault deserialization calls back), patched (Axis2 instead)."""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("AXIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/axis/services/Version":
            ver = "Apache Axis2 version: 1.8.2" if MODE == "patched" else "Apache Axis version: 1.4\nBuilt on Apr 22, 2006 (06:55:48 PDT)"
            self._send(200, '<?xml version="1.0"?><soapenv:Envelope xmlns:soapenv="http://schemas.xmlsoap.org/soap/envelope/"><soapenv:Body>'
                            '<getVersionResponse><getVersionReturn>%s</getVersionReturn></getVersionResponse></soapenv:Body></soapenv:Envelope>' % ver, "text/xml")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        m = re.search(r"<data[^>]*>(http://[^<]+)</data>", body)
        if MODE == "vuln" and urlsplit(self.path).path == "/axis/services/Version" and "javax.swing.JEditorPane" in body and m:
            try:
                urllib.request.urlopen(m.group(1), timeout=5).read()
            except OSError:
                pass
        self._send(500, "<soapenv:Envelope><soapenv:Body><soapenv:Fault/></soapenv:Body></soapenv:Envelope>", "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
