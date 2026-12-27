#!/usr/bin/env python3
"""IBM Security Verify Privilege SOAP mock (CVE-2024-31887).

IVP_MODE: vuln (11.6.25), patched (11.6.26), subdir (under /SecretServer), delinea (11.6.25, not the IBM edition).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IVP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _base(self):
        return "/SecretServer" if MODE == "subdir" else ""

    def do_GET(self):
        if self.path == self._base() + "/Login.aspx":
            brand = "Delinea Secret Server" if MODE == "delinea" else "IBM Security Verify Privilege Vault"
            return self._send(200, f"<html><head><title>{brand}</title></head><body>Sign in</body></html>", "text/html")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != self._base() + "/webservices/SSWebService.asmx" or b"VersionGet" not in raw:
            return self._send(404, "Not found")
        version = "11.6.000026" if MODE == "patched" else "11.6.000025"
        self._send(200, '<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                        '<soap:Body><VersionGetResponse xmlns="urn:thesecretserver.com"><VersionGetResult><Errors />'
                        f'<Version>{version}</Version></VersionGetResult></VersionGetResponse></soap:Body></soap:Envelope>', "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
