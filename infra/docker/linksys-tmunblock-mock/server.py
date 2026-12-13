#!/usr/bin/env python3
"""Linksys tmUnblock.cgi ttcp_ip command injection mock (time based).

LNK_MODE:
  vuln     ttcp_ip reaches a shell: `sleep N` delays the reply by N seconds
  patched  the field is validated, the reply is immediate
  slow     honeypot that delays every POST by 4 seconds whatever it carries
  nohnap   vulnerable tmUnblock.cgi but no Linksys HNAP description (not a Linksys: no finding)
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LNK_MODE", "patched")
HNAP = ("<?xml version=\"1.0\" encoding=\"utf-8\"?><soap:Envelope xmlns:soap=\"http://schemas.xmlsoap.org/soap/envelope/\">"
        "<soap:Body><GetDeviceSettingsResponse xmlns=\"http://purenetworks.com/HNAP1/\">"
        "<GetDeviceSettingsResult>OK</GetDeviceSettingsResult><Type>GatewayWithWiFi</Type>"
        "<DeviceName>E1200</DeviceName><VendorName>Cisco-Linksys, LLC</VendorName>"
        "<ModelDescription>Linksys E1200</ModelDescription></GetDeviceSettingsResponse></soap:Body></soap:Envelope>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path in ("/HNAP1", "/HNAP1/") and MODE != "nohnap":
            self._send(200, HNAP, "text/xml")
        else:
            self._send(404, "<html><body>Not Found</body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if urlsplit(self.path).path != "/tmUnblock.cgi":
            return self._send(404, "<html><body>Not Found</body></html>")
        ip = parse_qs(raw).get("ttcp_ip", [""])[0]
        if MODE == "slow":
            time.sleep(4)
        elif MODE in ("vuln", "nohnap"):
            m = re.search(r"`sleep (\d+)`", ip)
            if m:
                time.sleep(min(int(m.group(1)), 10))
        self._send(200, "<html><body>OK</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
