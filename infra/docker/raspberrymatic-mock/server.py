#!/usr/bin/env python3
# OCCU WebUI help page (CVE-2024-24578). Modes: vuln (RaspberryMatic 3.73.9.20240130), patched
# (3.75.6.20240316), ccu3 (eQ-3 three-part version), other (a page quoting a version without the WebUI keys).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RASPBERRYMATIC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        if self.headers.get("Content-Length") is None:
            return self._send(411, "Length Required")
        if self.path != "/config/help.cgi":
            return self._send(404, "Not found")
        if MODE == "other":
            return self._send(200, "<li>RaspberryMatic release notes, Version 3.73.9.20240130, eQ-3</li>")
        version = {"vuln": "3.73.9.20240130", "ccu3": "3.73.9"}.get(MODE, "3.75.6.20240316")
        self._send(200, "<li><h1><u>${dialogHelpInfoTitle}</u></h1></li>\n<li>Zentrale CCU3</li>\n"
                        "<li>${dialogHelpInfoLblVersion} " + version + "</li>\n<li>eQ-3 AG</li>\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
