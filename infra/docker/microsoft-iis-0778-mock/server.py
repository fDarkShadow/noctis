#!/usr/bin/env python3
"""Microsoft IIS 5.0 mock — "Translate: f" source disclosure (CVE-2000-0778).

vuln:    GET /global.asa\\ with "Translate: f" is served as a static
         download (application/octet-stream) with the ASA source; without the
         header the .asa file is refused (404, as IIS does).
patched: the Translate header changes nothing — 404.
mode "blanket" (IIS_MODE=blanket): a static server that sends every path as
         application/octet-stream — must not be reported.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("IIS_MODE", "patched")

ASA = (b'<SCRIPT LANGUAGE="VBScript" RUNAT="Server">\r\nSub Application_OnStart\r\n'
       b'  Application("ConnStr") = "DSN=prod;UID=sa;PWD=secret"\r\nEnd Sub\r\n</SCRIPT>\r\n')


class Handler(BaseHTTPRequestHandler):
    server_version = "Microsoft-IIS/5.0"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = self.requestline.split(" ")[1]
        translate = (self.headers.get("Translate") or "").lower() == "f"
        if MODE == "blanket":
            self._send(200, b"binary", "application/octet-stream")
        elif MODE == "vuln" and translate and raw == "/global.asa\\":
            self._send(200, ASA, "application/octet-stream")
        elif raw == "/":
            self._send(200, "<html><head><title>Under Construction</title></head><body>IIS</body></html>")
        else:
            self._send(404, "<html><head><title>The page cannot be found</title></head>"
                            "<body><h1>The page cannot be found</h1>"
                            "<p>HTTP 404 - File not found<br>Internet Information Services</p></body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
