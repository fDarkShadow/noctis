#!/usr/bin/env python3
# Inert mock for CVE-2021-40539 (Zoho ManageEngine ADSelfService Plus REST API
# auth bypass). PURE STRING SIMULATION — no subprocess, no exec, no file write.
#
# ADSSP_MODE=vuln: the RestAPI security filter fails open on a "/./" path
# prefix, so POST /./RestAPI/LogonCustomization methodToCall=previewMobLogo
# runs unauthenticated and answers 200 with the product's logo-preview script
# (the exact body real ADSelfService Plus <= 6113 returns). The same request on
# the normalised path is still refused (unauthenticated RestAPI call).
# ADSSP_MODE=patched: build 6114+ refuses both paths.
# ADSSP_MODE=echo: a non-ADSelfService server that answers 200 and quotes the
# raw request in the body (debug page / WAF block page / honeypot) — a true
# negative for CVE-2021-40539.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ADSSP_MODE", "patched")
VULN_MODE = MODE == "vuln"
ECHO_MODE = MODE == "echo"

PROTECTED = "/RestAPI/LogonCustomization"
PREVIEW_SCRIPT = (
    '<script type="text/javascript">var d = new Date();'
    'window.parent.$("#mobLogo").attr("src","/temp/tempMobPreview.jpeg?"+d.getTime());'
    'window.parent.$("#tabLogo").attr("src","/temp/tempMobPreview.jpeg?"+d.getTime());'
    "</script>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if not ECHO_MODE:
            self.send_header("Server", "ADSelfService Plus")
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(length) if length > 0 else b""

    def _echo(self, body=b""):
        raw = self.requestline + "\r\n" + str(self.headers) + "\r\n" + body.decode("latin-1")
        self._send(200, "<html><body><pre>" + raw + "</pre></body></html>")

    def do_GET(self):
        if ECHO_MODE:
            self._echo()
        elif self.path.startswith("/webclient") or self.path == "/":
            self._send(200, "<html><body>ManageEngine ADSelfService Plus</body></html>")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self._read_body()
        if ECHO_MODE:
            self._echo(body)
            return
        if not self.path.split("?")[0].endswith(PROTECTED):
            self._send(404, "Not found")
            return
        bypass = self.path.startswith("/./")
        if bypass and VULN_MODE and b"methodToCall=previewMobLogo" in body:
            # Filter failed open: the privileged action runs unauthenticated.
            self._send(200, PREVIEW_SCRIPT)
            return
        # Normalised path (any build) or "/./" on a fixed build: auth enforced.
        self._send(401, '{"STATUS":"AUTHENTICATION_FAILED"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
