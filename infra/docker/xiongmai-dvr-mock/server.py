#!/usr/bin/env python3
"""Mock for the HangZhou XiongMai Net Surveillance web login (default accounts).

Feed: tests/vulnerabilities/xiongmai-dvr/CVE-2016-1000245.yaml
XIONGMAI_MODE:
  vuln     — admin/(empty), default/tluafed and root/xc3511 log in
  patched  — default passwords changed: every login fails
  anycred  — broken auth: any credential logs in (feed must stay silent)
A failed login still returns the page (with the firmware-version script) plus
failedinfo="Log in failed!", as the real firmware does.
"""
import os
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("XIONGMAI_MODE", "patched")
DEFAULTS = {("admin", ""), ("default", "tluafed"), ("root", "xc3511")}

LOGIN_PAGE = "<html><head><title>NetSurveillance WEB</title></head><body>Net Surveillance</body></html>"
OK_PAGE = (
    "<html><head><title>NetSurveillance WEB</title><script>"
    "var g_SoftWareVersion=\"V4.02.R11.7601.Nat\";var g_Language=\"en\";"
    "</script></head><body>live view</body></html>"
)
FAIL_PAGE = (
    "<html><head><title>NetSurveillance WEB</title><script>"
    "var g_SoftWareVersion=\"V4.02.R11.7601.Nat\";failedinfo=\"Log in failed!\";"
    "</script></head><body>login</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] in ("/", "/Login.htm", "/index.html"):
            return self._send(200, LOGIN_PAGE)
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin1"), keep_blank_values=True)
        if self.path.split("?")[0] != "/Login.htm":
            return self._send(404, "Not found", "text/plain")
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        ok = MODE == "anycred" or (MODE == "vuln" and (user, pw) in DEFAULTS)
        self._send(200, OK_PAGE if ok else FAIL_PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
