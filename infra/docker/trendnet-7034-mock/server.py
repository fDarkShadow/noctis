#!/usr/bin/env python3
"""TrendNet TEW-751DR/752DRU/733GR mock — getcfg.php AUTHORIZED_GROUP injection (CVE-2018-7034).

TRENDNET7034_MODE=vuln     a newline-injected `AUTHORIZED_GROUP=1` inside the
                           SERVICES value becomes the session authorization
                           global, so anonymous clients read any config module.
TRENDNET7034_MODE=patched  authorization only comes from the session; an
                           anonymous client is always "Not authorized".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("TRENDNET7034_MODE", "patched") == "vuln"

MODULES = {
    "DEVICE.TIME": (
        "\t<device>\n\t\t<time>\n\t\t\t<ntp><enable>1</enable><server>ntp1.trendnet.com</server></ntp>\n"
        "\t\t\t<timezone>21</timezone>\n\t\t</time>\n\t</device>\n"
    ),
    "DEVICE.HOSTNAME": "\t<device>\n\t\t<hostname>TRENDnet</hostname>\n\t</device>\n",
    "DEVICE.ACCOUNT": (
        "\t<device>\n\t\t<account>\n\t\t\t<entry><name>admin</name><password>mock-not-a-real-secret</password></entry>\n"
        "\t\t</account>\n\t</device>\n"
    ),
}

LOGIN_PAGE = "<html><head><title>TRENDnet | TEW-751DR | Login</title></head><body>TEW-751DR</body></html>"


def getcfg(body):
    form = parse_qs(body, keep_blank_values=True)
    raw = form.get("SERVICES", [""])[0]
    lines = raw.split("\n")
    services = lines[0]
    authorized = False
    if VULN_MODE:
        for extra in lines[1:]:
            k, _, v = extra.strip().partition("=")
            if k == "AUTHORIZED_GROUP" and v.isdigit() and int(v) >= 0:
                authorized = True
    out = '<?xml version="1.0" encoding="utf-8"?>\n<postxml>\n'
    if authorized:
        for svc in services.split(","):
            if svc in MODULES:
                out += "<module>\n\t<service>%s</service>\n%s</module>\n" % (svc, MODULES[svc])
    else:
        out += "\t<result>FAILED</result>\n\t<message>Not authorized</message>\n"
    return out + "</postxml>\n"


class Handler(BaseHTTPRequestHandler):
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
        path = urlsplit(self.path).path
        if path in ("/", "/index.php"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        if path == "/getcfg.php":
            self._send(200, getcfg(body), "text/xml")
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
