#!/usr/bin/env python3
"""Vasion Print (PrinterLogic) Virtual Appliance mock (CVE-2025-34205, CVE-2025-34215, CVE-2025-34216).
Modes: vuln (500 reply with data, as in the published capture), patched (About page needs a login), updated (page public,
fixed versions), sealed (old version, gateway API refuses), notoken (old version, no token on the page)."""
import os
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("VASION_MODE", "patched")

SIGN = "$2y$10$" + "N" * 53
STAMP = "2025-01-04 19:39:13"


def about():
    app, host = ("20.0.2702", "22.0.1026") if MODE == "updated" else ("20.0.1900", "22.0.800")
    versions = ('{"appliance":{"previous":"unavailable","current":"%s","latest":"unavailable"},'
                '"host":{"current":"%s","latest":"unavailable"}}' % (app, host)).replace('"', "&quot;")
    token = "" if MODE == "notoken" else " apiSign='%s' apiTimeStamp='%s' gwUrl='http://gw.appliance.test'" % (SIGN, STAMP)
    return ("<h1>About PrinterLogic Virtual Appliance</h1>"
            "<div id=\"va-react-content\" versions='%s'%s></div>" % (versions, token))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/admin/design/management_accountts_pcabout.php":
            if MODE == "patched":
                self._send(302, "", extra={"Location": "/admin/index.php"})
            else:
                self._send(500, about())
        elif url.path == "/va-api/v1/storage/secrets.env" and MODE == "vuln":
            query = parse_qs(url.query)
            if (self.headers.get("Host") == "gw.appliance.test"
                    and query.get("sign") == [SIGN] and query.get("timeStamp") == [STAMP]):
                self._send(200, '# VALUES\nDB_PASSWORD="mock"\nPRINTERCLOUD_DOMAIN="appliance.test"\n', "text/plain")
            else:
                self._send(401, "Unauthorized")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
