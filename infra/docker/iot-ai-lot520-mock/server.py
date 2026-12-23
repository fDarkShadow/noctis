#!/usr/bin/env python3
"""Five 2026 flaws: DrayTek Vigor2960, Wavlink WL-WN530BE1, Trigger.dev and Vibe-Trading.

LOT_PRODUCT: draytek | wavlink | triggerdev | vibetrading
LOT_MODE:    vuln | patched
LOT_VARIANT: "" | other (another product answering on the same paths)
"""
import base64
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT_PRODUCT", "draytek")
VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
OTHER = os.environ.get("LOT_VARIANT", "") == "other"
TOKEN = "U2FsdGVkX19ub2N0aXMwMSa34ksi%2FCWTdTBi2%2FW9bEZnSYLaqP1wufL9%2B5yHLI55ioHCcVlP1RTJ6d89GZg7dw%3D%3D"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=None, date=None):
        data = body.encode()
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if PRODUCT == "draytek":
            model = "V3910" if OTHER else "V2960"
            if url.path == "/":
                return self._send(200, '<title>Vigor Login Page</title>\n<script>var isomorphicDir = "%s/sc/";</script>' % model)
            if url.path == "/mobile/login.html":
                date = "Thu, 22 Feb 2024 08:00:00 GMT" if VULN else "Tue, 01 Sep 2026 12:35:44 GMT"
                return self._send(200, "<title>Vigor</title>", {"Last-Modified": date})
        if PRODUCT == "wavlink" and url.path == "/protocol.csp" and not OTHER:
            query = parse_qs(url.query)
            if "IP-FROM" not in self.headers.keys() or self.headers["IP-FROM"] != "127.0.0.1":
                return self._send(200, '{"error":10007}')
            if VULN and query.get("opt") == ["ovpn_file"] and query.get("type") == ["del"]:
                found = re.search(r"\$\(wget -q -O /dev/null (http://[^ )]+)\)", query.get("file_id", [""])[0])
                if found:
                    try:
                        urllib.request.urlopen(found.group(1), timeout=3).close()
                    except OSError:
                        pass
            return self._send(200, '{"error":0}')
        if PRODUCT == "triggerdev" and url.path == "/magic":
            if OTHER:
                return self._send(302, headers={"Location": "/login/magic"})
            token = parse_qs(url.query).get("token", [""])[0]
            # vuln: the public secret is in use, so the signature is valid and only the date is rejected
            known = VULN and token == urllib.parse.unquote(TOKEN)
            message = "Magic link expired" if known else "Sign in link invalid"
            flash = '{"__flash_auth:error__":{"message":"%s. Please request a new one."}}' % message
            cookie = "__session=%s.c2ln; Path=/; HttpOnly" % base64.b64encode(flash.encode()).decode()
            return self._send(302, headers={"Location": "/login/magic", "Set-Cookie": cookie})
        if PRODUCT == "vibetrading" and url.path == "/health":
            service = "Another API" if OTHER else "Vibe-Trading API"
            return self._send(200, '{"status":"healthy","service":"%s"}' % service, {"Content-Type": "application/json"})
        self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if PRODUCT == "vibetrading" and re.fullmatch(r"/sessions/[^/]+/cancel", self.path):
            if VULN:
                return self._send(200, '{"status":"no_active_loop"}', {"Content-Type": "application/json"})
            return self._send(403, '{"detail":"API_AUTH_KEY is required for non-local API access"}')
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
