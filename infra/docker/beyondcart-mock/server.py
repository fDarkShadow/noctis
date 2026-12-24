#!/usr/bin/env python3
"""WordPress with BeyondCart Connector for noctis."""
import base64
import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

# vuln: 2.1.0, default signing key. keyed: the site has its own key. ignore: 1.4.2 to 1.4.4, the token is not read.
# patched: 3.0.2. other: another plugin that answers success to any token.
MODE = os.environ.get("BEYONDCART_MODE", "patched")
VERSIONS = {"vuln": "2.1.0", "keyed": "2.1.0", "ignore": "1.4.2", "patched": "3.0.2", "other": "2.1.0"}


def signed_with(token, key):
    try:
        head, payload, sig = token.split(".")
        want = base64.urlsafe_b64encode(hmac.new(key, (head + "." + payload).encode(), hashlib.sha256).digest())
        json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(want.rstrip(b"=").decode(), sig)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = os.environ.get("BEYONDCART_BASE", "")
        if url.path == base + "/wp-content/plugins/beyondcart/readme.txt" and not os.environ.get("BEYONDCART_NOREADME"):
            name = "Some Other Plugin" if MODE == "other" else "BeyondCart Connector"
            ver = os.environ.get("BEYONDCART_VERSION") or VERSIONS.get(MODE, "3.0.2")
            return self._send(200, "=== %s ===\nContributors: beyondcart\nStable tag: %s\n" % (name, ver))
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if url.path == base + "/" and route == "/grind-mobile-app/v1/logout":
            auth = self.headers.get("Authorization", "")
            if not auth and MODE not in ("ignore", "other"):
                return self._send(200, '{"success":false,"error":"Can\'t get Authorization header."}', "application/json")
            key = {"vuln": b"example_key", "keyed": b"site-own-key", "patched": b"random-secret"}.get(MODE)
            if key is None or signed_with(auth[7:], key):
                return self._send(200, '{"success":true}', "application/json")
            return self._send(500, "<html><body>There has been a critical error on this website.</body></html>", "text/html")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
