#!/usr/bin/env python3
"""Mock for the CVE-2026-103668 / 96408 / 102255 / 107205 / 107206 tests.

LOT494_PRODUCT picks the product, LOT494_MODE (vuln|patched) its release, LOT494_VARIANT:
"subdir" (Movable Type under /mt), "other" (a server answering the same data with another product's identity),
"catchall" (the Movable Type runner reply on every URL).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT494_PRODUCT", "")
VULN = os.environ.get("LOT494_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT494_VARIANT", "")
BASE = "/mt" if VARIANT == "subdir" else ""
RUN = ' JSON:{"error":null,"progress":[],"steps":[]}'
OTHER = VARIANT == "other"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, RUN, "text/plain; charset=UTF-8")
        js = "application/json"
        if PRODUCT == "movabletype":
            version = "9.0.9" if VULN else "9.0.10"
            title = "Upgrade Check | Some Other CMS" if OTHER else "Upgrade Check | Movable Type"
            page = f'<title>{title}</title><script src="/mt-static/mt.js?v={version}"></script>'
            if url.path == f"{BASE}/mt.cgi":
                return self._send(200, page)
            if url.path == f"{BASE}/mt-upgrade.cgi":
                if VULN and "steps=" in url.query:
                    return self._send(200, RUN, "text/plain; charset=UTF-8")
                return self._send(200, page)
        elif PRODUCT == "sma1000" and url.path == "/appliance/login":
            build = "12.4.3-03526" if VULN else "12.4.3-03670"
            name = "Another appliance" if OTHER else "Appliance Management Console"
            return self._send(200, f"<title>{name}</title><p>Version {build}</p>")
        elif PRODUCT == "lmcache-server":
            if url.path == "/":
                service = "Other API" if OTHER else "LMCache HTTP API"
                return self._send(200, '{"status":"ok","service":"%s"}' % service, js)
            if url.path == "/quota":
                if VULN or OTHER:
                    return self._send(200, '{"users":{}}', js)
                return self._send(401, '{"detail":"Invalid or missing API key"}', js)
        elif PRODUCT == "lmcache-coordinator":
            if url.path in ("/openapi.json", "/instances") and not (VULN or OTHER):
                return self._send(401, '{"detail":"Invalid or missing API key"}', js)
            if url.path == "/openapi.json":
                title = "Other API" if OTHER else "LMCache MP Coordinator"
                return self._send(200, '{"openapi":"3.1.0","info":{"title":"%s","version":"1.0.0"},"paths":{}}' % title, js)
            if url.path == "/instances":
                return self._send(200, '{"instances":[]}', js)
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
