#!/usr/bin/env python3
"""Mock of the Motors dealer location search (CVE-2026-6806). Modes: vuln (delays on the injected
SLEEP), nodealers (affected release, no located dealer: no delay), patched, other (another readme)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("MOTORS_MODE", "patched")
VERSION = "1.4.110" if MODE == "patched" else "1.4.109"
NONCE = "0123456789"
README = "/wp-content/plugins/motors-car-dealership-classified-listings/readme.txt"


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE == "other":
            if url.path == README:
                self._send(200, "=== Some Other Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            else:
                self._send(200, "<html><body>Home</body></html>")
        elif url.path == README:
            self._send(200, f"=== Motors - Car Dealership & Classified Listings Plugin ===\nStable tag: {VERSION}\n", "text/plain")
        elif url.path == "/" and query.get("ajax_action") == ["stm_load_dealers_list"]:
            if query.get("security") != [NONCE]:
                self._send(403, "-1")
                return
            found = re.search(r"SLEEP\(GREATEST\(0,(\d)-", query.get("stm_lng", [""])[0])
            if MODE == "vuln" and found:
                time.sleep(int(found.group(1)))
            self._send(200, json.dumps({"user_html": "", "remove": "hide", "new_offset": 0}), "application/json")
        elif url.path == "/":
            self._send(200, f"<html><body><script>var stm_security_nonce = '{NONCE}';</script></body></html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
