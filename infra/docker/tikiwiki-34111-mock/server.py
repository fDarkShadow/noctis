#!/usr/bin/env python3
# Mock for Tiki Wiki CMS Groupware installed under /tiki — the bundled elFinder 2.0 demo
# (vendor_extra/elfinder/elfinder.html) and its minimal PHP connector (CVE-2025-34111).
#
#   vuln      : the connector answers the read-only "open" command with a directory
#               listing for anonymous visitors, uploads enabled.
#   noupload  : same listing, but the connector's "disabled" list contains "upload"
#               (hardened install) — must not be reported.
#   patched   : the demo page is still served, the connector refuses anonymous
#               requests ({"error": ["errAccess"]}).
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
from mocklib import serve

MODE = os.environ.get("TIKIWIKI_MODE", "patched")

BASE = "/tiki/vendor_extra/elfinder"
PAGE = ("<!DOCTYPE html><html><head><meta charset=\"utf-8\">\n"
        "<title>elFinder 2.0</title>\n</head><body><div id=\"elfinder\"></div>\n"
        "<script>var url='php/connector.minimal.php';</script></body></html>\n")
HOME = "<html><head><title>Tiki Wiki</title></head><body>Welcome</body></html>\n"


def listing(disabled):
    root = {"name": "Files", "hash": "l1_Lw", "phash": "", "mime": "directory",
            "volumeid": "l1_", "read": 1, "write": 1, "size": 0}
    return {"cwd": root, "files": [root, {"name": "readme.txt", "hash": "l1_cmVhZG1lLnR4dA",
            "phash": "l1_Lw", "mime": "text/plain", "read": 1, "write": 1, "size": 12}],
            "api": "2.1", "uplMaxSize": "32M",
            "options": {"path": "Files", "disabled": disabled, "separator": "/"}}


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
        u = urlparse(self.path)
        if u.path == BASE + "/elfinder.html":
            self._send(200, PAGE)
        elif u.path == BASE + "/php/connector.minimal.php":
            q = parse_qs(u.query)
            if MODE == "patched":
                self._send(200, json.dumps({"error": ["errAccess"]}), "application/json")
            elif q.get("cmd") == ["open"]:
                disabled = ["upload", "mkdir"] if MODE == "noupload" else []
                self._send(200, json.dumps(listing(disabled)), "application/json")
            else:
                self._send(200, json.dumps({"error": ["errUnknownCmd"]}), "application/json")
        elif u.path in ("/", "/tiki/", "/tiki/tiki-index.php"):
            self._send(200, HOME)
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
