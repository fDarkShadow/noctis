#!/usr/bin/env python3
"""Mock of a WordPress site running the Depicter plugin.

DEPICTER_MODE: vuln (flaw answers), version (old readme, flaw blocked), patched, other (not this plugin).
"""
import os
import json
import re
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DEPICTER_MODE", "patched")
SLUG = "depicter"
VERSION = {"vuln": "3.6.1", "version": "3.6.1"}.get(MODE, "3.6.2")
HEADER = "Some Other Plugin" if MODE == "other" else "Popup and Slider Builder by Depicter - Add Email collecting Popup"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _readme(self):
        self._send(200, f"=== {HEADER} ===\nContributors: x\nStable tag: {VERSION}\n\n== Description ==\n")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == f"/wp-content/plugins/{SLUG}/readme.txt":
            self._readme()
        elif url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["depicter-lead-list"] and MODE != "other":
            found = re.search(r"UNION SELECT .*CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\)", query.get("s", [""])[0])
            if MODE != "vuln":
                self._send(200, json.dumps({"errors": "Not an authorized user."}, separators=(",", ":")), "application/json")
                return
            leads = []
            if found:
                value = bytes.fromhex(found.group(1)).decode() + str(int(found.group(2)) * int(found.group(3)))
                leads = [{"id": "1", "source_id": "2", "content_id": "3", "content_name": value}]
            self._send(200, json.dumps({"page": 1, "leads": leads} if leads else [], separators=(",", ":")), "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
