#!/usr/bin/env python3
"""Gmedia mock. GMEDIA_MODE: vuln | patched | version | version_patched | slow | other."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GMEDIA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _readme(self, version):
        self._send(200, "=== Gmedia Photo Gallery ===\r\nStable tag: " + version + "\r\n\r\n== Changelog ==\r\n", "text/plain")

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>filter properties data</body></html>")
        if self.path == "/wp-content/plugins/grand-media/readme.txt":
            return self._readme("1.25.2" if MODE in ("patched", "version_patched") else "1.25.1")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if MODE == "other":
            return self._send(200, "<html><body>filter properties data</body></html>")
        if self.path != "/?gmedia-app=1&gmappversion=4":
            return self._send(404, "Not found")
        library = json.loads(body).get("library", {})
        ids = [] if MODE in ("version", "version_patched") else ["3", "5"]
        values = library.get("gmedia__in") or []
        if MODE == "slow":
            time.sleep(1.5)
        elif MODE == "vuln" and library.get("orderby") == "gmedia__in" and values[1:] == ids:
            found = re.fullmatch(r"SLEEP\(([0-9.]+)\)", values[0])
            if found:
                time.sleep(min(float(found.group(1)), 2.0) * 4)
        data = [{"ID": i, "title": "sample " + i, "status": "publish"} for i in ids]
        reply = {"filter": {"total": len(ids)}, "properties": {"total_count": len(ids)}, "data": data}
        return self._send(200, json.dumps(reply, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
