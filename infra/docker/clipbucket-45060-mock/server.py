#!/usr/bin/env python3
"""ClipBucket v5 progress_video.php (CVE-2026-45060). Modes: vuln, patched, slow, filtered (affected, delay not observable)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("CLIPBUCKET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            rev = "553136" if MODE == "patched" else "55393"
            return self._send(200, '<meta name="copyright" content="ClipBucketV5, maintained by Oxygenz">'
                                   '<script src="/styles/cb_28/theme/js/clipbucket.min.js?v=%s"></script>' % rev)
        return self._send(404, "not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        if self.path != "/actions/progress_video.php":
            return self._send(404, "not found")
        m = re.search(r"SLEEP\((\d+)\)", form.get("ids[]", [""])[0])
        if MODE == "slow":
            time.sleep(3)
        elif MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        return self._send(200, '{"data":[],"all_complete":true}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
