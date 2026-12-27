#!/usr/bin/env python3
"""FUDforum public footer (CVE-2024-30951). FUDFORUM_MODE: vuln (3.1.3), patched (3.1.2), longer (3.1.30),
subdir (3.1.3 under /forum), mention (another forum whose text names FUDforum 3.1.3)."""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FUDFORUM_MODE", "patched")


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
        query = parse_qs(url.query)
        prefix = "/forum" if MODE == "subdir" else ""
        if url.path != prefix + "/index.php":
            return self._send(404, "Not found")
        if MODE == "mention":
            return self._send(200, "<p>We moved away from FUDforum 3.1.3.<br /> Welcome.</p>")
        version = {"patched": "3.1.2", "longer": "3.1.30"}.get(MODE, "3.1.3")
        self._send(200, f"""<html><head><title>Forum</title></head><body>
        <div class="footer ac"><b>.::</b>
        <p class="SmallText">Powered by: FUDforum {version}.<br />Copyright &copy;2001-2023 FUDforum Bulletin Board Software</p>
        </div></body></html>
        """)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
