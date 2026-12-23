#!/usr/bin/env python3
"""Joomla com_hdwplayer search SQL injection mock (CVE-2020-37218). HDW_MODE: vuln | patched | slow (always 4 s)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("HDW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self):
        if self.path == "/index.php?option=com_hdwplayer&view=search":
            return self._send(200, '<html><form><input name="hdwplayersearch"></form><!-- hdwplayer --></html>')
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode())
        value = form.get("hdwplayersearch", [""])[0]
        m = re.search(r"noctis'\) OR \(SELECT 1 FROM \(SELECT SLEEP\(([0-9])\)\) AS x[0-9]+\)=2#$", value)
        if MODE == "slow":
            time.sleep(4)
        elif MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        self._send(200, "<html>No videos</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
