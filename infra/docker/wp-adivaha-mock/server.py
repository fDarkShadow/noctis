#!/usr/bin/env python3
"""adivaha /mobile-app/v3/: the vulnerable build sleeps for the SLEEP(n) found in pid."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ADIVAHA_MODE", "patched")  # vuln | patched | slow | fixed_delay


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        pid = parse_qs(url.query).get("pid", [""])[0]
        found = re.search(r"SLEEP\((\d+)\)", pid)
        if MODE == "slow":
            time.sleep(5)
        elif MODE == "fixed_delay" and found and found.group(1) != "0":
            time.sleep(6)
        elif MODE == "vuln" and found:
            time.sleep(int(found.group(1)))
        code = 200 if url.path == "/mobile-app/v3/" else 404
        data = b"<html></html>"
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, Server)
