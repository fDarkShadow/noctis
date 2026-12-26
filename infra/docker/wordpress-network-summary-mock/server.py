#!/usr/bin/env python3
# WordPress multisite with Network Summary (CVE-2024-2804).
# Modes: vuln (2.0.11, injectable), patched (release above the range, no delay), notable (2.0.11, the plugin table
# is missing: no delay), noreadme (injectable, readme blocked), slow (not injectable, every feed takes 7 s),
# other (not WordPress).
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("NETSUM_MODE", "patched")
VERSION = "2.0.12" if MODE == "patched" else "2.0.11"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/network-summary/readme.txt" and MODE != "noreadme":
            return self._send(200, "=== Network Summary ===\nStable tag: %s\n" % VERSION, "text/plain")
        if url.path != "/" or q.get("feed") != ["rss2-network"]:
            return self._send(404, "Not found")
        sleep = re.search(r"SLEEP\((\d+)\)", q.get("category", [""])[0])
        if MODE == "slow":
            time.sleep(7)
        elif sleep and MODE in ("vuln", "noreadme"):
            time.sleep(min(int(sleep.group(1)), 10))
        self._send(200, '<?xml version="1.0"?><rss version="2.0"><channel><atom:link href="http://x/?feed=rss2-network"/></channel></rss>', "text/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
