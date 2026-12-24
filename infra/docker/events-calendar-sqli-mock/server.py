#!/usr/bin/env python3
"""The Events Calendar event search mock (CVE-2025-12197).

vuln      6.15.9 with published events: the injected SLEEP delays the search
noevents  6.15.9 without events: the sleep never runs
patched   6.15.10
slow      6.15.10 on a server that takes 5 s for every search
other     no plugin
TEC_DIR mounts the site under a path such as /wordpress."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("TEC_MODE", "patched")
DIR = os.environ.get("TEC_DIR", "")
VERSION = "6.15.10" if MODE in ("patched", "slow") else "6.15.9"
README = ("=== The Events Calendar ===\n\nContributors: mock\nStable tag: " + VERSION +
          "\nRequires at least: 6.6\n\n== Changelog ==\n\n= [" + VERSION + "] =\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if MODE != "other" and url.path == DIR + "/wp-content/plugins/the-events-calendar/readme.txt":
            self._send(200, README, "text/plain; charset=utf-8")
        elif url.path == DIR + "/" and "s" in query:
            search = query["s"][0]
            sleep = re.search(r"sleep\((\d+)\)", search)
            if MODE == "slow":
                time.sleep(5)
            elif (MODE == "vuln" and sleep and ",rand()" in search
                    and query.get("post_type") == ["tribe_events"] and query.get("orderby") == ["relevance"]):
                time.sleep(min(int(sleep.group(1)), 10))
            self._send(200, "<html><body>Search results</body></html>")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
